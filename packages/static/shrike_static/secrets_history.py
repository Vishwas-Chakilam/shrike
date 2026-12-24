"""Secrets that were committed once and later removed. They stay readable to anyone with a clone.

Git runs commands named in a repository's own configuration, so neither git nor Gitleaks' git mode ever touches the
project on the host. Both run in a container without a network, on a read-only mount, and even there only on a clean
copy of the references: the project's configuration, hooks, attributes and ignore files are never read.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from shrike import toolspecs
from shrike.catalog import BY_NAME, exclusion
from shrike.context import StepContext
from shrike.contracts import (
    Confidence,
    Finding,
    Severity,
    StepResult,
    StepStatus,
    ToolOutcome,
    fingerprint_of,
)
from shrike.paths import is_remote, real
from shrike.sandbox import Sandbox
from shrike_static.scanning import (
    AGENT,
    INSTALLED,
    ToolFailure,
    failure,
    finished,
    is_link,
    listed,
    mask_log,
    output_evidence,
)
from shrike_static.secrets_gitleaks import CONFIG

STEP = "secrets.history"
TITLE = "Secret scan of git history"
IMAGE = toolspecs.GITLEAKS_IMAGE
TIME_LIMIT = 1500  # for all repositories together; the step itself may take 1800 seconds
MAX_REPOSITORIES = 20

# One tab-separated line per leak. File names are encoded because a project can put anything in them.
TEMPLATE = ('{{range .}}{{.RuleID}}{{"\\t"}}{{if .Commit}}{{.Commit}}{{else}}-{{end}}{{"\\t"}}{{.StartLine}}{{"\\t"}}'
            '{{.EndLine}}{{"\\t"}}{{if .Date}}{{.Date}}{{else}}-{{end}}{{"\\t"}}{{.File | b64enc}}{{"\\n"}}{{end}}')

SCRIPT = r"""
set -eu
umask 077
source="/project/$1"
clean=/tmp/history.git
tab=$(printf '\t')

# A new repository that borrows only the objects and references of the original.
format=sha1
if grep -qiE '^[[:space:]]*objectformat[[:space:]]*=[[:space:]]*"?sha256' "$source/config" 2>/dev/null; then
  format=sha256
fi
references=files
if [ -d "$source/reftable" ]; then references=reftable; fi
git init -q --bare --object-format=$format --ref-format=$references $clean
export GIT_DIR=$clean
printf '%s\n' "$source/objects" > $clean/objects/info/alternates
if [ $references = reftable ]; then
  rm -rf $clean/reftable
  cp -R "$source/reftable" $clean/reftable
else
  if [ -d "$source/refs" ]; then rm -rf $clean/refs; cp -R "$source/refs" $clean/refs; fi
  if [ -f "$source/packed-refs" ]; then cp "$source/packed-refs" $clean/packed-refs; fi
fi
cp "$source/HEAD" $clean/HEAD
chmod -R u+rwX $clean
number=0
for head in "$source"/worktrees/*/HEAD; do
  if [ -f "$head" ]; then
    number=$((number + 1))
    commit=$(head -c 64 "$head")
    case $commit in ref:*) ;; *) git update-ref "refs/shrike/$number" "$commit" ;; esac
  fi
done

# "shallow" cuts history off at the commits it names. Keep only those whose parents really are missing, or a project
# could use the file to hide older commits.
if [ -f "$source/shallow" ]; then
  while read -r commit; do
    case $commit in ''|*[!0-9a-f]*) continue ;; esac
    for parent in $(git cat-file commit "$commit" 2>/dev/null | sed -n '/^$/q;s/^parent //p'); do
      if ! git cat-file -e "$parent" 2>/dev/null; then echo "$commit" >> $clean/shallow; break; fi
    done
  done < "$source/shallow"
  if [ -s $clean/shallow ]; then echo shallow; fi
fi
# Attributes stored in the project could declare a file binary and so keep it out of the diff.
GIT_ATTR_SOURCE=$(git hash-object -t tree /dev/null)
export GIT_ATTR_SOURCE

commits=$(git rev-list --all --count)
printf 'commits\t%s\n' "$commits"
if [ "$commits" = 0 ]; then echo done; exit 0; fi

printf '%s' "$CONFIG" > /tmp/config.toml
printf '%s' "$TEMPLATE" > /tmp/report.tmpl
: > /tmp/ignore
scan() {
  mode=$1; report=$2; shift 2
  code=0
  gitleaks "$mode" --config /tmp/config.toml --gitleaks-ignore-path /tmp/ignore --ignore-gitleaks-allow --redact \
    --no-banner --no-color --exit-code 3 --report-format template --report-template /tmp/report.tmpl \
    --report-path "$report" "$@" || code=$?
  if [ $code != 0 ] && [ $code != 3 ]; then exit 1; fi
}
options='--all --full-history --no-ext-diff --no-textconv --no-renames'
# "remerge" shows only what a merge commit changed by itself. It cannot do merges of three or more branches.
scan git /tmp/leaks --log-opts "$options --max-parents=2 --diff-merges=remerge" $clean
if [ "$(git rev-list --all --min-parents=3 --count)" != 0 ]; then
  scan git /tmp/more --log-opts "$options --min-parents=3 --diff-merges=separate" $clean
  cat /tmp/more >> /tmp/leaks
fi

# To tell whether a leaked line is still there, give equal text the same random-looking label. The key never leaves
# the container, so a label says nothing about the text.
key=$(head -c 32 /dev/urandom | sha256sum | cut -c1-64)
label() { { printf '%s' "$key"; sed -n "$1,$2p" | tr -d '[:space:]'; } | sha256sum | cut -c1-32; }
if [ -s /tmp/leaks ]; then
  while IFS="$tab" read -r rule commit first last date file; do
    name=$(printf '%s' "$file" | base64 -d; echo .)
    text=$(git cat-file blob "$commit:${name%.}" | label "$first" "$last")
    printf 'leak\t%s\t%s\t%s\t%s\t%s\t%s\n' "$rule" "$commit" "$first" "$date" "$file" "$text"
  done < /tmp/leaks
  scan dir /tmp/now /project
  while IFS="$tab" read -r rule commit first last date file; do
    name=$(printf '%s' "$file" | base64 -d; echo .)
    printf 'now\t%s\t%s\n' "$file" "$(label "$first" "$last" < "${name%.}")"
  done < /tmp/now
fi
echo done
"""

ENVIRONMENT = {
    "CONFIG": CONFIG, "TEMPLATE": TEMPLATE, "HOME": "/tmp",
    # Files on the mount belong to another user, which git otherwise refuses.
    "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*",
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
    "GIT_NO_REPLACE_OBJECTS": "1",  # refs/replace could swap a leaking commit for a clean one
    "GIT_NO_LAZY_FETCH": "1",
}


@dataclass(frozen=True)
class Leak:
    repository: str
    rule: str
    commit: str
    line: int
    date: str
    file: str
    text: str


@dataclass
class History:
    commits: int
    shallow: bool
    leaks: list[Leak]
    current: set[str]


def _pointer(file: Path) -> str:
    """Where a ".git" file says the repository is. The text comes from the project, so nothing may open this path."""
    try:
        with file.open("rb") as stream:
            text = stream.read(4096).decode("utf-8", "replace")
    except OSError:
        return ""
    where = text.partition("gitdir:")[2].strip()
    return "" if not where or is_remote(where) else os.path.normcase(os.path.normpath(os.path.join(file.parent, where)))


def repositories(target: Path) -> tuple[list[str], list[str]]:
    """Git directories inside the project (nested, bare and submodules too), and .git entries that lead to none."""
    root = real(target)
    found: list[str] = []
    unusable: list[str] = []
    pointers: dict[str, str] = {}
    for directory, folders, files in os.walk(root):
        base = Path(directory)
        here = base.relative_to(root)
        links = {name for name in [*folders, *files] if is_link(base / name)}
        unusable += [(here / name).as_posix() for name in links if name == ".git"]
        folders[:] = sorted(name for name in folders if name not in INSTALLED and name not in links)
        if "HEAD" in files and "objects" in folders:
            found.append(here.as_posix())
            # Anybody can commit files that look like a git directory, so only a real one, whose name git refuses to
            # commit, may end the search. Submodules keep their history in "modules".
            if ".git" in here.parts:
                folders[:] = [name for name in folders if name == "modules"]
        elif here.name == ".git":
            unusable.append(here.as_posix())
        if ".git" in files and ".git" not in links:
            pointers[(here / ".git").as_posix()] = _pointer(base / ".git")
    known = {os.path.normcase(os.path.normpath(root / name)) for name in found}
    for name, where in pointers.items():
        # A linked worktree points at <repository>/worktrees/<name>.
        if where not in known and not (re.search(r"[\\/]worktrees[\\/][^\\/]+$", where)
                                       and os.path.dirname(os.path.dirname(where)) in known):
            unusable.append(name)
    # Real repositories first, so that lookalikes cannot push them past the limit.
    found.sort(key=lambda name: (name != ".git", ".git" not in name.split("/"), name))
    return found, sorted(unusable)


def _scan(ctx: StepContext, sandbox: Sandbox, number: int, repository: str, seconds: int) -> History:
    try:
        outcome = sandbox.run(
            f"history-{number}", IMAGE, ["-c", SCRIPT, "shrike", repository], "Scan git history for secrets",
            mounts=[(real(ctx.target), "/project", True)], env=ENVIRONMENT, entrypoint="sh", user="0",
            cap_add=["DAC_OVERRIDE"],  # read a private checkout that belongs to the user running Shrike
            read_only=True, memory="2g", timeout_s=seconds)
    finally:
        _mask_logs(ctx)
    return parse(repository, outcome, seconds)


def _mask_logs(ctx: StepContext) -> None:
    """Messages are already redacted. This is a second line of defence, as in the other scanner steps.

    Only messages: the report on stdout holds no text from the project except file names, and masking would remove
    its commit numbers before they are read.
    """
    for log in (ctx.run_dir / "logs").glob(f"{AGENT}-docker-*.err"):
        text = log.read_bytes().decode("utf-8", "replace")
        if "gitleaks" in text or "leaks found" in text:
            log.write_text(mask_log(text), encoding="utf-8")


def parse(repository: str, outcome: ToolOutcome, seconds: int) -> History:
    where = "The git history" if repository == ".git" else f"The git history in {repository}"
    if outcome.timed_out:
        raise ToolFailure(f"{where} could not be scanned within {seconds} seconds")
    if outcome.truncated:
        raise ToolFailure(f"{where} produced too much output")
    messages = mask_log(Path(outcome.stderr_path).read_bytes().decode("utf-8", "replace"))
    # Gitleaks may log an error from git and still exit normally, having read only part of the history.
    problems = [line for line in messages.splitlines() if re.search(r"\b(?:ERR|FTL)\b|^(?:fatal|error):", line)]
    lines = Path(outcome.stdout_path).read_text(encoding="utf-8", errors="replace").splitlines()
    if outcome.exit_code or problems or not lines or lines[-1] != "done":
        detail = " ".join(" ".join(problems or messages.splitlines()[-3:]).split())[:300]
        raise ToolFailure(f"{where} could not be read completely (exit code {outcome.exit_code}): "
                          f"{detail or 'no error message'}")
    history = History(0, "shallow" in lines, [], set())
    try:
        for line in lines:
            kind, *values = line.split("\t")
            if kind == "commits":
                history.commits = int(values[0])
            elif kind == "leak":
                rule, commit, number, date, file, text = values
                name = base64.b64decode(file, validate=True).decode("utf-8", "replace")
                history.leaks.append(Leak(repository, rule, commit, int(number), date, name, text))
            elif kind == "now":
                name = base64.b64decode(values[0], validate=True).decode("utf-8", "replace")
                # secrets.gitleaks leaves these directories out, so a copy there does not count as reported.
                if not set(Path(name).parts) & set(INSTALLED):
                    history.current.add(values[1])
    except (ValueError, IndexError, binascii.Error) as error:
        raise ToolFailure(f"{where} gave output that could not be understood ({type(error).__name__})") from error
    return history


def _finding(ctx: StepContext, leaks: list[Leak], present: bool) -> Finding:
    first = min(leaks, key=lambda leak: (leak.date, leak.commit, leak.file, leak.line))
    prefix = str(Path(first.repository).parent.as_posix())
    nested = "" if first.repository == ".git" else f" of the repository in {first.repository}"
    commits = sorted({leak.commit for leak in leaks} - {first.commit})
    evidence = ctx.evidence(
        "scanner_output", f"Commit {first.commit[:12]}", f"{STEP}/{first.commit[:12]}-{first.line}-{first.rule}.txt",
        f"repository: {first.repository}\ncommit: {first.commit}\nauthor date: {first.date}\nfile: {first.file}\n"
        f"line: {first.line}\nrule: {first.rule}\nsecret: not shown\n"
        + "".join(f"also added in: {commit}\n" for commit in commits))
    # The file may no longer exist, so say where in history to look rather than pointing at a current line.
    file = first.file if prefix == "." or first.repository.startswith(".git/") else f"{prefix}/{first.file}"
    state = "It is also still in the current files." if present else \
        "History only: this line is not in the current files."
    return Finding(
        fingerprint=fingerprint_of(STEP, first.repository, first.rule, first.commit, first.file, first.line),
        category="SECRETS", title=f"Possible secret in git history: {first.rule}", severity=Severity.HIGH,
        confidence=Confidence.MEDIUM if "generic" in first.rule else Confidence.HIGH,
        status_reason=f"{state} Matched by format. Shrike never tries a credential to see whether it works.",
        scanner="gitleaks", rule_id=first.rule, file=file, line=None, cwe=["CWE-798"],
        owasp=["A07:2021 - Identification and Authentication Failures"],
        impact=f"Commit {first.commit[:12]}{nested}, dated {first.date}, added it at {first.file}:{first.line}. "
               "That line was removed later, but everyone with a clone or fork can still read it."
        if not present else f"Commit {first.commit[:12]}{nested}, dated {first.date}, added it at "
                            f"{first.file}:{first.line}.",
        recommendation="Revoke and replace the credential. That is what makes it safe. Rewriting history with "
                       "git filter-repo only helps afterwards, and never reaches existing clones.",
        evidence=[evidence])


def run(ctx: StepContext) -> StepResult:
    found, unusable = repositories(ctx.target)
    gaps = listed("Git entries that lead to no repository inside the project folder, so their history was not scanned",
                  unusable)
    if not found:
        if unusable:
            return StepResult(status=StepStatus.UNSUPPORTED, summary=f"{TITLE} is not possible here",
                              reason="The .git entry leads to no repository inside the project folder, as in a linked "
                                     "worktree or a submodule on its own. Scan the main checkout instead", coverage_gaps=gaps)
        return StepResult(status=StepStatus.SKIPPED, summary=f"{TITLE}: nothing to check",
                          reason="The project folder has no git repository")
    sandbox = Sandbox(ctx.gateway, AGENT)
    sandbox.check()
    if ctx.config.scan.offline:
        look = ["image", "inspect", "--format", "{{.Id}}", IMAGE]
        if sandbox.docker(look, f"Look for image {IMAGE}").exit_code:
            return StepResult(status=StepStatus.BLOCKED, summary=f"{TITLE} needs the Gitleaks image",
                              reason=f"scan.offline is set and {IMAGE} has not been downloaded", coverage_gaps=gaps)
    sandbox.ensure_image(IMAGE)

    gaps += listed("Repositories not scanned (too many)", found[MAX_REPOSITORIES:])
    histories, failures = [], []
    deadline = time.monotonic() + TIME_LIMIT
    for number, repository in enumerate(found[:MAX_REPOSITORIES]):
        try:
            seconds = int(deadline - time.monotonic())
            if seconds < 1:
                raise ToolFailure(f"There was no time left to scan the git history in {repository}")
            history = _scan(ctx, sandbox, number, repository, seconds)
        except ToolFailure as error:
            failures.append(str(error))
            continue
        histories.append(history)
        if history.shallow:
            gaps.append(f"{repository} is a shallow clone, so its older commits are not here and were not scanned")

    commits = sum(history.commits for history in histories)
    if commits:
        gaps.append("Commit messages, binary files, commits no branch or tag reaches, and paths Gitleaks skips by "
                    "default (such as lockfiles) were not scanned in git history")
    # The same line is often added again by later commits and branches. Report it once, from its first commit.
    groups: dict[tuple[str, str], list[Leak]] = defaultdict(list)
    current: set[tuple[str, str]] = set()
    for index, history in enumerate(histories):
        for leak in history.leaks:
            groups[f"{index}:{leak.text}", leak.rule].append(leak)
            if leak.text in history.current:
                current.add((f"{index}:{leak.text}", leak.rule))
    # Normally secrets.gitleaks reports what is still there. Do it here only if that step is not part of this scan.
    covered = exclusion(BY_NAME["secrets.gitleaks"], ctx.config.scan) is None
    findings = [_finding(ctx, leaks, key in current) for key, leaks in groups.items()
                if not (covered and key in current)]
    if covered and current:
        gaps.append(f"{len(current)} secrets in git history are still in the current files. The step secrets.gitleaks "
                    "reports those, so they are not repeated here")
    if failures:
        return failure(TITLE, ToolFailure(" ".join(failures)), gaps).model_copy(update={"findings": findings})
    if not commits:
        return StepResult(status=StepStatus.SKIPPED, summary=f"{TITLE}: nothing to check",
                          reason="The git repository has no commits", coverage_gaps=gaps)
    output = output_evidence(ctx, STEP, "gitleaks", [
        {"repository": leak.repository, "rule": leak.rule, "commit": leak.commit, "file": leak.file,
         "line": leak.line, "date": leak.date} for history in histories for leak in history.leaks])
    return finished(f"Gitleaks scanned {commits} commits in {len(histories)} "
                    f"{'repository' if len(histories) == 1 else 'repositories'}", findings, gaps, [output],
                    {"commits": commits, "repositories": len(histories)})
