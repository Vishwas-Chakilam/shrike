"""Remove what this scan created in Docker, and its copy of the project. Runs after cancelled scans too.

The application's logs go with its containers, so they are read first. They show what happened on the server when a
later step got an error.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from shrike.config import ConfigError, resolve
from shrike.context import StepContext
from shrike.contracts import Action, Decision, Finding, StepResult, StepStatus
from shrike.gateway import GatewayError, ToolUnavailable
from shrike.paths import discard, real
from shrike.redaction import mask_private_keys, redact, register_secret
from shrike.sandbox import Sandbox, built_images, cleanup
from shrike.sidecar.probe import disguises, mask

LOG_LINES = 50_000
LOG_BYTES = 20 * 1024 * 1024
LINE = 2000
TAIL = 200       # lines kept from the end, whatever they say
KEPT = 2000      # lines kept because they are near an error
AROUND = 40      # lines before and after a failed request that are shown with its finding
SECONDS = 2.0    # and at most this far away in time
COLOUR = re.compile(r"\x1b\[[0-9;]{0,20}m")
STAMP = re.compile(r"\d{4}-\d\d-\d\dT(\d\d):(\d\d):(\d\d\.\d{1,9})\S* ?")
ERROR = re.compile(r"(?i)traceback|exception|\berror|\bfatal\b|\bpanic\b|\bcritical\b|\bunhandled\b|[\" ]5\d\d\b")
REQUEST = re.compile(r"^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) (\S{1,2000}) HTTP/1\.1$", re.MULTILINE)
ANSWER = re.compile(r"^HTTP/1\.1 (5\d\d)\b", re.MULTILINE)


def run(ctx: StepContext) -> StepResult:
    gaps: list[str] = []
    saved: list[str] = []
    try:
        saved = _logs(ctx, gaps)
    except Exception as error:  # noqa: BLE001 - nothing may keep the containers from being removed
        gaps.append(f"The application's logs from the time of the tests were not kept ({type(error).__name__})")
    result = _containers(ctx)
    result.artifacts += saved
    result.coverage_gaps += gaps
    _leftovers(real(ctx.run_dir), result)
    # The copy holds whatever secrets the source holds, and nothing needs it once the containers are gone.
    folder = real(ctx.run_dir)
    try:
        discard(folder / "stage")
    except OSError:
        pass  # what is left is listed below
    if left := sorted(str(path) for path in folder.glob("stage*")):
        result.coverage_gaps.append(f"Shrike's copy of the project could not be deleted. Delete it yourself: {', '.join(left)}")
    return result


def _leftovers(folder: Path, result: StepResult) -> None:
    """Saved images, and a compose file with the user's settings. They only exist if Shrike was killed while using them."""
    try:
        (folder / "provision" / "compose.run.yaml").unlink(missing_ok=True)
        discard(folder / "images")
    except OSError:
        pass  # what is left is listed below
    if left := sorted(map(str, [*folder.glob("provision/compose.run.yaml"), *folder.glob("images*")])):
        result.coverage_gaps.append(f"Temporary files could not be deleted. Delete them yourself: {', '.join(left)}")


def _containers(ctx: StepContext) -> StepResult:
    sandbox = Sandbox(ctx.gateway, "environment")
    try:
        if not ctx.gateway.stopped():  # a cancelled scan may start nothing, not even this check
            sandbox.check()
        images = built_images(ctx.gateway)
        first = found = cleanup(ctx.gateway)
        for _ in range(2):  # look again: an empty listing is the proof that removal worked
            if not found:
                break
            found = cleanup(ctx.gateway)
        left = built_images(ctx.gateway)
    except ToolUnavailable as error:
        if ctx.app() is None and not _began(ctx):
            return StepResult(status=StepStatus.SKIPPED, summary="Nothing to clean up", reason=str(error))
        return StepResult(status=StepStatus.ERROR, summary="Sandbox containers may still be running",
                          reason=f"{error}. Remove containers named {ctx.gateway.network}-* once Docker is back")
    if found:
        return StepResult(status=StepStatus.ERROR, summary=f"{len(found)} sandbox containers could not be removed",
                          reason=f"Still present: {', '.join(found)}")
    # An image left behind only takes disk space, so say how to remove it rather than fail.
    gaps = [f"Images built for this scan remain. Remove them with: docker image rm {' '.join(left)}"] if left else []
    removed = len(set(images) - set(left))
    return StepResult(status=StepStatus.COMPLETED, coverage_gaps=gaps,
                      summary=f"Removed {len(first)} sandbox containers and {removed} images",
                      metrics={"containers_removed": len(first), "images_removed": removed})


def _began(ctx: StepContext) -> bool:
    """Was anything allowed that leaves containers or images behind? The application is recorded only once it answers, so
    after a crash before that, only the audit log knows. It has every permission from before the tool starts."""
    creating = {Action.RUN_ISOLATED.value, Action.BUILD_IMAGE.value}
    return any(row["event"] == f"policy.{Decision.ALLOW.value}" and json.loads(row["detail"]).get("action") in creating
               for row in ctx.store.audit_log(ctx.scan_id))


# --- the application's logs ----------------------------------------------------------------------


Line = tuple[float, str]  # second of the day, text


def _logs(ctx: StepContext, gaps: list[str]) -> list[str]:
    """Save each container's log and attach the matching part to findings about server errors."""
    app = ctx.app()
    if app is None or ctx.gateway.stopped():
        return []
    secrets, unknown = _secrets(ctx)
    if unknown:  # an earlier process handed them over, and the application may have logged them
        gaps.append("The application's logs from the time of the tests were not kept, because Shrike could not mask these "
                    f"values, which are not set in this terminal: {', '.join(unknown)}")
        return []
    sandbox = Sandbox(ctx.gateway, "environment")
    logs: dict[str, list[Line]] = {}
    saved = []
    for container in app.containers:
        suffix = container.removeprefix(f"{ctx.gateway.network}-")
        try:
            lines = _read(sandbox, container)
            if state := _stopped(sandbox, container):
                gaps.append(f"The container {suffix} was no longer running when the tests ended ({state}). Results from "
                            "after that moment say little about the application")
        except (GatewayError, OSError, subprocess.SubprocessError) as error:
            gaps.append(f"The log of {suffix} could not be read ({type(error).__name__})")
            continue
        logs[suffix] = lines
        evidence = ctx.evidence("container_log", f"Log of {suffix} from the time of the tests",
                                f"{suffix}-after-tests.log", _text(lines, _interesting(lines), secrets))
        saved.append(str(evidence.artifact))
    changed = [finding for finding in ctx.store.findings(ctx.scan_id) if _link(ctx, finding, logs, secrets)]
    ctx.store.update_findings(ctx.scan_id, changed)
    return saved


def _secrets(ctx: StepContext) -> tuple[list[str], list[str]]:
    """Spellings of the values the application was given, and the names of those this process cannot find out.

    This may be another process than the one that handed them over, if the scan was resumed.
    """
    unknown: list[str] = []

    def value(name: str, reference: str) -> str:
        try:
            found = resolve(reference) or ""
        except ConfigError:
            found = ""
        if not found:
            unknown.append(name)
        return found

    state = ctx.run_dir / "state" / "app_settings.json"
    names = json.loads(state.read_text(encoding="utf-8")).get("variables") or [] if state.is_file() else []
    known = [text for name in names if not re.fullmatch(  # masking "production" would only spoil the log
        r"[a-z]{1,16}|\d{1,6}", text := value(str(name), os.environ.get(str(name), "")))]
    if account := ctx.config.test_account:
        known.append(value("test_account.password", account.password))
    for text in known:
        register_secret(text)
    return [item for text in known for item in disguises(text) if len(item) > 3], unknown


def _read(sandbox: Sandbox, container: str) -> list[Line]:
    """The end of a container's log in the order it was written. Docker's raw copy on disk is emptied at once."""
    outcome = sandbox.docker(["logs", "--timestamps", "--tail", str(LOG_LINES), container], "Collect the log of the tests")
    lines: list[tuple[str, str]] = []
    for path in map(Path, (outcome.stdout_path, outcome.stderr_path)):
        with path.open("rb") as stream:
            stream.seek(max(0, path.stat().st_size - LOG_BYTES))
            text = COLOUR.sub("", stream.read().decode("utf-8", "replace"))
        path.write_text("(moved to the evidence folder, with secrets masked)\n", encoding="utf-8")
        lines += [(match[0], line[match.end():]) for line in text.split("\n") if (match := STAMP.match(line))]
    lines.sort(key=lambda line: line[0])  # Docker's stamps have a fixed width; the sort keeps equal ones in order
    # Whole keys are masked before anything is cut, because half a key is no longer recognisable.
    texts = mask_private_keys("\n".join(text for _, text in lines), keep_lines=True).split("\n")
    seconds = [_second(stamp) for stamp, _ in lines]
    return list(zip(seconds, texts, strict=True)) if lines else []


def _second(stamp: str) -> float:
    match = STAMP.match(stamp)
    return int(match[1]) * 3600 + int(match[2]) * 60 + float(match[3]) if match else 0.0


def _stopped(sandbox: Sandbox, container: str) -> str:
    outcome = sandbox.docker(["inspect", "--format", "{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}",
                              container], "Check whether the container still runs")
    status, _, rest = Path(outcome.stdout_path).read_text(encoding="utf-8").strip().partition(" ")
    if status not in {"exited", "dead", "restarting"}:
        return ""
    code, _, killed = rest.partition(" ")
    return "out of memory" if killed == "true" else f"exit code {code}"


def _interesting(lines: list[Line]) -> list[int]:
    """The end of the log, and the surroundings of errors: a crash is easily buried under thousands of requests."""
    chosen: set[int] = set()
    until = -1  # inside a trace
    for number, (_, text) in enumerate(lines):
        if ERROR.search(text[:LINE]):
            chosen |= {number - 2, number - 1, number}
            until = number + 40
        elif number <= until:
            chosen.add(number)
            if not text.startswith((" ", "\t")):  # traces are indented; the line after one names the error
                until = -1
        if len(chosen) > KEPT:
            break
    return sorted({number for number in chosen if number >= 0} | set(range(max(0, len(lines) - TAIL), len(lines))))


def _text(lines: list[Line], chosen: list[int], secrets: list[str]) -> str:
    shown, last = [], -1
    for number in chosen:
        if number > last + 1:
            shown.append(f"... {number - last - 1} lines left out ...")
        shown.append(lines[number][1])
        last = number
    text = redact(mask("\n".join(shown), secrets))
    return "\n".join(line[:LINE] for line in text.split("\n")) + "\n"


def _link(ctx: StepContext, finding: Finding, logs: dict[str, list[Line]], secrets: list[str]) -> bool:
    """Attach the log around the failed request a finding shows. Nothing is attached unless the log names that request."""
    failed = _failed_request(ctx, finding)
    name = f"server-log/{finding.fingerprint[:20]}.txt"
    if failed is None or any(item.artifact == f"evidence/{name}" for item in finding.evidence):
        return False
    method, path, status = failed
    place = re.compile(rf"(?<![\w/.%-]){re.escape(path)}(?![\w/.%?&=-])")
    for suffix, lines in logs.items():
        for number in range(len(lines) - 1, -1, -1):
            second, text = lines[number]
            text = text[:LINE]
            if path not in text or method not in text or not place.search(text):
                continue
            answered = re.search(rf"(?<![\d.:]){status}(?![\d.:])", text.replace(path, ""))
            if not answered and "xception on " not in text:  # Flask logs "Exception on /path [GET]" without a status
                continue
            same = f"method, address and status {status}" if answered else "method and address that raised an exception"
            near = [at for at in range(max(0, number - AROUND), min(len(lines), number + AROUND + 1))
                    if abs(lines[at][0] - second) <= SECONDS]
            finding.evidence.append(ctx.evidence(
                "container_log", f"Log of {suffix} around a request with the same {same}. "
                "Lines of other requests may be among them", name, _text(lines, near, secrets)))
            return True
    return False


def _failed_request(ctx: StepContext, finding: Finding) -> tuple[str, str, str] | None:
    """(method, path, status) from the stored HTTP exchange, if the server answered with an error of its own."""
    base = real(ctx.run_dir)
    for item in finding.evidence:
        if item.kind != "http" or not item.artifact:
            continue
        path = real(base / item.artifact)
        if not path.is_relative_to(base) or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")[:100_000]
        request = REQUEST.search(text)
        answer = ANSWER.search(text, request.end()) if request else None
        following = REQUEST.search(text, request.end()) if request else None
        if request and answer and (following is None or following.start() > answer.start()):
            return request[1], request[2], answer[1]
    return None
