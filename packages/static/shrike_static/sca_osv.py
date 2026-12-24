"""Known vulnerabilities in locked dependencies, from the OSV database."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from shrike.context import StepContext
from shrike.contracts import StepResult, StepStatus
from shrike_static.scanning import (
    INSTALLED,
    REQUIREMENTS,
    ToolFailure,
    Vulnerability,
    crashed,
    dependency_findings,
    failure,
    finished,
    listed,
    lockfiles,
    neutral,
    no_lockfiles,
    output_evidence,
    read_text,
    relative_path,
    run_tool,
    unlocked,
    walk,
)

STEP = "sca.osv"
TITLE = "Dependency check (OSV)"
NO_PACKAGES, GENERAL_ERROR = 128, 127
PROBLEM = re.compile(r"Error during extraction: \(extracting as ([\w/]+)\) (.*?): could not extract")


def _band(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def _pinned(ctx: StepContext, file: str, name: str) -> bool:
    """OSV treats `pkg>=1.0` in requirements.txt as version 1.0, which may not be what is installed."""
    if not REQUIREMENTS.search(file):
        return True
    spelled = re.sub(r"[-_.]+", "[-_.]+", re.escape(name).replace("\\", ""))
    return bool(re.search(rf"(?im)^\s*{spelled}\s*(?:\[[^\]]*\])?\s*===?", read_text(ctx, file)))


def _fixed(vulnerabilities: list[dict[str, Any]], name: str) -> str | None:
    versions: dict[str, None] = {}
    for item in vulnerabilities:
        for affected in item.get("affected") or []:
            if (affected.get("package") or {}).get("name", "").lower() != name.lower():
                continue  # an advisory may also cover forks and repackaged copies
            for span in affected.get("ranges") or []:
                if span.get("type") != "GIT":  # those are commit hashes
                    versions |= {event["fixed"]: None for event in span.get("events") or [] if "fixed" in event}
    return ", ".join(versions) or None


def _vulnerabilities(ctx: StepContext, results: list[dict[str, Any]]) -> Iterator[Vulnerability]:
    for source in results:
        file = relative_path(ctx, source["source"]["path"])
        if file is None:
            continue
        for entry in source["packages"]:
            package = entry["package"]
            by_id = {item["id"]: item for item in entry.get("vulnerabilities") or []}
            # A group is one vulnerability under several names, such as PYSEC and GHSA.
            for group in entry.get("groups") or []:
                members = [by_id[i] for i in group["ids"] if i in by_id]
                details = [item.get("database_specific") or {} for item in members]
                score = float(group["max_severity"]) if group.get("max_severity") else None
                stated = next((d["severity"] for d in details if isinstance(d.get("severity"), str)), "")
                if any(i.startswith("MAL-") for i in group["ids"]):
                    stated = "critical"  # the package itself is malware
                pinned = _pinned(ctx, file, package["name"])
                yield Vulnerability(
                    scanner="osv-scanner", package=package["name"], version=package["version"],
                    ecosystem=package["ecosystem"], purl=package.get("purl") or "", file=file,
                    identifiers=[*group["ids"], *(group.get("aliases") or [])],
                    title=next((item["summary"] for item in members if item.get("summary")), ""),
                    severity=stated or (_band(score) if score is not None else ""), cvss=score,
                    fixed=_fixed(members, package["name"]),
                    cwe=[c for d in details for c in d.get("cwe_ids") or []],
                    note="" if pinned else "Only a version range is declared, so its lowest version was checked.")


def run(ctx: StepContext) -> StepResult:
    tree = walk(ctx.target)
    offline = ctx.config.scan.offline
    gaps = [*tree.gaps(), *listed("Manifests without a lockfile, so their versions are unknown", unlocked(ctx, tree)),
            *listed("Only direct dependencies are listed in these files; indirect ones were not looked up",
                    [n for n in tree.files if REQUIREMENTS.search(n) or n.rsplit("/", 1)[-1] == "pom.xml"])]
    args = ["scan", "source", "--recursive", "--no-ignore", "--config", neutral(ctx, "osv-scanner.toml"),
            # Resolving would ask registries that the project itself names.
            "--no-resolve", "--all-packages", "--format", "json", "--verbosity", "warn",
            *(f"--x-exclude={folder}" for folder in INSTALLED)]
    try:
        report = run_tool(ctx, "osv-scanner", [*args, *(["--offline"] if offline else [])], "--output-file", STEP,
                          "Check dependencies against the OSV database", {0, 1, GENERAL_ERROR})
        broken = [f"{match[2]} ({match[1]})" for match in PROBLEM.finditer(report.stderr)]
        gaps += listed("Dependency files OSV-Scanner could not read", broken)
        if report.exit_code == GENERAL_ERROR:
            if offline and "offline version" in report.stderr:
                return StepResult(status=StepStatus.BLOCKED, summary=f"{TITLE} needs a local database",
                                  reason="scan.offline is set and OSV-Scanner has no downloaded database for these "
                                         "ecosystems. Fetch it once while online: osv-scanner scan source "
                                         "--recursive --no-resolve --offline-vulnerabilities "
                                         "--download-offline-databases <project>",
                                  coverage_gaps=gaps)
            # One unreadable lockfile also gives this code although the others were checked. Anything else in the
            # log, such as a failed database lookup, means the results cannot be trusted.
            messages = [line for line in report.stderr.splitlines() if line.strip()]
            if not broken or not all(PROBLEM.search(line) for line in messages):
                raise crashed("osv-scanner", report)
        if report.data is None:
            if report.exit_code == NO_PACKAGES and not broken and "Error during" not in report.stderr:
                if present := lockfiles(tree):
                    gaps += listed("Dependency files in which OSV-Scanner found no packages", present)
                return no_lockfiles(ctx, TITLE, tree).model_copy(update={"coverage_gaps": gaps})
            raise crashed("osv-scanner", report)
        results = [item for item in report.data["results"] or [] if relative_path(ctx, item["source"]["path"])]
        output = output_evidence(ctx, STEP, "osv-scanner", [
            {"file": relative_path(ctx, source["source"]["path"]), "package": entry["package"],
             "groups": entry.get("groups") or []} for source in results for entry in source["packages"]])
        findings = dependency_findings(_vulnerabilities(ctx, results), output)
    except ToolFailure as error:
        return failure(TITLE, error, gaps)
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        return failure(TITLE, ToolFailure(f"osv-scanner's report has an unexpected shape ({type(error).__name__})"),
                       gaps)
    read = {relative_path(ctx, source["source"]["path"]) for source in results}
    gaps += listed("Dependency files with no packages reported (empty, unpinned or unsupported)",
                   [name for name in lockfiles(tree) if name not in read])
    if offline:
        gaps.append("Offline scan: advisories published after the local database was downloaded are missing")
    packages = sum(len(source["packages"]) for source in results)
    if not packages:
        return failure(TITLE, ToolFailure("osv-scanner found dependency files but read no packages from them"), gaps)
    return finished(f"OSV-Scanner checked {packages} packages", findings, gaps, [output], {"packages": packages})
