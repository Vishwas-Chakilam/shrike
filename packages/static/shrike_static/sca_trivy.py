"""Known vulnerabilities in locked dependencies, from Trivy's database."""

from __future__ import annotations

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
    relative_path,
    run_tool,
    unlocked,
    walk,
)

STEP = "sca.trivy"
TITLE = "Dependency check (Trivy)"


def _score(item: dict[str, Any]) -> float | None:
    """The CVSS v3 score from the source Trivy used for the severity, else from NVD or GitHub."""
    scores = item.get("CVSS") or {}
    for source in (item.get("SeveritySource"), "nvd", "ghsa"):
        if value := (scores.get(source) or {}).get("V3Score"):
            return float(value)
    return None


def _vulnerabilities(ctx: StepContext, results: list[dict[str, Any]]) -> Iterator[Vulnerability]:
    for result in results:
        file = relative_path(ctx, result["Target"])
        for item in result.get("Vulnerabilities") or [] if file else []:
            yield Vulnerability(
                scanner="trivy", package=item["PkgName"], version=item["InstalledVersion"],
                ecosystem=result.get("Type") or "", purl=(item.get("PkgIdentifier") or {}).get("PURL") or "",
                file=file or "", identifiers=[item["VulnerabilityID"], *(item.get("VendorIDs") or [])],
                title=item.get("Title") or "", severity=item.get("Severity") or "",
                fixed=item.get("FixedVersion") or None, cvss=_score(item), cwe=item.get("CweIDs") or [])


def run(ctx: StepContext) -> StepResult:
    tree = walk(ctx.target)
    offline = ctx.config.scan.offline
    gaps = [*tree.gaps(), *listed("Manifests without a lockfile, so their versions are unknown", unlocked(ctx, tree)),
            *listed("Only direct dependencies are listed in these files; indirect ones were not looked up",
                    [n for n in tree.files if REQUIREMENTS.search(n) or n.rsplit("/", 1)[-1] == "pom.xml"])]
    args = ["fs", "--scanners", "vuln", "--config", "", "--ignorefile", neutral(ctx, "trivyignore"),
            "--format", "json", "--include-dev-deps", "--disable-telemetry", "--skip-version-check",
            # Without this Trivy fetches from Maven repositories that the project's pom.xml names.
            "--offline-scan", "--timeout", "25m", *(f"--skip-dirs=**/{name}" for name in INSTALLED),
            *(["--skip-db-update", "--skip-java-db-update"] if offline else [])]
    try:
        report = run_tool(ctx, "trivy", args, "--output", STEP, "Check dependencies against Trivy's database", {0},
                          timeout_s=1600)
        if report.data is None:
            if offline and "cannot be specified on the first run" in report.stderr:
                return StepResult(status=StepStatus.BLOCKED, summary=f"{TITLE} needs a local database",
                                  reason="scan.offline is set and Trivy has no downloaded database. Fetch it once while "
                                         "online: trivy fs --download-db-only",
                                  coverage_gaps=gaps)
            raise crashed("trivy", report)
        # Results may also name configuration files, which infra.trivy handles.
        results = [r for r in report.data.get("Results") or [] if r.get("Class") == "lang-pkgs"]
        output = output_evidence(ctx, STEP, "trivy", [
            {"file": result["Target"], "type": result.get("Type"), "packages": len(result.get("Packages") or []),
             "vulnerabilities": [{key: item.get(key) for key in (
                 "VulnerabilityID", "VendorIDs", "PkgName", "InstalledVersion", "FixedVersion", "Severity",
                 "PrimaryURL")} for item in result.get("Vulnerabilities") or []]} for result in results])
        findings = dependency_findings(_vulnerabilities(ctx, results), output)
    except ToolFailure as error:
        return failure(TITLE, error, gaps)
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        return failure(TITLE, ToolFailure(f"trivy's report has an unexpected shape ({type(error).__name__})"), gaps)
    # Trivy says nothing at all about a lockfile it cannot parse, so compare with what is on disk.
    read = {result["Target"] for result in results}
    unread = [name for name in lockfiles(tree) if name not in read]
    gaps += listed("Dependency files Trivy reported nothing for (empty, unpinned, malformed or unsupported)", unread)
    if offline:
        gaps.append("Offline scan: advisories published after the local database was downloaded are missing")
    if not results:
        if unread:
            return failure(TITLE, ToolFailure("Trivy read no packages from any dependency file: "
                                              + ", ".join(unread[:5])), gaps)
        return no_lockfiles(ctx, TITLE, tree).model_copy(update={"coverage_gaps": gaps})
    packages = sum(len(result.get("Packages") or []) for result in results)
    return finished(f"Trivy checked {packages} packages in {len(results)} files", findings, gaps, [output],
                    {"packages": packages})
