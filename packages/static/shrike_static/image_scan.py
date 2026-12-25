"""Known flaws in the packages inside the application's container images, from Trivy's database.

Docker writes each image to a file in the run folder and Trivy reads that file, so Trivy never talks to Docker or to a
registry. The file is deleted straight away. Flaws are grouped: one finding per package, because a single base image
can easily have hundreds. System packages that have no update yet share one finding, because nobody can act on them.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from shrike.context import StepContext
from shrike.contracts import Confidence, Evidence, Finding, Severity, StepResult, StepStatus, fingerprint_of
from shrike.gateway import Denied
from shrike.paths import discard, real
from shrike.redaction import redact
from shrike.sandbox import Sandbox, tail
from shrike_static.sca_trivy import score
from shrike_static.scanning import (
    AGENT,
    ToolFailure,
    canonical_id,
    crashed,
    failure,
    finished,
    listed,
    neutral,
    output_evidence,
    package_key,
    run_tool,
    severity_of,
)

STEP = "image.scan"
TITLE = "Container image check"
MAX_IMAGE = 4 * 1024 ** 3
MAX_IMAGES = 10
SHOWN = 15


@dataclass
class Used:
    """One entry of provision/used.json, which env.provision writes."""

    service: str
    image: str
    by_shrike: bool = False
    built: bool = False
    bases: list[str] = field(default_factory=list)


@dataclass
class Flaw:
    advisory: str
    severity: Severity
    title: str
    fixed: str
    cvss: float | None
    cwe: list[str]
    service: str
    base: str  # the base image that brought the package in, if its layers prove it


@dataclass
class Group:
    """All flaws of one package. Distributions build several packages from one source, with the same flaws."""

    system: bool
    kind: str
    package: str
    version: str
    flaws: list[Flaw] = field(default_factory=list)
    installed: set[str] = field(default_factory=set)


class Scan:
    def __init__(self, ctx: StepContext) -> None:
        self.ctx = ctx
        self.sandbox = Sandbox(ctx.gateway, AGENT)
        self.folder = real(ctx.run_dir) / "images"
        self.groups: dict[tuple[str, ...], Group] = {}
        self.gaps: list[str] = []
        self.packages = 0
        self.shrikes_base = 0
        self.known: set[tuple[str, ...]] = set()  # flaws that the dependency checks already report
        self.reported = {item.fingerprint for item in ctx.store.findings(ctx.scan_id) if item.category == "SCA"}
        self.raw: list[dict[str, Any]] = []

    def _inspect(self, image: str, template: str) -> str | None:
        outcome = self.sandbox.docker(["image", "inspect", "--format", template, image], f"Look at image {image}")
        return None if outcome.exit_code else tail(outcome.stdout_path, 200_000).strip()

    def _base_layers(self, used: Used) -> dict[str, str]:
        """layer -> base image, for bases that are on this computer. Matching layers prove where a package is from."""
        layers: dict[str, str] = {}
        for base in used.bases[:5]:
            try:
                for layer in json.loads(self._inspect(base, "{{json .RootFS.Layers}}") or "[]") or []:
                    layers.setdefault(layer, base)
            except (ValueError, Denied):  # a name taken from a Dockerfile may be anything
                continue
        return layers

    def examine(self, used: Used) -> bool:
        """False if the image is too large. Raises ToolFailure."""
        size = self._inspect(used.image, "{{.Size}}")
        if size is None or not size.isdigit():
            raise ToolFailure(f"the image of {used.service} is no longer there")
        if int(size) > MAX_IMAGE:
            self.gaps.append(f"The image of {used.service} is larger than {MAX_IMAGE // 1024 ** 3} GiB and was not examined")
            return False
        file = self.folder / "image.tar"
        discard(self.folder)
        self.folder.mkdir(parents=True)
        try:
            outcome = self.sandbox.docker(["image", "save", "--output", str(file), used.image],
                                          f"Copy the image of {used.service} for Trivy", 900)
            if outcome.exit_code or outcome.timed_out:
                raise ToolFailure(f"the image of {used.service} could not be saved: "
                                  f"{redact(tail(outcome.stderr_path, 400)).strip() or 'it took too long'}")
            report = self._trivy(used, file)
        finally:
            discard(self.folder)
        self._read(used, report)
        return True

    def _trivy(self, used: Used, file: Path) -> dict[str, Any]:
        offline = ["--skip-db-update", "--skip-java-db-update"] if self.ctx.config.scan.offline else []
        report = run_tool(self.ctx, "trivy", [
            "image", "--cache-backend", "memory", "--scanners", "vuln", "--config", "", "--ignorefile",
            neutral(self.ctx, "trivyignore-image"), "--format", "json", "--disable-telemetry", "--skip-version-check",
            "--offline-scan", "--timeout", "20m", *offline],
            "--output", STEP, f"Check the image of {used.service} against Trivy's database", {0},
            subject=["--input", str(file)])
        if not isinstance(report.data, dict):
            raise crashed("trivy", report)
        return report.data

    def _read(self, used: Used, report: dict[str, Any]) -> None:
        results = [item for item in report.get("Results") or [] if item.get("Class") in {"os-pkgs", "lang-pkgs"}]
        system = (report.get("Metadata") or {}).get("OS") or {}
        name = f"{system.get('Family', '')} {system.get('Name', '')}".strip()
        if not name:
            self.gaps.append(f"The image of {used.service} has no list of system packages, so only libraries were checked")
        elif system.get("EOSL"):
            self.gaps.append(f"{name} in the image of {used.service} no longer gets security updates, so newer flaws in it "
                             "are missing from this list. Move to a supported release")
        layers = self._base_layers(used)
        for result in results:
            sources = {item.get("ID"): item for item in result.get("Packages") or []}
            self.packages += len(result.get("Packages") or [])
            for item in result.get("Vulnerabilities") or []:
                self._add(used, result, item, layers.get((item.get("Layer") or {}).get("DiffID", ""), ""), sources)
        self.raw.append({"service": used.service, "system": name, "results": [
            {"type": item.get("Type"), "packages": len(item.get("Packages") or []), "vulnerabilities": [
                {key: flaw.get(key) for key in ("VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion",
                                                "Severity", "Status")}
                for flaw in item.get("Vulnerabilities") or []]} for item in results]})

    def _add(self, used: Used, result: dict[str, Any], item: dict[str, Any], base: str,
             sources: dict[Any, dict[str, Any]]) -> None:
        system = result["Class"] == "os-pkgs"
        package, version, kind = item["PkgName"], item.get("InstalledVersion") or "", result.get("Type") or ""
        advisory = canonical_id([item["VulnerabilityID"], *(item.get("VendorIDs") or [])])
        # Without a Dockerfile in the project, the base image is Shrike's choice and says nothing about the project.
        # What Shrike's own Dockerfile adds comes from language package managers only.
        if used.by_shrike and (system or base):
            self.shrikes_base += 1
            return
        key: tuple[str, ...]
        if system:
            source = sources.get(item.get("PkgID")) or {}
            key = ("system", kind, source.get("SrcName") or package,
                   "-".join(filter(None, (source.get("SrcVersion"), source.get("SrcRelease")))) or version)
        else:
            key = package_key((item.get("PkgIdentifier") or {}).get("PURL") or "", package, kind, version)
            if fingerprint_of("sca", *key, advisory) in self.reported:
                self.known.add((*key, advisory))
                return
            key = ("library", *key)
        group = self.groups.setdefault(key, Group(system, kind, key[2] if system else package, key[3] if system else version))
        group.installed.add(package)
        if not any(flaw.advisory == advisory and flaw.service == used.service for flaw in group.flaws):
            group.flaws.append(Flaw(advisory, severity_of(item.get("Severity")), item.get("Title") or advisory,
                                    item.get("FixedVersion") or "", score(item), sorted(set(item.get("CweIDs") or [])),
                                    used.service, base))

    def findings(self, evidence: Evidence) -> Iterator[Finding]:
        waiting = {key: group for key, group in self.groups.items()
                   if group.system and not any(flaw.fixed for flaw in group.flaws)}
        if waiting:
            yield self._without_update(list(waiting.values()), evidence)
        for key, group in self.groups.items():
            if key in waiting:
                continue
            flaws = sorted({flaw.advisory: flaw for flaw in group.flaws}.values(),
                           key=lambda flaw: (-flaw.severity.rank, -(flaw.cvss or 0), flaw.advisory))
            worst = flaws[0]
            services = sorted({flaw.service for flaw in group.flaws})
            bases = sorted({flaw.base for flaw in group.flaws if flaw.base})
            counts = Counter(flaw.severity for flaw in flaws)
            summary = ", ".join(f"{counts[level]} {level.value}" for level in Severity if counts[level])
            fixes = sorted({flaw.fixed for flaw in flaws if flaw.fixed})
            solved = sum(bool(flaw.fixed) for flaw in flaws)
            what = worst.title if len(flaws) == 1 else f"{len(flaws)} known flaws"
            others = sorted(group.installed - {group.package})
            impact = [f"Image of {', '.join(services)}. {summary.capitalize()}: "
                      + "; ".join(f"{flaw.advisory} ({flaw.severity.value})" for flaw in flaws[:SHOWN])
                      + (f" and {len(flaws) - SHOWN} more, listed in the evidence" if len(flaws) > SHOWN else "")]
            if others:
                impact.append(f"Installed as {', '.join(others[:10])}")
            if bases:
                impact.append(f"It comes from the base image {', '.join(bases)}")
            if not solved:
                advice = ("No fixed version is listed yet. Remove the package if the application does not need it, or use a "
                          "smaller base image")
            else:
                how = "Rebuild the image on a current base image, or update the package in the Dockerfile" \
                    if group.system or bases else f"Update {group.package} where the image is built"
                advice = f"{how}. Fixes exist for {solved} of {len(flaws)}: {', '.join(fixes[:5])}"
            yield Finding(
                # The image's own name holds the scan id, so it must not become part of the identity.
                fingerprint=fingerprint_of("image", *key), category="SCA", severity=worst.severity,
                title=f"{group.package} {group.version} in a container image: {what}"[:300], confidence=Confidence.HIGH,
                status_reason="Trivy read the installed version from the image. Whether the vulnerable code is reachable "
                              "was not assessed.",
                scanner="trivy", rule_id="image-system-package" if group.system else "image-library", cwe=worst.cwe,
                owasp=["A06:2021 - Vulnerable and Outdated Components"], cvss=worst.cvss, package=group.package,
                package_version=group.version, fixed_version=fixes[0] if len(fixes) == 1 and solved == len(flaws) else None,
                advisory=worst.advisory, impact=redact(". ".join(impact)), recommendation=redact(advice),
                evidence=[evidence])

    @staticmethod
    def _without_update(groups: list[Group], evidence: Evidence) -> Finding:
        """Rated low: there is nothing to install. The advisories' own ratings are stated, so nobody is misled."""
        worst = {id(group): max(group.flaws, key=lambda flaw: flaw.severity.rank).severity for group in groups}
        groups = sorted(groups, key=lambda group: (-worst[id(group)].rank, group.package))
        counts = Counter(worst.values())
        rated = ", ".join(f"{counts[level]} {level.value}" for level in Severity if counts[level])
        services = sorted({flaw.service for group in groups for flaw in group.flaws})
        bases = sorted({flaw.base for group in groups for flaw in group.flaws if flaw.base})
        named = "; ".join(f"{group.package} {group.version} ({worst[id(group)].value})" for group in groups[:SHOWN])
        more = f" and {len(groups) - SHOWN} more, listed in the evidence" if len(groups) > SHOWN else ""
        some = "1 system package" if len(groups) == 1 else f"{len(groups)} system packages"
        return Finding(
            fingerprint=fingerprint_of("image", "no-update", *services), category="SCA", severity=Severity.LOW,
            title=f"{some} in a container image with known flaws and no update yet", confidence=Confidence.HIGH,
            status_reason="Trivy read the installed versions from the image. Whether the vulnerable code is reachable was "
                          "not assessed.",
            scanner="trivy", rule_id="image-no-update", owasp=["A06:2021 - Vulnerable and Outdated Components"],
            impact=redact(f"Image of {', '.join(services)}. Packages by the rating of their worst advisory: {rated}. Shrike "
                          f"rates them low together, because no update can be installed: {named}{more}"
                          + (f". Base image: {', '.join(bases)}" if bases else "")),
            recommendation="Use a smaller base image, or remove the packages that the application does not need. Rebuild "
                           "regularly, so that updates arrive when the distribution publishes them",
            evidence=[evidence])


def _used(ctx: StepContext) -> list[Used]:
    record = ctx.run_dir / "provision" / "used.json"
    return [Used(**item) for item in json.loads(record.read_text(encoding="utf-8"))] if record.is_file() else []


def run(ctx: StepContext) -> StepResult:
    if ctx.options.get("target_url"):
        return StepResult(status=StepStatus.SKIPPED, summary=f"{TITLE}: nothing to check",
                          reason="A URL was given, so the images behind it are not available to Shrike")
    used = _used(ctx)
    images = [item for item in {item.image: item for item in used}.values() if item.built or not item.by_shrike]
    if not images:
        return StepResult(status=StepStatus.SKIPPED, summary=f"{TITLE}: nothing to check",
                          reason="env.provision built or started no image of the project; see its result")
    scan = Scan(ctx)
    scan.gaps += listed("Images not examined, because Shrike chose them as stand-ins for the project's data stores",
                        [item.image for item in used if item.by_shrike and not item.built])
    scan.gaps += listed(f"Only {MAX_IMAGES} images are examined; left out", [item.service for item in images[MAX_IMAGES:]])
    done, problems = [], []
    try:
        for item in images[:MAX_IMAGES]:
            try:
                if scan.examine(item):
                    done.append(item.service)
            except ToolFailure as error:
                problems.append(f"{item.service}: {error}")
        evidence = output_evidence(ctx, STEP, "trivy", scan.raw)
        findings = list(scan.findings(evidence))
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        return failure(TITLE, ToolFailure(f"trivy's report has an unexpected shape ({type(error).__name__})"), scan.gaps)
    if scan.shrikes_base:
        scan.gaps.append(f"{scan.shrikes_base} flaws in the base image are not listed, because Shrike chose that image: the "
                         "project has no Dockerfile. The image used in production was not examined")
    if ctx.config.scan.offline:
        scan.gaps.append("Offline scan: advisories published after the local database was downloaded are missing")
    if problems:
        return failure(TITLE, ToolFailure("; ".join(problems)), scan.gaps).model_copy(update={"findings": findings})
    if not done:
        return StepResult(status=StepStatus.UNSUPPORTED, summary=f"{TITLE}: no image could be examined",
                          reason="Every image is over the size limit", coverage_gaps=scan.gaps)
    flaws = sum(len({flaw.advisory for flaw in group.flaws}) for group in scan.groups.values())
    also = f" ({len(scan.known)} more are already reported by the dependency checks)" if scan.known else ""
    return finished(f"Trivy checked {scan.packages} packages in {len(done)} image{'' if len(done) == 1 else 's'} and "
                    f"found {flaws} flaws{also}", findings, scan.gaps, [evidence],
                    {"images": done, "packages": scan.packages, "flaws": flaws, "already_reported": len(scan.known)})
