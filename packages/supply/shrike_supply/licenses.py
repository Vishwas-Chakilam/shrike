"""Licences of the project's dependencies, compared with a policy. Information for a person to judge, not legal advice."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from shrike.context import StepContext
from shrike.contracts import (
    Confidence,
    Evidence,
    Finding,
    FindingKind,
    ReportSection,
    StepResult,
    StepStatus,
    fingerprint_of,
)
from shrike.discovery.files import clean
from shrike_supply.installed import python_key, python_licences
from shrike_supply.policy import FILE, Policy, PolicyError, load_policy
from shrike_supply.project import gaps, listed, walk
from shrike_supply.spdx import Class, classify
from shrike_supply.trivy import ToolFailure, failure, in_project, nothing_read, run_trivy

STEP = "supply.licenses"
TITLE = "Licences"
MAX_ROWS = 500
NOTE = ("Shrike gives information, not legal advice. Licences are shown as the packages declare them; nobody compared them "
        "with the packages' files. The classes are Shrike's own simplification.")
EFFECT = {
    Class.PERMISSIVE: "Your policy asks to be told about this licence.",
    Class.WEAK: "Changes to the package itself usually have to be published under its licence.",
    Class.UNKNOWN: "Without a known licence there may be no permission to use the package at all.",
    Class.STRONG: "If you give others a product that includes this package, the licence may require you to offer them the "
                  "product's source code under the same terms.",
    Class.NETWORK: "The licence may require you to offer the product's source code to others, even if they only use it over a "
                   "network.",
    Class.RESTRICTED: "The licence limits some uses, such as commercial or competing ones.",
}


@dataclass
class Package:
    ecosystem: str
    name: str
    version: str
    licence: str  # as declared, "" if nothing was
    several: bool  # more than one licence was listed, without saying how they combine
    dev: bool
    files: set[str] = field(default_factory=set)
    kind: Class = Class.UNKNOWN
    decision: str = ""

    @property
    def label(self) -> str:
        return f"{self.name} {self.version}"


def _ecosystem(item: dict[str, Any], kind: str) -> str:
    purl = str((item.get("Identifier") or {}).get("PURL") or "")
    return clean(purl[4:].partition("/")[0] if purl.startswith("pkg:") else kind, 40).lower()


def _packages(ctx: StepContext, results: list[dict[str, Any]]) -> tuple[list[Package], set[str]]:
    """Every dependency once per version and licence, and the files they come from."""
    found: dict[tuple[str, ...], Package] = {}
    read = set()
    for result in results:
        if result.get("Class") != "lang-pkgs" or not (file := in_project(ctx, result["Target"])):
            continue
        read.add(file)
        for item in result.get("Packages") or []:
            if item.get("Relationship") in {"root", "workspace"}:
                continue  # the project itself
            names = list(dict.fromkeys(str(name).strip() for name in item.get("Licenses") or [] if str(name).strip()))
            # Composer defines a list as a choice. Elsewhere it is unclear, and "all of them" errs on the strict side.
            joined = (" OR " if result.get("Type") == "composer" else " AND ").join(
                f"({name})" for name in names) if len(names) > 1 else "".join(names)
            package = Package(_ecosystem(item, str(result.get("Type") or "")), clean(item["Name"], 200),
                              clean(item.get("Version") or "", 80), joined,
                              len(names) > 1 and result.get("Type") != "composer", bool(item.get("Dev")))
            kept = found.setdefault((package.ecosystem, package.name, package.version, package.licence), package)
            kept.dev = kept.dev and package.dev  # needed by the product in one place is needed by the product
            kept.files.add(file)
    return list(found.values()), read


def _decide(package: Package, policy: Policy) -> bool:
    """Record what the policy says about a package. True if it deserves a finding."""
    severity = policy.severity(package.kind)
    if reason := policy.accepted.get(f"{package.ecosystem}/{package.name}".lower()):
        package.decision = f"Accepted by you: {clean(reason, 200)}"
    elif package.kind is Class.UNKNOWN and not severity:
        package.decision = "Not known. Look it up"
    elif not severity:
        package.decision = "Nothing to report"
    elif package.dev and not policy.dev_dependencies:
        package.decision = "Not reported: used only for development"
    else:
        package.decision = f"Reported as {severity.value}"
        return True
    return False


def _finding(items: list[Package], policy: Policy, evidence: Evidence) -> Finding:
    first = items[0]
    versions = ", ".join(sorted({item.version for item in items})[:10])
    files = sorted({name for item in items for name in item.files})
    licence = clean(first.licence, 200) or "no licence given"
    severity = policy.severity(first.kind)
    assert severity is not None  # _decide() chose these packages because the policy has a severity for them
    return Finding(
        fingerprint=fingerprint_of(STEP, first.ecosystem, first.name, first.licence), kind=FindingKind.NONFUNCTIONAL,
        category="LICENSE", title=f"{first.name} is under {licence} ({first.kind.label})"[:300], severity=severity,
        confidence=Confidence.MEDIUM if first.several or first.kind is Class.UNKNOWN else Confidence.HIGH,
        status_reason="The package declares this licence, and the policy asks for a finding. Whether it matters depends on how "
                      "the product uses and distributes the package"
                      + ("; the package lists several licences without saying how they combine." if first.several else "."),
        scanner="trivy", rule_id=f"licence-{first.kind.value.replace('_', '-')}", file=files[0], package=first.name,
        package_version=versions,
        impact=EFFECT[first.kind] + (f" Also in {', '.join(files[1:10])}." if files[1:] else ""),
        recommendation="Ask whoever is responsible for licences. Replace the package, get other terms from its authors, or "
                       f"record the decision under `accepted` in {FILE} as {first.ecosystem}/{first.name}. "
                       "This is information, not legal advice.",
        evidence=[evidence])


def _sections(ctx: StepContext, packages: list[Package], own: bool) -> list[str]:
    counts = Counter(package.kind for package in packages)
    order = sorted(packages, key=lambda item: (not item.decision.startswith("Reported"), -item.kind.rank, item.name, item.version))
    source = f"your own policy, {FILE}" if own else "Shrike's default policy for proprietary products"
    return [
        ctx.save(f"sections/{STEP}/01-classes", ReportSection(
            title="Licences by class", introduction=f"Compared with {source}.", columns=["Class", "Packages", "What it can mean"],
            rows=[[kind.label, str(counts[kind]), "Usually only asks for notices to be kept"
                   if kind is Class.PERMISSIVE else EFFECT[kind]] for kind in reversed(Class) if counts[kind]], note=NOTE)),
        ctx.save(f"sections/{STEP}/02-packages", ReportSection(
            title="Licences of dependencies", columns=["Package", "Ecosystem", "Licence", "Class", "Used for", "Found in", "Result"],
            rows=[[item.label, item.ecosystem, clean(item.licence, 200) or "not given", item.kind.label,
                   "development" if item.dev else "product or not stated",
                   clean(", ".join(sorted(item.files)[:3]), 300), item.decision]
                  for item in order[:MAX_ROWS]],
            note=(f"{len(order) - MAX_ROWS} more packages are only in the evidence file. " if len(order) > MAX_ROWS else "") + NOTE))]





def run(ctx: StepContext) -> StepResult:
    project = walk(ctx.target)
    missing = gaps(project, set())
    try:
        policy, own = load_policy(ctx.store.root)
    except PolicyError as error:
        return StepResult(status=StepStatus.BLOCKED, summary=f"{TITLE}: the policy cannot be used", reason=clean(error, 600),
                          coverage_gaps=missing)
    try:
        report = run_trivy(ctx, STEP, ["--format", "json", "--scanners", "license"], "Read the licences of dependencies")
        packages, read = _packages(ctx, report.get("Results") or [])
    except ToolFailure as error:
        return failure(TITLE, str(error), missing)
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        return failure(TITLE, f"Trivy's report has an unexpected shape ({type(error).__name__})", missing)
    missing = gaps(project, read)
    if not packages:
        return nothing_read(TITLE, project, read, missing)

    silent = [item for item in packages if item.ecosystem == "pypi" and not item.licence]
    stated = python_licences(project, {python_key(item.name, item.version) for item in silent})
    for item in silent:
        item.licence = stated.get(python_key(item.name, item.version), "")
        item.several = ") AND (" in item.licence
    reported: dict[tuple[str, str, str], list[Package]] = {}
    for item in packages:
        item.kind = classify(item.licence, policy.classes)
        if _decide(item, policy):
            reported.setdefault((item.ecosystem, item.name, item.licence), []).append(item)

    unknown = [item for item in packages if item.kind is Class.UNKNOWN]
    open_questions = [item for item in unknown if not item.decision.startswith("Accepted")]
    missing = [*listed("No licence is stated for these packages, so nobody checked them",
                       [f"{item.label} in {min(item.files)}" for item in open_questions if not item.licence]),
               *listed("The licence of these packages is not one Shrike knows. Read it yourself",
                       [f"{item.label}: {item.licence[:80]}" for item in open_questions if item.licence]), *missing]
    evidence = ctx.evidence("scanner_output", "Licences as declared", f"{STEP}/packages.json", json.dumps([
        {"package": item.name, "version": item.version, "ecosystem": item.ecosystem, "licence": item.licence[:1000],
         "class": item.kind.value, "development_only": item.dev, "files": sorted(item.files), "result": item.decision}
        for item in packages], indent=1))
    findings = [_finding(items, policy, evidence) for items in reported.values()]
    counts = Counter(item.kind.value for item in packages)
    known = len(packages) - len(unknown)
    summary = f"Licences of {known} of {len(packages)} packages are known"
    artifacts = [*_sections(ctx, packages, own), *([evidence.artifact] if evidence.artifact else [])]
    result = StepResult(
        status=StepStatus.COMPLETED, summary=f"{summary}: {len(findings)} to look at" if findings else summary, findings=findings,
        coverage_gaps=missing, artifacts=artifacts, metrics={
            "packages": len(packages), "classes": dict(counts), "own_policy": own,
            "accepted": sum(item.decision.startswith("Accepted") for item in packages),
            "development_only": sum(item.decision.startswith("Not reported") for item in packages)})
    if findings:
        result.status = StepStatus.FAILED
    elif not known and open_questions:
        result.status = StepStatus.UNSUPPORTED
        result.reason = ("None of the dependency files says which licence a package has. Install the packages in the project "
                         "folder (node_modules or .venv) and scan again, or look them up")
    elif not open_questions:
        result.status = StepStatus.PASSED
    return result
