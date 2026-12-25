"""A CycloneDX bill of materials of the project's dependencies, made by Trivy from lockfiles."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from shrike.context import StepContext
from shrike.contracts import StepResult, StepStatus
from shrike.discovery.files import clean
from shrike_supply.project import gaps, walk
from shrike_supply.trivy import ToolFailure, failure, in_project, nothing_read, run_trivy

STEP = "supply.sbom"
TITLE = "Bill of materials"
ARTIFACT = "sbom/bom.cdx.json"


def _files(ctx: StepContext, bom: dict[str, Any]) -> dict[str, str]:
    """The dependency files Trivy read, with their type. It lists each as an "application"."""
    found = {}
    for item in bom.get("components") or []:
        if item["type"] == "application" and (name := in_project(ctx, item["name"])):
            kinds = [entry["value"] for entry in item.get("properties") or [] if entry["name"].endswith(":Type")]
            found[name] = kinds[0] if kinds else "unknown"
    return found


def _finish(ctx: StepContext, bom: dict[str, Any], incomplete: bool) -> None:
    root = bom["metadata"]["component"]
    root["name"] = clean(ctx.config.project.name or ctx.target.name) or "project"  # Trivy puts the full local path here
    # Trivy did not look for vulnerabilities, but an empty list reads as if there were none.
    bom.pop("vulnerabilities", None)
    # CycloneDX's own way to say how complete a list is. Shrike can never claim that it is complete.
    bom["compositions"] = [{"aggregate": "incomplete" if incomplete else "unknown", "assemblies": [root["bom-ref"]]}]


def run(ctx: StepContext) -> StepResult:
    project = walk(ctx.target)
    missing = gaps(project, set())
    try:
        bom = run_trivy(ctx, STEP, ["--format", "cyclonedx"], "List the project's dependencies")
        if bom.get("bomFormat") != "CycloneDX":
            raise ToolFailure("Trivy's report is not a CycloneDX document")
        read = _files(ctx, bom)
        components = [item for item in bom.get("components") or [] if item["type"] != "application"]
        kinds = Counter(clean(item.get("purl") or "unknown", 200).removeprefix("pkg:").partition("/")[0]
                        for item in components)
        missing = gaps(project, set(read))
        if not components:
            return nothing_read(TITLE, project, set(read), missing)
        _finish(ctx, bom, bool(missing))
        path, digest = ctx.store.save_text(ctx.scan_id, ARTIFACT, json.dumps(bom, indent=2) + "\n")
    except ToolFailure as error:
        return failure(TITLE, str(error), missing)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as error:
        return failure(TITLE, f"Trivy's report has an unexpected shape ({type(error).__name__})", missing)
    return StepResult(
        status=StepStatus.COMPLETED, artifacts=[path], coverage_gaps=missing,
        summary=f"{len(components)} component{'' if len(components) == 1 else 's'} from {len(read)} dependency "
                f"file{'' if len(read) == 1 else 's'}. Export: shrike sbom {ctx.scan_id} --output FILE",
        metrics={"components": len(components), "ecosystems": dict(kinds), "files": read, "sha256": digest,
                 "format": f"CycloneDX {clean(bom.get('specVersion'), 10)}"})
