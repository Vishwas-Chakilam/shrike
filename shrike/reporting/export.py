"""Machine-readable formats: JSON, CSV and SARIF 2.1.0."""

from __future__ import annotations

import csv
import io
import json
import re
from typing import Any
from urllib.parse import quote

from shrike.contracts import FindingKind, FindingStatus, Severity
from shrike.reporting.model import ReportData, ReportFinding
from shrike.reporting.text import csv_cell, short

# GitHub sorts security results by a number. A tool-supplied CVSS score is used when there is one. Otherwise this is
# the middle of the severity's CVSS band, and `severitySource` says so. It is not a CVSS score.
SEVERITY_NUMBER = {Severity.CRITICAL: 9.5, Severity.HIGH: 8.0, Severity.MEDIUM: 5.5, Severity.LOW: 2.0}
LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note",
         Severity.INFO: "note"}
COLUMNS = ("finding_id", "status", "kind", "category", "severity", "priority", "confidence", "cvss", "title", "file",
           "line", "url", "scanner", "rule_id", "cwe", "owasp", "package", "package_version", "fixed_version",
           "advisory", "impact", "recommendation", "status_reason", "fingerprint")


def to_json(data: ReportData) -> str:
    return data.model_dump_json(indent=2, ensure_ascii=True) + "\n"


def to_csv(data: ReportData) -> str:
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(COLUMNS)
    for item in [*data.findings, *data.false_positives]:
        row = item.model_dump(mode="json")
        cells = ("; ".join(row[name]) if isinstance(row[name], list) else row[name] for name in COLUMNS)
        writer.writerow([csv_cell(cell) for cell in cells])
    return stream.getvalue()


# --- SARIF ---------------------------------------------------------------------------------------


def _rule_id(item: ReportFinding) -> str:
    return f"{item.scanner}/{item.rule_id or item.advisory or item.category}"


def _number(item: ReportFinding) -> float | None:
    if item.kind is not FindingKind.SECURITY:
        return None
    return item.cvss if item.cvss else SEVERITY_NUMBER.get(item.severity)


def _rule(identifier: str, items: list[ReportFinding]) -> dict[str, Any]:
    worst = max(items, key=lambda item: (_number(item) or 0, item.severity.rank))
    tags = [worst.kind.value, worst.category, *worst.cwe, *worst.owasp]
    properties: dict[str, Any] = {"tags": list(dict.fromkeys(tag for tag in tags if tag))[:20]}
    if number := _number(worst):
        properties["security-severity"] = f"{number:.1f}"
        properties["severitySource"] = "cvss" if worst.cvss else "shrike-severity-mapping"
    title = short(worst.title, 200) or identifier
    return {"id": identifier, "shortDescription": {"text": title}, "fullDescription": {"text": title},
            "help": {"text": short(worst.recommendation, 2000) or "See the finding's details."},
            "defaultConfiguration": {"level": LEVEL[worst.severity]}, "properties": properties}


def _uri(path: str) -> str:
    """A relative reference that can never be read as an absolute URL or climb out of the project."""
    parts = [part for part in path.replace("\\", "/").split("/") if part not in {"", ".", ".."}]
    return quote("/".join(parts), safe="/")


def _location(item: ReportFinding) -> dict[str, Any]:
    if item.file and (uri := _uri(item.file)):
        physical: dict[str, Any] = {"artifactLocation": {"uri": uri, "uriBaseId": "SRCROOT"}}
        if item.line and item.line > 0:
            physical["region"] = {"startLine": item.line}
        return {"physicalLocation": physical}
    # No file: point at the project as a whole and name the real subject. GitHub needs a physical location.
    name = item.url or item.package or item.category
    kind = "resource" if item.url else "module" if item.package else "type"
    return {"physicalLocation": {"artifactLocation": {"uri": "./", "uriBaseId": "SRCROOT"}},
            "logicalLocations": [{"fullyQualifiedName": short(name, 1000), "kind": kind}]}


def _result(item: ReportFinding, index: int) -> dict[str, Any]:
    message = ". ".join(re.sub(r"\.+$", "", part.strip()) for part in (item.title, item.impact, item.recommendation)
                        if part.strip())
    result: dict[str, Any] = {
        "ruleId": _rule_id(item), "ruleIndex": index, "level": LEVEL[item.severity],
        "message": {"text": short(message, 4000) or "No description"}, "locations": [_location(item)],
        "partialFingerprints": {"shrike/v1": item.fingerprint},
        "properties": {"findingId": item.finding_id, "status": item.status.value, "confidence": item.confidence.value,
                       "severity": item.severity.value, "kind": item.kind.value}}
    for key, value in (("cvss", item.cvss), ("priority", item.priority), ("fixedVersion", item.fixed_version)):
        if value is not None:
            result["properties"][key] = value
    if item.status is FindingStatus.FALSE_POSITIVE:
        result["suppressions"] = [{"kind": "external", "status": "accepted",
                                   "justification": item.status_reason or "Marked as a false positive"}]
    return result


def _notifications(data: ReportData) -> list[dict[str, Any]]:
    def note(level: str, step: str, text: str) -> dict[str, Any]:
        return {"level": level, "descriptor": {"id": f"shrike/{step}"}, "message": {"text": short(text, 2000)}}

    notes = [] if data.complete else [note("error", "scan", "Incomplete. " + "; ".join(data.incomplete_reasons))]
    for step in data.coverage:
        if not step.ran:
            level = "note" if step.out_of_scope else "warning" if step.status in {"skipped", "unsupported"} else "error"
            notes.append(note(level, step.name,
                              f"{step.title}: {step.status.replace('_', ' ')}. {step.reason}"))
        notes += [note("warning", step.name, f"{step.title}: {gap}") for gap in step.gaps]
    return notes


def to_sarif(data: ReportData) -> str:
    items = [*data.findings, *data.false_positives]
    groups: dict[str, list[ReportFinding]] = {}
    for item in items:
        groups.setdefault(_rule_id(item), []).append(item)
    order = {identifier: index for index, identifier in enumerate(groups)}
    notes = _notifications(data)
    driver: dict[str, Any] = {"name": "Shrike", "rules": [_rule(*group) for group in groups.items()]}
    if data.shrike_version != "unknown":
        driver["version"] = data.shrike_version
    # Notifications must refer to declared descriptors.
    names = list(dict.fromkeys(item["descriptor"]["id"] for item in notes))
    driver["notifications"] = [{"id": name, "shortDescription": {"text": f"Coverage of {name}"}} for name in names]
    report = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": driver},
            "automationDetails": {"id": f"shrike/{data.mode}/"},
            "originalUriBaseIds": {"SRCROOT": {"description": {"text": "Root directory of the scanned project"}}},
            "columnKind": "unicodeCodePoints",
            "invocations": [{"executionSuccessful": data.complete, "toolExecutionNotifications": notes}],
            "results": [_result(item, order[_rule_id(item)]) for item in items],
            "properties": {"scanId": data.scan_id, "complete": data.complete, "limited": data.limited},
        }]}
    return json.dumps(report, indent=2) + "\n"
