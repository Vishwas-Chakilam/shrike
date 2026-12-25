"""Export a scan's timeline as OpenTelemetry traces over OTLP/HTTP JSON.

One exporter serves Grafana Tempo, Jaeger, Langfuse and any other OTLP receiver. It is off unless the user's own
configuration names an endpoint. Only operational metadata is sent: no source, findings, prompts or paths.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

from shrike.config import Config, resolve
from shrike.store import Store


class ExportError(Exception):
    pass


def _nanos(value: str | None, fallback: int = 0) -> int:
    return int(datetime.fromisoformat(value).timestamp() * 1e9) if value else fallback


def _attributes(values: dict[str, Any]) -> list[dict[str, Any]]:
    items = []
    for key, value in values.items():
        if value is None:
            continue
        if isinstance(value, bool):
            typed: dict[str, Any] = {"boolValue": value}
        elif isinstance(value, int):
            typed = {"intValue": str(value)}
        elif isinstance(value, float):
            typed = {"doubleValue": value}
        else:
            typed = {"stringValue": str(value)}
        items.append({"key": key, "value": typed})
    return items


def build_trace(store: Store, scan_id: str) -> dict[str, Any]:
    """Ids are derived from the scan, so exporting twice updates the same trace instead of duplicating it."""
    scan = store.scan(scan_id)
    trace_id = hashlib.sha256(f"trace\0{scan_id}".encode()).hexdigest()[:32]

    def span_id(name: str) -> str:
        return hashlib.sha256(f"{scan_id}\0{name}".encode()).hexdigest()[:16]

    def span(key: str, name: str, start: int, end: int, attributes: dict[str, Any], parent: str | None,
             failed: bool = False) -> dict[str, Any]:
        body = {"traceId": trace_id, "spanId": span_id(key), "name": name, "kind": 1,
                "startTimeUnixNano": str(start), "endTimeUnixNano": str(max(start, end)),
                "attributes": _attributes(attributes), "status": {"code": 2 if failed else 1}}
        return body | ({"parentSpanId": parent} if parent else {})

    root = span_id("scan")
    start, end = _nanos(scan["created"]), _nanos(scan["updated"])
    severities: dict[str, int] = {}
    for finding in store.findings(scan_id):
        severities[f"shrike.findings.{finding.severity.value}"] = severities.get(
            f"shrike.findings.{finding.severity.value}", 0) + 1
    spans = [span("scan", "shrike.scan", start, end,
                  {"shrike.scan_id": scan_id, "shrike.mode": scan["mode"], "shrike.status": scan["status"]}
                  | severities, None, scan["status"] == "error")]
    for step in store.steps(scan_id):
        began = _nanos(step["started"], start)
        spans.append(span(f"step:{step['name']}", f"step {step['name']}", began, _nanos(step["finished"], began),
                          {"shrike.agent": step["agent"], "shrike.status": step["status"],
                           "shrike.attempt": step["attempt"]}, root, step["status"] == "error"))
    for row in store.audit_log(scan_id):
        detail = json.loads(row["detail"]) if row["detail"].startswith("{") else {}
        finished = _nanos(row["at"])
        if row["event"] == "tool.finished":
            duration = int(float(detail.get("duration_s", 0)) * 1e9)
            spans.append(span(f"audit:{row['id']}", f"tool {detail.get('tool', 'unknown')}", finished - duration,
                              finished, {"shrike.agent": row["agent"], "process.exit.code": detail.get("exit_code"),
                                         "shrike.timed_out": detail.get("timed_out")}, root,
                              bool(detail.get("timed_out"))))
        elif row["event"] == "policy.deny":
            spans.append(span(f"audit:{row['id']}", "policy denied", finished, finished,
                              {"shrike.agent": row["agent"], "shrike.action": detail.get("action")}, root))
    for row in store.llm_usage(scan_id):
        finished = _nanos(row["at"])
        spans.append(span(f"llm:{row['id']}", f"chat {row['model']}", finished - int(row["duration_s"] * 1e9),
                          finished, {"shrike.agent": row["agent"], "gen_ai.operation.name": "chat",
                                     "gen_ai.request.model": row["model"],
                                     "gen_ai.usage.input_tokens": row["input_tokens"],
                                     "gen_ai.usage.output_tokens": row["output_tokens"],
                                     "gen_ai.usage.cost": row["cost_usd"]}, root, not row["ok"]))
    return {"resourceSpans": [{
        "resource": {"attributes": _attributes({"service.name": "shrike"})},
        "scopeSpans": [{"scope": {"name": "shrike"}, "spans": spans}]}]}


def export(config: Config, store: Store, scan_id: str) -> bool:
    """Send the trace. Returns False when export is disabled; raises ExportError when it fails."""
    endpoint = config.observability.otlp_endpoint.rstrip("/")
    if not endpoint:
        return False
    if not endpoint.startswith(("http://", "https://")):
        raise ExportError("observability.otlp_endpoint must be an http(s) URL")
    if config.scan.offline and urlsplit(endpoint).hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ExportError("This is an offline scan, so nothing was sent to another computer")
    secret = resolve(config.observability.authorization)
    headers = {"Authorization": secret} if secret else {}
    try:
        response = httpx.post(f"{endpoint}/v1/traces", json=build_trace(store, scan_id), headers=headers, timeout=15)
        response.raise_for_status()
    except httpx.HTTPError as error:
        raise ExportError(f"Trace export failed: {type(error).__name__}") from None
    store.audit(scan_id, "reporting", "telemetry.exported", {"endpoint": endpoint})
    return True
