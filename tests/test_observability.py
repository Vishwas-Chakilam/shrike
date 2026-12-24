import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from shrike.config import Config, ConfigError, ObservabilityConfig, load, resolve
from shrike.contracts import Finding, Severity, StepResult, StepStatus
from shrike.observability import ExportError, export
from shrike.redaction import redact


@pytest.fixture
def server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def _reply(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append((self.path, dict(self.headers), body))
            self.send_response(403 if "denied" in self.path else 200)
            self.end_headers()
            self.wfile.write(b'{"data": {"data": {"llm_key": "from-bao"}}}')

        do_GET = do_POST = _reply

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}", seen
    httpd.shutdown()
    httpd.server_close()


def test_trace_has_metadata_but_no_finding_content(make_ctx, server, monkeypatch):
    url, seen = server
    monkeypatch.setenv("OTLP_AUTH", "Basic abc")
    ctx = make_ctx()
    finding = Finding(fingerprint="f", category="SAST", title="Very private title", severity=Severity.HIGH,
                      scanner="semgrep", file="private/file.py")
    ctx.store.step_finished(ctx.scan_id, "sast.semgrep", "security",
                            StepResult(status=StepStatus.FAILED, summary="s", findings=[finding]))
    ctx.store.record_llm(ctx.scan_id, "verification", "some-model", 10, 5, None, True, 0.5)
    config = Config(observability=ObservabilityConfig(otlp_endpoint=url, authorization="${OTLP_AUTH}"))
    assert export(config, ctx.store, ctx.scan_id)
    path, headers, body = seen[0]
    assert path == "/v1/traces" and headers["Authorization"] == "Basic abc"
    spans = json.loads(body)["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert {s["name"] for s in spans} == {"shrike.scan", "step sast.semgrep", "chat some-model"}
    assert all(s.get("parentSpanId") == spans[0]["spanId"] for s in spans[1:])
    assert b"private" not in body and str(ctx.target).encode() not in body


def test_export_is_off_by_default_and_reports_failure(make_ctx, server):
    ctx = make_ctx()
    assert export(Config(), ctx.store, ctx.scan_id) is False
    broken = Config(observability=ObservabilityConfig(otlp_endpoint=f"{server[0]}/denied"))
    with pytest.raises(ExportError):
        export(broken, ctx.store, ctx.scan_id)


def test_openbao_reference(server, monkeypatch):
    url, seen = server
    monkeypatch.delenv("BAO_ADDR", raising=False)
    with pytest.raises(ConfigError, match="BAO_ADDR"):
        resolve("openbao:secret/data/shrike#llm_key")
    monkeypatch.setenv("BAO_ADDR", url)
    monkeypatch.setenv("BAO_TOKEN", "t")
    assert resolve("openbao:secret/data/shrike#llm_key") == "from-bao"
    assert "from-bao" not in redact("the app printed from-bao")
    assert seen[0][0] == "/v1/secret/data/shrike" and seen[0][1]["X-Vault-Token"] == "t"
    with pytest.raises(ConfigError, match="KeyError"):
        resolve("openbao:secret/data/shrike#missing")
    monkeypatch.setenv("BAO_ADDR", "http://bao.example")
    with pytest.raises(ConfigError, match="https"):
        resolve("openbao:secret/data/shrike#llm_key")


def test_literal_keys_are_rejected(make_ctx, tmp_path):
    make_ctx()
    path = tmp_path / "c.yaml"
    path.write_text("llm: {api_key: literal-value}", encoding="utf-8")
    with pytest.raises(ConfigError, match="reference"):
        load(None, path)
