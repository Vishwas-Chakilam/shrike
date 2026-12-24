"""Connection test for `shrike config llm test`."""

from __future__ import annotations

import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from shrike.config import Config
from shrike.context import LLMError
from shrike.contracts import Model
from shrike.gateway import Gateway, GatewayError
from shrike.llm.client import LOCAL, OpenAICompatible, read_settings, shared_endpoint
from shrike.store import Store


class ConnectionReport(Model):
    ok: bool
    detail: str
    endpoint: str = ""
    model: str = ""
    latency_s: float | None = None
    structured_output: str | None = None  # json_schema, json_object or text: the best form the provider accepted
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None  # None means unknown, not free
    warnings: list[str] = []


class _Ping(Model):
    answer: int


def check_connection(config: Config) -> ConnectionReport:
    """Send one small request through the normal client and gateway, using throwaway state."""
    try:
        settings = read_settings(config.llm)
    except LLMError as error:
        return ConnectionReport(ok=False, detail=str(error))
    parts = urlsplit(settings.url)
    warnings = []
    if parts.scheme == "http" and parts.hostname not in LOCAL:
        warnings.append("The endpoint uses plain http: the API key and project excerpts travel unencrypted.")
    with tempfile.TemporaryDirectory(prefix="shrike-llm-", ignore_cleanup_errors=True) as folder:
        store = Store(Path(folder))
        scan_id = store.create_scan(Path(folder), "quick", "{}", {})
        llm = OpenAICompatible(config.llm, Gateway(scan_id, Path(folder), config, store), store, scan_id)
        started = time.monotonic()
        try:
            answer = llm.complete("coordinator", "connection test", "Return the sum of 2 and 3 as `answer`.", {}, _Ping)
            ok, detail = True, "Connected, and structured output works"
            if answer.answer != 5:
                warnings.append(f"The model answered 2 + 3 = {answer.answer}. Expect poor results from it.")
        except (LLMError, GatewayError) as error:
            ok, detail = False, str(error)
        latency = round(time.monotonic() - started, 3)
        rows = store.llm_usage(scan_id)
        structured = shared_endpoint(settings).dialect.output if ok else None
    costs = [row["cost_usd"] for row in rows]
    cost = None if None in costs or not costs else sum(costs)
    if cost is None or not ok:
        warnings += llm.warnings
    return ConnectionReport(ok=ok, detail=detail, endpoint=settings.url.partition("?")[0], model=settings.model,
                            latency_s=latency, structured_output=structured,
                            input_tokens=sum(row["input_tokens"] for row in rows),
                            output_tokens=sum(row["output_tokens"] for row in rows), cost_usd=cost, warnings=warnings)
