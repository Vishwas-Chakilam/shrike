"""Client for any OpenAI-compatible /chat/completions endpoint."""

from __future__ import annotations

import email.utils
import json
import math
import queue
import random
import re
import threading
import time
from collections import deque
from contextlib import suppress
from dataclasses import dataclass, field, replace
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ValidationError

from shrike.config import LLMConfig, resolve
from shrike.context import LLMError, LLMUnavailable
from shrike.gateway import Cancelled, Gateway
from shrike.llm import prompt
from shrike.llm.budget import Budget, price_warnings
from shrike.redaction import MASK, redact
from shrike.skills import Advice, Advisor
from shrike.store import Store

# Always sent, because without an output limit there is no worst case to check against the budget.
MAX_OUTPUT_TOKENS = 8192
CORRECTIONS = 2
TRANSPORT_RETRIES = 3
BACKOFF_S = 1.0
MAX_WAIT_S = 60.0
POLL_S = 0.05
WINDOW_S = 60.0
MAX_RESPONSE_BYTES = 10 * 1024 * 1024
RETRYABLE = {408, 429, 500, 502, 503, 504, 529}
LOCAL = {"localhost", "127.0.0.1", "::1"}
CORRECTION_TOKENS = 2000
MAX_FENCES = 20


@dataclass(frozen=True)
class Dialect:
    """What this provider accepts. Learned from its rejections and remembered once a request succeeds."""

    output: Literal["json_schema", "json_object", "text"] = "json_schema"
    limit: Literal["max_tokens", "max_completion_tokens"] = "max_tokens"
    temperature: bool = True


@dataclass
class _Endpoint:
    """Shared by every client in the process, since steps run in parallel against one provider."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    sent: deque[float] = field(default_factory=deque)
    dialect: Dialect = Dialect()


@dataclass(frozen=True)
class _Settings:
    url: str
    key: str | None
    model: str
    local: bool


@dataclass(frozen=True)
class _Reply:
    status: int
    headers: httpx.Headers
    body: bytes


class _NoReply(Exception):
    """`sent` tells whether the provider may have started, and billed, the work."""

    def __init__(self, reason: str, sent: bool) -> None:
        super().__init__(reason)
        self.sent = sent


class _Unusable(Exception):
    """The model answered, but not with something that fits the schema."""


_ENDPOINTS: dict[tuple[str, str], _Endpoint] = {}
_ENDPOINTS_LOCK = threading.Lock()


def shared_endpoint(settings: _Settings) -> _Endpoint:
    with _ENDPOINTS_LOCK:
        return _ENDPOINTS.setdefault((settings.url, settings.model), _Endpoint())


def read_settings(config: LLMConfig) -> _Settings:
    """Resolve environment references now, so keys are never kept in config or state."""
    base, model, key = resolve(config.base_url), resolve(config.model), resolve(config.api_key)
    if not base or not model:
        missing = " and ".join(name for name, value in (("base_url", base), ("model", model)) if not value)
        raise LLMUnavailable(f"No LLM configured: {missing} is not set")
    try:
        parts = urlsplit(base)
        host, _ = parts.hostname, parts.port
    except ValueError:
        raise LLMUnavailable("llm.base_url is not a valid URL") from None
    if parts.scheme not in {"http", "https"} or not host:
        raise LLMUnavailable("llm.base_url must be an http or https URL")
    if parts.username or parts.password:
        raise LLMUnavailable("llm.base_url must not contain credentials; use llm.api_key")
    path = parts.path.rstrip("/").removesuffix("/chat/completions")
    url = parts._replace(path=f"{path}/chat/completions", fragment="").geturl()
    key = (key or "").strip() or None
    local = host in LOCAL
    if parts.scheme == "http" and not local and not config.allow_plaintext:
        raise LLMUnavailable("llm.base_url uses plain http, which would send the API key and source code unencrypted. "
                             "Use https, or set llm.allow_plaintext: true in your own configuration")
    if key is None and not local:
        raise LLMUnavailable("llm.api_key is not set; only a provider on localhost may be used without one")
    if key and not (key.isascii() and key.isprintable()):
        raise LLMUnavailable("llm.api_key contains characters that cannot be sent in a header")
    return _Settings(url, key, model, local)


class OpenAICompatible:
    def __init__(self, config: LLMConfig, gateway: Gateway, store: Store, scan_id: str,
                 advisor: Advisor | None = None, offline: bool = False) -> None:
        self.config = config
        self.gateway = gateway
        self.store = store
        self.scan_id = scan_id
        self.advisor = advisor
        self.offline = offline
        self._advised: set[str] = set()
        self.warnings = price_warnings(config)
        self._cost_unknown = False

    def complete[M: BaseModel](self, agent: str, purpose: str, instructions: str, untrusted: dict[str, str],
                               schema: type[M]) -> M:
        settings = read_settings(self.config)
        if self.offline and not settings.local:
            raise LLMUnavailable("This is an offline scan, so only a model on this computer may be used")
        session = _Session(self, settings, agent)
        output_tokens = min(MAX_OUTPUT_TOKENS, max(1, self.config.context_window // 4))
        room = self.config.context_window - output_tokens - CORRECTION_TOKENS
        described = schema.model_json_schema()
        advice = self.advisor(agent, room // 5) if self.advisor else Advice()  # a tenth of the room, at 2 bytes a token
        messages = prompt.build(instructions + advice.text, untrusted, described, room)
        if advice.text and prompt.messages_tokens(messages) > room:
            advice = advice.dropped()
            messages = prompt.build(instructions, untrusted, described, room)
        if prompt.messages_tokens(messages) > room:
            raise LLMError(f"The instructions for {purpose!r} do not fit llm.context_window")
        problem = ""
        for _ in range(CORRECTIONS + 1):
            asked = [*messages, prompt.correction(problem)] if problem else messages
            text, cut_off = session.ask(asked, described, re.sub(r"\W", "_", schema.__name__)[:60], output_tokens)
            self._note_advice(agent, advice)
            try:
                return parse(text, schema)
            except _Unusable as error:
                problem = (f"The answer was cut off at {output_tokens} tokens. Answer more briefly." if cut_off
                           else str(error))
        raise LLMError(f"The model's answer did not fit the schema for {purpose!r} after {CORRECTIONS + 1} attempts: "
                       f"{session.clean(problem)}")

    def _note_advice(self, agent: str, advice: Advice) -> None:
        """Say once per step and agent which skills the model was given."""
        if advice.record and agent not in self._advised:
            self._advised.add(agent)
            self.store.audit(self.scan_id, agent, "llm.skills", advice.record)

    def note_unknown_cost(self, agent: str) -> None:
        """Leave one line in the audit log, so the report can say "unknown" and not $0."""
        if not self._cost_unknown:
            self._cost_unknown = True
            self.store.audit(self.scan_id, agent, "llm.cost_unknown", {"warnings": self.warnings})


def parse[M: BaseModel](text: str, schema: type[M]) -> M:
    """Accept bare JSON, JSON in a code fence, and JSON surrounded by chatter or a reasoning block."""
    # Plain string operations: a regular expression could backtrack for minutes on a hostile answer.
    text = text.strip()
    if text.startswith("<think>"):
        text = (text.partition("</think>")[2] or text).strip()
    # What stands between fences, without the first line, which may name a language.
    candidates = [text, *(part.partition("\n")[2] or part for part in text.split("```", MAX_FENCES)[1:MAX_FENCES])]
    if (start := text.find("{")) >= 0:
        with suppress(ValueError, RecursionError):
            candidates.append(text[start:start + json.JSONDecoder().raw_decode(text[start:])[1]])
    problem = "The answer was empty" if not text else "The answer was not valid JSON"
    for candidate in candidates:
        try:
            return schema.model_validate_json(candidate)
        except ValidationError as error:
            details = error.errors(include_input=False, include_url=False, include_context=False)
            if details[0]["type"] != "json_invalid":
                problem = "; ".join(f"{'.'.join(map(str, item['loc'])) or 'answer'}: {item['msg']}"
                                    for item in details[:10])
    raise _Unusable(problem)


class _Session:
    """One `complete` call: sends requests, adapts to the provider and accounts for every attempt."""

    def __init__(self, client: OpenAICompatible, settings: _Settings, agent: str) -> None:
        self.client = client
        self.config = client.config
        self.gateway = client.gateway
        self.settings = settings
        self.agent = agent
        self.budget = Budget(client.config, settings.model, client.store, client.scan_id)
        self.endpoint = shared_endpoint(settings)

    def clean(self, text: str) -> str:
        """Providers echo keys and prompts in error bodies."""
        if self.settings.key:
            text = text.replace(self.settings.key, MASK)
        # The body can be megabytes, and only the start is shown.
        text = " ".join("".join(c if c.isprintable() else " " for c in text[:100_000]).split())[:5000]
        return redact(text)[:400]

    def ask(self, messages: list[prompt.Message], schema: dict[str, Any], name: str,
            output_tokens: int) -> tuple[str, bool]:
        """Return the answer and whether it was cut off at the output limit."""
        dialect = self.endpoint.dialect
        failures = 0
        while True:
            body = self._body(messages, schema, name, output_tokens, dialect)
            input_tokens = prompt.messages_tokens(messages)
            if dialect.output == "json_schema":
                input_tokens += prompt.estimate_tokens(json.dumps(schema))
            wait: float | None = None
            try:
                reply = self._send(body, input_tokens, output_tokens)
            except _NoReply as error:
                status, reason = 0, self.clean(str(error))
            else:
                data = _json(reply.body)
                status, reason = _failure(reply, data)
                reason = self.clean(reason)
                if not status:
                    self.endpoint.dialect = dialect
                    return _content(data)
                adapted = _adapt(dialect, status, reason)
                if adapted:
                    dialect = adapted
                    continue
                if status not in RETRYABLE or "insufficient_quota" in reason:
                    raise LLMError(f"The LLM provider answered {status}: {reason or 'no details'}")
                wait = _retry_after(reply.headers.get("retry-after"))
            failures += 1
            if failures > TRANSPORT_RETRIES:
                raise LLMError(f"The LLM provider failed {failures} times. Last problem: "
                               f"{f'{status} ' if status else ''}{reason}")
            backoff = min(MAX_WAIT_S, BACKOFF_S * 2 ** (failures - 1)) * random.uniform(0.5, 1.0)
            self._sleep(min(MAX_WAIT_S, wait + random.uniform(0, BACKOFF_S / 4)) if wait is not None else backoff)

    def _body(self, messages: list[prompt.Message], schema: dict[str, Any], name: str, output_tokens: int,
              dialect: Dialect) -> bytes:
        body: dict[str, Any] = {"model": self.settings.model, "messages": messages, dialect.limit: output_tokens}
        if dialect.temperature:
            body["temperature"] = self.config.temperature
        if dialect.output == "json_schema":
            # Not strict: strict mode forbids defaults and open dictionaries. Pydantic validates the result anyway.
            body["response_format"] = {"type": "json_schema",
                                       "json_schema": {"name": name, "schema": schema, "strict": False}}
        elif dialect.output == "json_object":
            body["response_format"] = {"type": "json_object"}
        return json.dumps(body).encode()

    def _send(self, body: bytes, input_tokens: int, output_tokens: int) -> _Reply:
        """One HTTP request: rate limit, budget, authorization, transfer, accounting."""
        self._take_turn()
        held = self.budget.reserve(input_tokens, output_tokens)
        try:
            self.gateway.authorize_llm(self.agent, self.settings.url)
        except BaseException:
            self.budget.release(held)
            raise
        started = time.monotonic()
        # Until proven otherwise assume the worst case was billed: that is the honest reading of a timeout.
        used: tuple[int, int, float | None, bool] = (input_tokens, output_tokens, held.cost, False)
        try:
            reply = self._post(body)
            used = self._usage(reply, input_tokens, output_tokens)
            return reply
        except _NoReply as error:
            if not error.sent:
                used = 0, 0, 0.0, False
            raise
        finally:
            self.budget.settle(held, self.agent, *used, time.monotonic() - started)
            if used[2] is None:
                self.client.note_unknown_cost(self.agent)

    def _usage(self, reply: _Reply, input_tokens: int, output_tokens: int) -> tuple[int, int, float | None, bool]:
        data = _json(reply.body)
        status, _ = _failure(reply, data)
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        assert isinstance(usage, dict)
        sent, received = _count(usage.get("prompt_tokens")), _count(usage.get("completion_tokens"))
        if status and not sent and not received:
            if status == 504:  # a proxy gave up waiting; the model behind it may have finished
                return input_tokens, output_tokens, self.budget.price(input_tokens, output_tokens), False
            return 0, 0, 0.0, False
        choices = data.get("choices")
        answered = json.dumps(choices) if choices else ""
        sent = sent or input_tokens
        received = received or min(output_tokens, prompt.estimate_tokens(answered))
        reported = _amount(usage.get("cost"))
        if reported is None:
            reported = _amount(reply.headers.get("x-litellm-response-cost"))
        # Routers report 0 for models they have no price for, so 0 means "ask the configuration", not "free".
        return sent, received, reported or self.budget.price(sent, received), not status

    def _post(self, body: bytes) -> _Reply:
        """Runs in a thread, so that cancelling does not have to wait for a slow model."""
        settings = self.settings
        headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "shrike"}
        if settings.key:
            headers["Authorization"] = f"Bearer {settings.key}"
        # No redirects: one could carry the key and the prompt to another host. Proxies are not used for localhost.
        client = httpx.Client(follow_redirects=False, timeout=self.config.timeout_s, trust_env=not settings.local)
        results: queue.Queue[_Reply | _NoReply] = queue.Queue()

        def transfer() -> None:
            try:
                with client.stream("POST", settings.url, content=body, headers=headers) as response:
                    received = bytearray()
                    for chunk in response.iter_bytes():
                        received += chunk
                        if len(received) > MAX_RESPONSE_BYTES:
                            results.put(_NoReply("The response was too large", True))
                            return
                    results.put(_Reply(response.status_code, response.headers, bytes(received)))
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as error:
                results.put(_NoReply(f"Could not connect: {type(error).__name__} {error}", False))
            except httpx.TimeoutException:
                results.put(_NoReply(f"No answer within {self.config.timeout_s} s", True))
            except (httpx.HTTPError, httpx.StreamError, httpx.InvalidURL, OSError, RuntimeError, ValueError) as error:
                results.put(_NoReply(f"The connection failed: {type(error).__name__} {error}", True))

        threading.Thread(target=transfer, name="shrike-llm", daemon=True).start()
        deadline = time.monotonic() + self.config.timeout_s
        try:
            while True:
                with suppress(queue.Empty):
                    result = results.get(timeout=POLL_S)
                    if isinstance(result, _NoReply):
                        raise result
                    return result
                if self.gateway.stopped():
                    raise Cancelled("Scan was cancelled")
                if time.monotonic() > deadline:  # httpx only limits each read, so a trickle could last for ever
                    raise _NoReply(f"No complete answer within {self.config.timeout_s} s", True)
        finally:
            with suppress(Exception):
                client.close()

    def _take_turn(self) -> None:
        limit = max(1, self.config.requests_per_minute)
        while True:
            with self.endpoint.lock:
                sent, now = self.endpoint.sent, time.monotonic()
                while sent and sent[0] <= now - WINDOW_S:
                    sent.popleft()
                if len(sent) < limit:
                    sent.append(now)
                    return
                wait = sent[0] + WINDOW_S - now
            self._sleep(wait)

    def _sleep(self, seconds: float) -> None:
        until = time.monotonic() + seconds
        while True:
            if self.gateway.stopped():
                raise Cancelled("Scan was cancelled")
            left = until - time.monotonic()
            if left <= 0:
                return
            time.sleep(min(left, POLL_S))


def _json(body: bytes) -> dict[str, Any]:
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _count(value: object) -> int:
    """0 when missing or absurd, which makes the caller use its own estimate."""
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 2 ** 40 else 0


def _amount(value: object) -> float | None:
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) and number >= 0 else None


def _failure(reply: _Reply, data: dict[str, Any]) -> tuple[int, str]:
    """(0, "") when the reply holds an answer. Some routers report errors inside a 200."""
    error = data.get("error")
    if reply.status == 200 and not error:
        if data.get("choices"):
            return 0, ""
        return 502, "The response was not a chat completion"
    if 300 <= reply.status < 400:
        return reply.status, "Redirects are not followed, because they could send the API key to another host"
    status = reply.status
    if isinstance(error, dict):
        reason = f"{error.get('message') or ''} {error.get('code') or ''} {error.get('param') or ''}"
        code = error.get("code")
        if status == 200:
            status = code if isinstance(code, int) and 400 <= code < 600 else 502
    else:
        reason = str(error) if error else reply.body[:2000].decode("utf-8", "replace")
        status = 502 if status == 200 else status
    return status, reason


def _adapt(dialect: Dialect, status: int, reason: str) -> Dialect | None:
    """A changed request to try after a rejection, or None if nothing about its form is at fault."""
    text = reason.lower()
    about_format = "response_format" in text or "json_schema" in text or "json_object" in text
    if status not in {400, 422} and not (status in {404, 500, 501} and about_format):
        return None
    if "context length" in text or "context_length" in text or "maximum context" in text:
        return None
    if "max_completion_tokens" in text and dialect.limit == "max_tokens":
        return replace(dialect, limit="max_completion_tokens")
    if "temperature" in text and dialect.temperature and not about_format:
        return replace(dialect, temperature=False)
    if dialect.output == "json_schema":
        return replace(dialect, output="json_object")
    if dialect.output == "json_object":
        return replace(dialect, output="text")
    return None


def _content(data: dict[str, Any]) -> tuple[str, bool]:
    """The answer's text and whether it was cut off. No text counts as an answer to correct."""
    choice = data["choices"][0] if isinstance(data["choices"], list) else None
    if not isinstance(choice, dict) or not isinstance(message := choice.get("message"), dict):
        return "", False
    if message.get("refusal"):
        raise LLMError("The model declined to answer")
    content = message.get("content")
    if isinstance(content, list):
        content = "".join(str(part.get("text") or "") for part in content if isinstance(part, dict))
    return content if isinstance(content, str) else "", choice.get("finish_reason") == "length"


def _retry_after(value: str | None) -> float | None:
    if not value:
        return None
    seconds = _amount(value)
    if seconds is None:
        try:
            seconds = email.utils.parsedate_to_datetime(value).timestamp() - time.time()
        except (TypeError, ValueError, OverflowError, OSError):
            return None
    return min(MAX_WAIT_S, max(0.0, seconds))
