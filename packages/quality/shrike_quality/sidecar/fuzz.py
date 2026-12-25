"""Sends unusual but harmless input to an API from a container beside it, and prints what went wrong as JSON.

Every input follows from the API's own OpenAPI description and a fixed seed, so a repeated run sends the same requests.
A failure is repeated and then made smaller, so that the report shows the simplest request that still fails.
Standard library only. The application's answers and the description are untrusted: they are read as data, never run.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Iterator
from copy import deepcopy
from typing import Any, NamedTuple
from urllib.parse import quote, urlencode

try:
    import probe  # type: ignore[import-not-found]  # mounted next to this file
except ImportError:
    from shrike.sidecar import probe

KINDS = {
    "valid": "an ordinary request", "number": "boundary numbers", "date": "unusual dates", "empty": "empty values",
    "long": "long values", "text": "unusual characters", "type": "values of the wrong type",
    "missing": "missing fields", "extra": "extra fields", "nesting": "deeply nested JSON", "mixed": "random combinations"}
MISSING = object()
NEST = ("nesting",)  # stands for the place of a deeply nested extra field
MAX_SPOTS = 25
MAX_INPUTS = 80
MIXED = 8
SHRINK_TRIES = 24
ALSO = 8
CONTRACT_OPERATIONS = 60  # api.contract looks at no more than this
BIG_REQUEST = 32 * 1024
SIZE_LIMITS = {413, 414, 431}  # refused by the server's own limits, before the application saw anything
LADDER = (1, 127, 255, 32767, 65535, 2**31 - 1, 2**31, 2**53, 2**63 - 1, 2**63)
EDGES = (0, -1, 2**31 - 1, 2**31, -2**31 - 1, 2**63 - 1, 2**63, -2**63 - 1)
TEXTS = ("O'Brien", "Zoë Łukasz", "東京 日本", "👩\u200d👩\u200d👧 🙂", "مرحبا", "a\u0301\u0302", "first line\nsecond line",
         "a\u0000b", '50% of "all" \\ _')
DATES = {"date": ("9999-12-31", "0001-01-01", "2024-02-29", "2023-02-30"),
         "date-time": ("9999-12-31T23:59:59Z", "0001-01-01T00:00:00Z", "2016-12-31T23:59:60Z", "2024-01-01T00:00:00+14:00")}
OTHERS: tuple[Any, ...] = ("shrike", 12.5, 7, True, None, [], {})
HEADER = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,60}")
OWN_HEADERS = {"host", "content-length", "content-type", "transfer-encoding", "connection", "expect", "upgrade", "te",
               "trailer", "keep-alive", "cookie", "authorization"}


class Change(NamedTuple):
    kind: str
    place: tuple[Any, ...]  # ("query", "q"), ("body", "items", 0, "name") or NEST
    value: Any


Changes = tuple[Change, ...]


class Verdict(NamedTuple):
    problem: str  # server-error, no-answer, hang, invalid-json or contradiction
    detail: str
    status: int


class Stop(Exception):
    """A limit was reached. `whole` tells whether that ends the run or only this operation."""

    def __init__(self, whole: bool) -> None:
        super().__init__("limit reached")
        self.whole = whole


class Misfit(ValueError):
    """Two changes of one request contradict each other, such as a field of an object that became a number."""


class Dead(Exception):
    """The application no longer answers."""


# --- sending ---------------------------------------------------------------------------------------


class Paced(probe.Client):  # type: ignore[misc]
    """Limits the number, rate and duration of requests, and remembers the last ones."""

    def __init__(self, base: str, host: str | None, limits: dict[str, Any]) -> None:
        super().__init__(base, host, timeout=limits["timeout_s"])
        self.limits = limits
        self.sent = 0
        self.end = self.operation_end = time.monotonic() + limits["seconds"]
        self.quota = limits["requests"]
        self.last: deque[str] = deque(maxlen=5)
        self._next = 0.0

    def _request(self, method: str, path: str, headers: dict[str, str] | None, body: bytes | None) -> dict[str, Any]:
        now = time.monotonic()
        if self.sent >= self.limits["requests"] or now > self.end:
            raise Stop(whole=True)
        if now > self.operation_end or self.sent >= self.quota:
            raise Stop(whole=False)
        time.sleep(max(0.0, self._next - now))
        self._next = time.monotonic() + 1 / self.limits["per_second"]
        self.sent += 1
        shown = (body or b"").decode("utf-8", "replace")
        self.last.append(f"{method} {shorten(path)}" + (f" with body {shorten(shown)}" if body else ""))
        # The socket's own timeout restarts with every byte, so a server that drips would never run into it.
        answer: list[dict[str, Any]] = []
        send = super()._request
        worker = threading.Thread(target=lambda: answer.append(send(method, path, headers, body)), daemon=True)
        worker.start()
        worker.join(self.timeout + 2)
        reply = answer[0] if answer else {
            "method": method, "path": path, "status": 0, "reason": "", "pairs": [], "headers": {}, "text": "", "ms": 0.0,
            "sent": {"Host": self.host} | (headers or {}), "error": "TimeoutError: the answer did not end in time"}
        return reply | {"body": shown}


def shorten(text: str, limit: int = 200) -> str:
    return text if len(text) <= limit else f"{text[:limit]}... ({len(text):,} characters)"


# --- one operation ---------------------------------------------------------------------------------


def flat(schema: Any, root: dict[str, Any], depth: int = 0) -> dict[str, Any]:
    """A schema without references, with allOf merged and the first real alternative of anyOf or oneOf chosen."""
    schema = dict(probe.deref(schema, root))
    if depth > 6:
        return schema
    for part in schema.pop("allOf", None) or []:
        part = flat(part, root, depth + 1)
        merged = {"properties": {**(schema.get("properties") or {}), **(part.get("properties") or {})},
                  "required": [*(schema.get("required") or []), *(part.get("required") or [])]}
        schema = part | schema | {name: value for name, value in merged.items() if value}
    for name in ("anyOf", "oneOf"):
        options = [probe.deref(item, root) for item in schema.get(name) or []]
        if real := next((item for item in options if item.get("type") != "null"), None):
            schema = {key: value for key, value in schema.items() if key != name} | flat(real, root, depth + 1)
    if isinstance(schema.get("type"), list):
        schema["type"] = next((item for item in schema["type"] if item != "null"), "null")
    if "type" not in schema and "properties" in schema:
        schema["type"] = "object"
    return schema


class Operation:
    """One described operation: its ordinary request, and the places where a value can be changed."""

    def __init__(self, described: dict[str, Any], root: dict[str, Any]) -> None:
        self.root = root
        self.described = described
        self.method, self.path, self.responses = described["method"], described["path"], described["responses"]
        self.spots: dict[tuple[Any, ...], dict[str, Any]] = {}  # place -> schema as written, which may be nullable
        self.required: list[tuple[Any, ...]] = []
        self.plain: dict[tuple[Any, ...], Any] = {}
        self.headers: dict[str, str] = {}
        for parameter in described["parameters"]:
            name, where = str(parameter.get("name", "")), parameter.get("in")
            schema = parameter.get("schema") or {key: parameter[key] for key in parameter if key not in {"name", "in"}
                                                 and not (key == "required" and isinstance(parameter[key], bool))}
            value = parameter.get("example", probe.sample(schema, root))
            if where == "header" and parameter.get("required") and HEADER.fullmatch(name) \
                    and name.lower() not in OWN_HEADERS and str(value).isascii() and str(value).isprintable():
                self.headers[name] = str(value)
            if where not in {"path", "query"}:
                continue
            place = (where, name)
            self.spots[place] = schema
            if where == "path" or parameter.get("required"):
                self.plain[place] = value
                if where == "query":
                    self.required.append(place)
        self.has_body = described["body"] is not None
        self.body = probe.sample(described["body"], root) if self.has_body else None
        self.parents: dict[tuple[Any, ...], Any] = {}
        if self.has_body:
            self._explore(described["body"], ("body",))

    def _explore(self, written: Any, place: tuple[Any, ...]) -> None:
        if len(self.spots) >= MAX_SPOTS:
            return
        schema = flat(written, self.root)
        self.spots[place] = written if isinstance(written, dict) else {}
        self.parents[place] = probe.sample(written, self.root)
        if len(place) > 5:
            return
        if schema.get("type") == "object":
            for name, child in (schema.get("properties") or {}).items():
                self._explore(child, (*place, str(name)))
                if name in (schema.get("required") or []) and self._reaches(place):
                    self.required.append((*place, str(name)))
        elif schema.get("type") == "array" and isinstance(schema.get("items"), dict):
            self._explore(schema["items"], (*place, 0))

    def _reaches(self, place: tuple[Any, ...]) -> bool:
        """Whether the ordinary body contains this place."""
        node = self.body
        for key in place[1:]:
            if not (isinstance(node, dict) and key in node or isinstance(node, list) and node and key == 0):
                return False
            node = node[key]
        return True

    def request(self, changes: Changes) -> tuple[str, dict[str, str], bytes | None]:
        """Path with query, headers and body of the ordinary request with these changes."""
        values, body, depth = dict(self.plain), deepcopy(self.body), 0
        for change in changes:
            if change.place == NEST:
                depth = change.value
            elif change.place[0] == "body":
                body = self._put(body, change.place, change.value)
            elif change.value is MISSING:
                values.pop(change.place, None)
            else:
                values[change.place] = change.value
        path = self.path
        for (where, name), value in values.items():
            if where == "path":
                path = path.replace(f"{{{name}}}", quote(_text(value), safe=""))
        query = {name: _text(value) for (where, name), value in values.items() if where == "query"}
        url = probe.fill(path) + (f"?{urlencode(query)}" if query else "")
        if not self.has_body:
            return url, self.headers, None
        text = json.dumps(body)
        if depth:  # written as text, because json.dumps itself fails on such a value
            text = text[:-1] + (", " if len(text) > 2 else "") + '"shrike_nested": ' + "[" * depth + "]" * depth + "}"
        return url, self.headers | {"Content-Type": "application/json"}, text.encode()

    def _put(self, body: Any, place: tuple[Any, ...], value: Any) -> Any:
        if len(place) == 1:
            return value
        node = body
        for index, key in enumerate(place[1:], 1):
            last = index == len(place) - 1
            if isinstance(key, int):
                if not isinstance(node, list):
                    raise Misfit
                if not node:
                    node.append(deepcopy(self.parents.get(place[:index + 1])))
            elif not isinstance(node, dict):
                raise Misfit
            elif key not in node and not last:
                node[key] = deepcopy(self.parents.get(place[:index + 1]))
            if not last:
                node = node[key]
            elif value is not MISSING:
                node[key] = value
            elif isinstance(node, dict):
                node.pop(key, None)
        return body

    # inputs

    def inputs(self, seed: int) -> tuple[list[Changes], int]:
        """What to send, the same for every run with this seed, and how many inputs did not fit."""
        rng = random.Random(f"{seed}:{self.method}:{self.path}")
        single: dict[str, list[Change]] = {}
        for change in self._single():
            single.setdefault(change.kind, []).append(change)
        pool = [change for kind in ("number", "date", "empty", "long", "text") for change in single.get(kind, [])]
        for changes in single.values():
            rng.shuffle(changes)
        ordered: list[Changes] = []
        while any(single.values()):  # one of each kind in turn, so that a cut hits all kinds alike
            ordered += [(changes.pop(0),) for changes in single.values() if changes]
        mixed = self._mixed(pool, rng)
        room = MAX_INPUTS - len(mixed)
        return ordered[:room] + mixed, max(0, len(ordered) - room)

    def _single(self) -> Iterator[Change]:
        for place, written in self.spots.items():
            schema, in_body = flat(written, self.root), place[0] == "body"
            kind = schema.get("type")
            if kind in {"integer", "number"} and not schema.get("enum"):
                yield from (Change("number", place, value) for value in _numbers(schema))
            elif kind == "string" and not schema.get("enum"):
                yield from self._strings(place, schema)
            elif kind == "array" and in_body:
                yield Change("empty", place, [])
                yield Change("long", place, [probe.sample(schema.get("items"), self.root)] * 1000)
            if in_body:
                yield from (Change("type", place, value) for value in OTHERS if probe.mismatch(value, written, self.root))
            elif kind in {"integer", "number", "boolean"} or schema.get("enum"):
                yield Change("type", place, "shrike-not-listed" if schema.get("enum") else "shrike-not-a-number")
        yield from (Change("missing", place, MISSING) for place in self.required)
        yield Change("extra", ("query", "shrike_extra"), "1")
        if isinstance(self.body, dict):
            yield Change("extra", ("body", "shrike_extra"), {"note": "not described"})
            yield from (Change("nesting", NEST, depth) for depth in (100, 10_000))

    def _strings(self, place: tuple[Any, ...], schema: dict[str, Any]) -> Iterator[Change]:
        yield from (Change("date", place, value) for value in DATES.get(str(schema.get("format")), ()))
        if place[0] != "path":  # an empty segment would lead to another route
            yield Change("empty", place, "")
        yield Change("empty", place, "   ")
        lengths = {300, 5000} | ({100_000} if place[0] == "body" else set())
        limit = schema.get("maxLength")
        if isinstance(limit, int) and 0 < limit < 100_000:
            lengths |= {limit, limit + 1}
        yield from (Change("long", place, "a" * length) for length in sorted(lengths))
        yield from (Change("text", place, value) for value in TEXTS)

    def _mixed(self, pool: list[Change], rng: random.Random) -> list[Changes]:
        found: list[Changes] = []
        places = list(dict.fromkeys(change.place for change in pool))
        for _ in range(MIXED if len(places) > 1 else 0):
            chosen = []
            for place in rng.sample(places, rng.randint(2, min(4, len(places)))):
                change = rng.choice([item for item in pool if item.place == place])
                if change.kind == "text":
                    change = change._replace(value="".join(rng.choices("".join(TEXTS) + "abc xyz", k=rng.randint(1, 60))))
                elif change.kind == "number" and isinstance(change.value, int):
                    change = change._replace(value=rng.randint(-10**rng.randint(1, 20), 10**rng.randint(1, 20)))
                chosen.append(change)
            found.append(tuple(chosen))
        return found


def _text(value: Any) -> str:
    return json.dumps(value) if isinstance(value, bool | list | dict) else str(value)


def _numbers(schema: dict[str, Any]) -> list[Any]:
    values: dict[Any, None] = dict.fromkeys(EDGES)
    for name in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        limit = schema.get(name)
        if isinstance(limit, int | float) and not isinstance(limit, bool):
            values |= dict.fromkeys((limit - 1, limit, limit + 1))
    if schema.get("type") == "number":
        values |= dict.fromkeys((1e308, 1e-300, 0.1))
    return list(values)


def describe(change: Change) -> str:
    name, value = ".".join(map(str, change.place[1:])) or "the whole body", change.value
    if change.place == NEST:
        return f"an extra field nested {value:,} levels deep"
    if value is MISSING:
        return f"no {name}"
    if change.kind == "extra":
        return f"an extra {'field' if change.place[0] == 'body' else 'query parameter'}"
    if isinstance(value, str) and len(value) > 60:
        return f"{name} = {len(value):,} characters"
    if isinstance(value, list) and len(value) > 3:
        return f"{name} = a list of {len(value):,} items"
    return f"{name} = {json.dumps(value)}"


# --- judging ---------------------------------------------------------------------------------------


def _not_a_number(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def judge(operation: Operation, reply: dict[str, Any]) -> Verdict | None:
    """What is wrong with an answer, whatever the input was. A refusal with a 4xx is a good answer."""
    code, text, responses = reply["status"], reply["text"], operation.responses
    if not code:
        hang = reply["error"].startswith(("TimeoutError", "timeout"))
        return Verdict("hang", "No complete answer in time", 0) if hang else \
            Verdict("no-answer", f"The connection was closed without an answer ({reply['error'][:100]})", 0)
    if code >= 500:
        if code in {501, 503} and str(code) in responses:
            return None  # described as a normal answer
        return Verdict("server-error", f"Answered {code}", code)
    if code in SIZE_LIMITS or code == 429 or 300 <= code < 400 or len(text) >= probe.MAX_BODY:
        return None
    kind = reply["headers"].get("content-type", "").partition(";")[0].strip().lower()
    value: Any = None
    if "json" in kind and text:
        try:
            value = json.loads(text, parse_constant=_not_a_number)
        except RecursionError:
            return None
        except ValueError as error:
            return Verdict("invalid-json", f"The {code} answer is labelled JSON but does not parse: {error}"[:200], code)
    described = probe.documented(responses, code) if responses else None
    if described is None:
        return Verdict("contradiction", f"Status {code} is not described", code) if responses and code < 300 else None
    described = probe.deref(described, operation.root)
    content, schema = described.get("content") or {}, described.get("schema")
    if code == 204 or not (content or schema):
        return None
    if content:
        media = next((item for name, item in content.items() if _covers(str(name).lower(), kind)), None)
        if media is None:
            return Verdict("contradiction", f"The {code} answer has the type {kind[:60] or 'none'}, which is not described", code)
        schema = (media or {}).get("schema")
    if "json" not in kind:
        return None
    if not text:
        return Verdict("invalid-json", f"The {code} answer is labelled JSON but is empty", code)
    problem = probe.mismatch(value, schema, operation.root) if schema else ""
    return Verdict("contradiction", f"The {code} answer does not fit its description: {problem}"[:300], code) if problem else None


def _covers(described: str, kind: str) -> bool:
    described = described.partition(";")[0].strip()
    return described in {kind, "*/*"} or (described.endswith("/*") and kind.startswith(described[:-1]))


# --- running ---------------------------------------------------------------------------------------


WRONG_ANSWER = {"invalid-json", "contradiction"}  # the application answered, but not as described


def kind_of(changes: Changes) -> str:
    return "valid" if not changes else changes[0].kind if len(changes) == 1 else "mixed"


class Run:
    """Tests one operation and collects what the report needs."""

    def __init__(self, client: Paced, operation: Operation, spec: dict[str, Any], replay: bool) -> None:
        self.client, self.operation, self.spec, self.replay = client, operation, spec, replay
        self.counts: dict[str, Counter[str]] = {}
        self.failures: dict[tuple[str, str], dict[str, Any]] = {}
        self.unrepeated: list[dict[str, Any]] = []
        self.reported: set[tuple[bool, str]] = set()  # (wrong answer?, kind of input) that api.contract reports anyway
        self.refused: set[int] = set()
        self.accepted = self.unjudged = 0
        self.note = ""  # why the operation was not tested to the end

    def result(self) -> dict[str, Any]:
        return {"method": self.operation.method, "path": self.operation.path, "note": self.note,
                "counts": {kind: dict(count) for kind, count in self.counts.items()},
                "failures": list(self.failures.values()), "unrepeated": self.unrepeated, "accepted": self.accepted,
                "refused": sorted(self.refused), "unjudged": self.unjudged}

    def __call__(self) -> None:
        if self.replay:
            self.reported = contract_failures(self.client, self.operation, self.spec)
        reply, verdict = self.send(())
        self.count("valid", reply)
        if reply["status"] in {401, 403}:
            self.note = "credentials"
            return
        if verdict:
            self.failed((), reply, verdict)
            if verdict.problem not in WRONG_ANSWER:
                self.note = "the ordinary request already fails, so unusual input was not sent"
                return
        inputs, cut = self.operation.inputs(self.spec["seed"])
        if cut:
            self.note = f"{cut} further inputs were left out"
        for changes in inputs:
            kind = kind_of(changes)
            if ("hang", kind) in self.failures:
                continue  # each one costs a full timeout
            try:
                reply, verdict = self.send(changes)
            except ValueError:
                continue  # the value does not fit into this request
            self.count(kind, reply)
            if reply["status"] == 429:
                self.note = "the application limits the rate of requests"
                return
            if kind in {"type", "missing"} and 200 <= reply["status"] < 300:
                self.accepted += 1
            if 400 <= reply["status"] < 500 and reply["status"] not in SIZE_LIMITS and self.operation.responses \
                    and probe.documented(self.operation.responses, reply["status"]) is None:
                self.refused.add(reply["status"])
            if verdict:
                self.failed(changes, reply, verdict)

    def send(self, changes: Changes) -> tuple[dict[str, Any], Verdict | None]:
        url, headers, body = self.operation.request(changes)
        reply = self.client.request(self.operation.method, url, {"Accept": "application/json, */*;q=0.5"} | headers, body)
        verdict = judge(self.operation, reply)
        if verdict and not reply["status"]:
            if not answers(self.client, self.spec):
                raise Dead
            if verdict.problem == "no-answer" and len(body or url) > BIG_REQUEST:
                self.unjudged += 1  # a server may close the connection instead of reading all of a large request
                verdict = None
        return reply, verdict

    def count(self, kind: str, reply: dict[str, Any]) -> None:
        self.counts.setdefault(kind, Counter())[str(reply["status"] or "none")] += 1

    def failed(self, changes: Changes, reply: dict[str, Any], verdict: Verdict) -> None:
        """Record a failure if it repeats. One entry per defect: the kind of input, or the status of a wrong answer."""
        wrong = verdict.problem in WRONG_ANSWER
        key = verdict.problem, str(verdict.status) if wrong else kind_of(changes)
        if key in self.failures:
            also = self.failures[key]["also"]
            if len(also) < ALSO and describe_all(changes) not in also:
                also.append(describe_all(changes))  # it may have another cause, so the report must name it
            return
        smallest = Shrink(self.send, verdict, tries=3 if verdict.problem == "hang" else SHRINK_TRIES)
        if not (smallest.fails(changes) or smallest.fails(changes)):
            self.unrepeated.append({"kind": kind_of(changes), "detail": verdict.detail, "input": describe_all(changes)})
            return
        smallest.search(changes)
        kind = kind_of(smallest.changes)
        key = verdict.problem, str(verdict.status) if wrong else kind
        text = describe_all(smallest.changes)
        self.failures.setdefault(key, {
            "problem": verdict.problem, "kind": kind, "status": smallest.verdict.status, "detail": smallest.verdict.detail,
            "input": text, "also": [], "worked": smallest.worked, "reported": (wrong, kind) in self.reported,
            "exchange": evidence(smallest.reply, describe_all(changes), text, smallest.worked, smallest.verdict.detail)})


class Shrink:
    """Looks for the smallest input that still fails in the same way."""

    def __init__(self, send: Callable[[Changes], tuple[dict[str, Any], Verdict | None]], verdict: Verdict,
                 tries: int) -> None:
        self.send, self.verdict, self.tries = send, verdict, tries
        self.changes: Changes = ()
        self.reply: dict[str, Any] = {}
        self.worked = ""  # the nearest value that works

    def fails(self, candidate: Changes) -> bool:
        """Out of tries, or at a limit, the answer is no. If a real limit was reached, the next request says so again."""
        if self.tries <= 0:
            return False
        self.tries -= 1
        try:
            reply, seen = self.send(candidate)
        except (ValueError, Stop):
            return False
        if not seen or seen.problem != self.verdict.problem or (
                seen.problem in WRONG_ANSWER and seen.status != self.verdict.status):
            return False
        self.changes, self.reply, self.verdict = candidate, reply, seen
        return True

    def search(self, changes: Changes) -> None:
        if self.verdict.problem in WRONG_ANSWER and changes and self.fails(()):
            return  # the input does not matter
        for change in changes:
            if len(self.changes) > 1:
                self.fails(tuple(item for item in self.changes if item is not change))
        for index in range(len(self.changes)):
            self._reduce(index)

    def _reduce(self, index: int) -> None:
        """Halve the distance between a value that works and the one that fails."""
        change = self.changes[index]
        value: Any = change.value
        sizes: list[int] | range
        if change.kind == "nesting":
            sizes = range(1, value + 1)
        elif change.kind == "number" and isinstance(value, int):
            sizes = [step for step in LADDER if step < abs(value)] + [abs(value)]
        elif change.kind in {"long", "text"}:
            sizes = range(1, len(value) + 1)
        else:
            return

        def build(size: int) -> Change:
            smaller = value[:size] if isinstance(value, str | list) else -size if value < 0 else size
            return change._replace(value=smaller)

        def fails(candidate: Change) -> bool:
            return self.fails((*self.changes[:index], candidate, *self.changes[index + 1:]))

        low, high = -1, len(sizes) - 1  # sizes[high] fails; sizes[low] worked, if there is one
        while high - low > 1 and self.tries > 0:
            middle = (low + high) // 2
            if fails(build(sizes[middle])):
                high = middle
            else:
                low = middle
        if change.kind == "text":
            fails(change._replace(value=value[sizes[high] - 1]))  # often one character is enough
        elif low >= 0 and len(self.changes) == 1:
            self.worked = describe(build(sizes[low]))


def describe_all(changes: Changes) -> str:
    return " and ".join(map(describe, changes)) or "the ordinary request"


def evidence(reply: dict[str, Any], first: str, smallest: str, worked: str, detail: str) -> str:
    notes = [detail, f"Smallest input found that fails: {smallest}"]
    if first != smallest:
        notes.append(f"First seen with: {first}")
    if worked:
        notes.append(f"Still works: {worked}")
    if len(reply["body"]) > 500:
        notes.append(f"The request body has {len(reply['body']):,} characters. The first 500 are shown")
    shown = reply | {"path": shorten(reply["path"], 500)}
    return probe.redact("\n".join(notes)) + "\n\n" + str(probe.exchange(shown, 1500))


def contract_failures(client: Paced, operation: Operation, spec: dict[str, Any]) -> set[tuple[bool, str]]:
    """Send what the api.contract step sends, to learn which failures it reports anyway."""
    cases = probe.Cases()
    check = probe._check_get if operation.method == "GET" else probe._check_write
    check(client, operation.described, operation.root, cases)
    if any(not item["code"] for item in cases.items) and not answers(client, spec):
        raise Dead
    names = {"without required fields": "missing", "wrong type": "type", "text for numeric": "type"}
    found = set()
    for item in cases.items:
        kind = "valid" if item["title"] == f"GET {operation.path}" else next(
            (kind for words, kind in names.items() if words in item["title"]), "")
        if kind and item["problem"] in {"server_error", "schema", "undocumented"}:
            found.add((item["problem"] != "server_error", kind))
    return found


def answers(client: Paced, spec: dict[str, Any]) -> bool:
    """Any HTTP answer counts. A server that handles one request at a time gets some time to recover."""
    patient = probe.Client(client.base, client.host, timeout=5)
    end = time.monotonic() + spec["alive_s"]
    while True:
        if patient.request("GET", spec["health"])["status"]:
            return True
        if time.monotonic() > end:
            return False
        time.sleep(0.5)


def unsafe(described: dict[str, Any], names: str) -> bool:
    """Whether an operation removes data or ends a session, judging by its method and every name it has."""
    words = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", f"{described['path']} {names}")
    return bool(described["method"] == "DELETE" or probe.UNSAFE.search(words) or probe.LOGOUT.search(words)
                or (described["method"] != "GET" and probe.RISKY.search(words)))


def names_of(root: dict[str, Any], described: dict[str, Any]) -> str:
    """operationId and summary, which probe.operations() leaves out."""
    # The described path starts with the server's prefix, and /admin/items also ends with /items: the longest one is right.
    for path, item in sorted(root["paths"].items(), key=lambda pair: -len(str(pair[0]))):
        found = probe.deref(item, root).get(described["method"].lower())
        if isinstance(found, dict) and described["path"].endswith(str(path)):
            return f"{found.get('operationId', '')} {found.get('summary', '')}"
    return ""


def fuzz(client: Paced, spec: dict[str, Any]) -> dict[str, Any]:
    if not answers(client, spec):
        return {"reachable": False}
    root, source = spec["openapi"], spec["openapi_file"]
    if not root:
        root, source = probe.find_spec(client)
    result: dict[str, Any] = {"reachable": True, "alive_after": True, "source": source, "operations": 0, "results": [],
                              "skipped": [], "not_reached": [], "broken": [], "last": []}
    if not root:
        return result
    chosen = []
    for number, described in enumerate(probe.operations(root)):
        name = f"{described['method']} {described['path']}"
        result["operations"] += 1
        if unsafe(described, names_of(root, described)):
            result["skipped"].append(name)
        else:
            chosen.append((name, described, spec["contract_runs"] and number < CONTRACT_OPERATIONS))
    ended = False
    for number, (name, described, replay) in enumerate(chosen):
        if ended:
            result["not_reached"].append(name)
            continue
        # A fair share of what is left, so that one slow or complex operation does not use up everything.
        now, waiting = time.monotonic(), len(chosen) - number
        client.operation_end = now + (client.end - now) / waiting
        client.quota = client.sent + max(1, (client.limits["requests"] - client.sent) // waiting)
        try:
            run = Run(client, Operation(described, root), spec, replay)
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError) as error:
            result["broken"].append(f"{name} ({type(error).__name__})")
            continue
        try:
            run()
        except Stop as stop:
            run.note, ended = "a limit on time or requests was reached", stop.whole
        except Dead:
            result["alive_after"], ended = False, True
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError) as error:
            run.note = f"its description could not be used ({type(error).__name__})"
        if run.counts:
            result["results"].append(run.result())
        else:
            result["not_reached" if ended else "broken"].append(name)
    if result["alive_after"]:
        result["alive_after"] = answers(client, spec)
    return result | {"requests": client.sent, "last": [probe.redact(item) for item in client.last]}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--host")
    options = parser.parse_args()
    with open(options.input, encoding="utf-8") as handle:
        spec = json.load(handle)
    sys.set_int_max_str_digits(0)
    try:
        result = fuzz(Paced(options.base, options.host, spec["limits"]), spec)
    except Exception as error:  # noqa: BLE001 - a traceback could quote a value from the application
        print(probe.redact(f"{type(error).__name__}: {error}"), file=sys.stderr)
        return 1
    json.dump(result, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
