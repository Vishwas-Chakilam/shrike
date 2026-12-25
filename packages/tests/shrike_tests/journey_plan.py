"""Recognises journeys in an API description, as data. Nothing here sends a request.

The description comes from the project, so its size is bounded and only plain values are taken from it.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterator
from typing import Any, Literal

import yaml
from pydantic import Field, ValidationError

from shrike import target as p
from shrike.context import StepContext
from shrike.contracts import Endpoint, Model
from shrike.redaction import redact
from shrike.sidecar.probe import RISKY, UNSAFE, deref, operations
from shrike_tests.func_generated import PARAMETER, methods_of, requestable

MAX_SPEC = 5 * 1024 * 1024
MAX_NODES = 200_000
MAX_OPERATIONS = 300
MAX_JOURNEYS = 30
MAX_BODY = 16 * 1024
PRIVATE_NAME = re.compile(r"(?i)pass|pwd|secret|token|\bpin\b")
# Whole parts of an address, so that /authors is not mistaken for a sign-in.
SIGN_IN = re.compile(r"(?i)/(?:(?:log|sign)[-_]?(?:in|up|on|out|off)|register|tokens?|o?auth2?|sessions?|password[^/]*)(?=/|$)")
Method = Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
Check = Literal["denied", "create", "read", "update", "reread", "list", "delete", "gone", "valid", "limit", "unstored", "model"]


class JourneyStep(Model):
    """One request. `{{name}}` in a path or body stands for a marker or for something saved by an earlier step."""

    label: str
    check: Check
    method: Method
    path: str
    template: str
    signed_in: bool = True
    body: Any = None
    fallback: Any = None
    wrong: dict[str, Any] = {}  # the one field of `body` that is outside its limits
    save: dict[str, list[str]] = {}
    compare: dict[str, Any] = {}
    listing: bool = False
    expect: Literal["success", "status"] = "success"
    status: list[int] = []
    optional: bool = False  # the journey goes on whatever the answer is
    documented: bool = True


class Journey(Model):
    journey_id: str
    title: str
    category: Literal["journey", "validation"] = "journey"
    source: Literal["rule", "model"] = "rule"
    parameter: str = ""
    steps: list[JourneyStep] = Field(min_length=1, max_length=14)
    requirement_ids: list[str] = []


class Operation(Model):
    method: Method
    path: str
    secured: bool = False  # according to the description or the source code
    promised: bool = False  # the description itself requires credentials
    documented: bool = True
    body: Any = None  # the JSON schema of the request
    has_body: bool = False


# --- reading the description ---------------------------------------------------------------------


def _plain(value: Any, budget: list[int], depth: int = 0) -> Any:
    """Plain JSON values only. YAML aliases can make a small file enormous, so nodes are counted while copying."""
    budget[0] -= 1
    if budget[0] < 0 or depth > 60:
        raise ValueError("the description is too large or too deeply nested")
    if isinstance(value, dict):
        return {str(key)[:300]: _plain(item, budget, depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        return [_plain(item, budget, depth + 1) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value if value is None or isinstance(value, (str, int, float, bool)) else str(value)


def plain(value: Any) -> Any:
    return _plain(value, [MAX_NODES])


def read_spec(ctx: StepContext, files: list[str], gaps: list[str]) -> dict[str, Any] | None:
    for name in files:
        path = ctx.target / name
        try:
            if not p.inside(path, ctx.target) or not path.is_file():
                continue
            if path.stat().st_size > MAX_SPEC:
                raise ValueError("it is larger than 5 MiB")
            text = path.read_text(encoding="utf-8")
            data = json.loads(text) if name.endswith(".json") else yaml.safe_load(text)
            spec = plain(data)
            if isinstance(spec, dict) and isinstance(spec.get("paths"), dict):
                return spec
            raise ValueError("it has no paths")
        except (OSError, ValueError, TypeError, RecursionError, yaml.YAMLError) as error:
            gaps.append(redact(f"{name} could not be used: {(str(error) or type(error).__name__).splitlines()[0][:200]}"))
    return None


def list_operations(spec: dict[str, Any] | None, endpoints: list[Endpoint], gaps: list[str]) -> list[Operation]:
    """What the description names, then endpoints that only discovery found."""
    found: dict[tuple[str, str], Operation] = {}
    known: list[dict[str, Any]] = []
    try:
        known = operations(spec) if spec else []
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        gaps.append("The API description has an unexpected structure and was not used")
    for item in known:
        try:
            schema = resolved(item["body"], spec or {})
            operation = Operation(method=item["method"], path=item["path"], secured=item["secured"], promised=item["secured"], body=schema or None,
                                  has_body=bool(schema))
        except (ValidationError, AttributeError, TypeError, ValueError, RecursionError):
            continue
        if requestable(Endpoint(method=item["method"], path=item["path"], file="")):
            found.setdefault((operation.method, shape(operation.path)), operation)
    for endpoint in sorted(endpoints, key=lambda item: (item.path, item.method)):
        if requestable(endpoint):
            for method in methods_of(endpoint):
                key = method, shape(endpoint.path)
                if key not in found:
                    found[key] = Operation(method=method, path=endpoint.path, secured=bool(endpoint.auth_hint), documented=False)
                elif endpoint.auth_hint:
                    found[key].secured = True
    if len(found) > MAX_OPERATIONS:
        gaps.append(f"Only {MAX_OPERATIONS} of {len(found)} operations were considered for journeys")
    return list(found.values())[:MAX_OPERATIONS]


def shape(path: str) -> str:
    """/items/{id}, /items/<int:number> and /items/:id are the same place."""
    return PARAMETER.sub("{}", path).rstrip("/") or "/"


def optional_security(spec: dict[str, Any] | None) -> bool:
    """`security: [{...}, {}]` means that signing in is optional."""
    if not spec:
        return False
    places = [spec, *(operation for item in spec["paths"].values() if isinstance(item, dict)
                      for operation in item.values() if isinstance(operation, dict))]
    return any({} in place["security"] for place in places if isinstance(place.get("security"), list))


# --- bodies --------------------------------------------------------------------------------------


def resolved(schema: Any, root: dict[str, Any], depth: int = 0) -> dict[str, Any]:
    """The schema with references, allOf and nullable alternatives worked out, for at most four levels."""
    schema = dict(deref(schema, root))
    for name, kind in (("properties", dict), ("required", list), ("allOf", list), ("anyOf", list), ("oneOf", list)):
        if not isinstance(schema.get(name, kind()), kind):
            del schema[name]
    if depth > 3:
        return {key: schema[key] for key in ("type",) if key in schema}
    for part in (schema.pop("allOf", None) or [])[:20]:
        part = resolved(part, root, depth + 1)
        properties = {**(schema.get("properties") or {}), **(part.get("properties") or {})}
        required = [*(schema.get("required") or []), *(part.get("required") or [])]
        schema = {**part, **schema, **({"properties": properties} if properties else {}),
                  **({"required": required} if required else {})}
    for name in ("anyOf", "oneOf"):
        options = [resolved(item, root, depth + 1) for item in (schema.pop(name, None) or [])[:5]]
        if chosen := next((item for item in options if item.get("type") != "null"), None):
            schema = {**chosen, **schema}
    if isinstance(schema.get("type"), list):
        schema["type"] = next((item for item in schema["type"] if item != "null"), "string")
    if isinstance(schema.get("properties"), dict):
        schema["properties"] = {name: resolved(item, root, depth + 1) for name, item in
                                list(schema["properties"].items())[:40]}
        schema.setdefault("type", "object")
    if "items" in schema:
        schema["items"] = resolved(schema["items"], root, depth + 1)
    return schema


def _given(schema: dict[str, Any]) -> tuple[bool, Any]:
    """A value the description itself offers."""
    for name in ("example", "const", "default"):
        if schema.get(name) is not None:
            return True, schema[name]
    for name in ("examples", "enum"):
        if isinstance(schema.get(name), list) and schema[name]:
            return True, schema[name][0]
    return False, None


def _number(schema: dict[str, Any], name: str) -> float | None:
    value = schema.get(name)
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _free_text(name: str, schema: dict[str, Any]) -> bool:
    longest = _number(schema, "maxLength")
    return (schema.get("type") == "string" and not {"format", "enum", "const", "pattern"} & schema.keys()
            and not PRIVATE_NAME.search(name) and (longest is None or longest >= 8))


def text_for(name: str, schema: dict[str, Any], marker: str) -> str:
    """Invented text with a marker, so that it can be recognised later. A marker is 8 characters long."""
    tag, longest, shortest = "{{" + marker + "}}", _number(schema, "maxLength"), _number(schema, "minLength") or 0
    if longest is not None and longest < 40:
        return tag if longest >= 8 else "x" * int(longest)
    if re.search(r"(?i)e?mail$", name):
        return f"shrike-{tag}@example.com"
    if re.search(r"(?i)(^|_)(url|uri|link|website|homepage)$", name):
        return f"https://example.com/{tag}"
    return f"shrike {tag}" + " x" * min(4000, max(0, math.ceil((shortest - 15) / 2)))


def value_for(name: str, schema: dict[str, Any], marker: str, invent: bool, depth: int = 0) -> Any:
    offered, value = _given(schema)
    if offered and not (invent and _free_text(name, schema)):
        return value
    kind = schema.get("type")
    if kind == "object" or "properties" in schema:
        return body_for(schema, marker, invent, depth + 1)[0] if depth < 4 else {}
    if kind == "array":
        items = schema.get("items")
        return [value_for(name, items if isinstance(items, dict) else {}, marker, invent, depth + 1)] \
            if schema.get("minItems") and depth < 4 else []
    if kind in {"integer", "number"}:
        return _allowed_number(schema, kind == "integer")
    if kind == "boolean":
        return False
    formats = {"email": "shrike-{{" + marker + "}}@example.com", "date": "2030-01-01", "date-time": "2030-01-01T00:00:00Z",
               "uuid": "00000000-0000-4000-8000-000000000001", "uri": "https://example.com/", "time": "12:00:00"}
    if schema.get("format") in formats:
        return formats[schema["format"]]
    if PRIVATE_NAME.search(name):
        return "Shrike-{{" + marker + "}}-aA1!"
    return text_for(name, schema, marker)


def _allowed_number(schema: dict[str, Any], whole: bool) -> float:
    low, high = _number(schema, "minimum"), _number(schema, "maximum")
    above, below = _number(schema, "exclusiveMinimum"), _number(schema, "exclusiveMaximum")
    step = _number(schema, "multipleOf") or 1
    value: float = 1
    if low is not None and value <= low:
        value = low + (step if schema.get("exclusiveMinimum") is True else 0)
    if above is not None and value <= above:
        value = above + step
    if high is not None and value > high:
        value = high
    if below is not None and value >= below:
        value = below - step
    if step > 1:
        value = math.ceil(value / step) * step
    return int(value) if whole else value


def body_for(schema: dict[str, Any], marker: str, invent: bool = True, depth: int = 0) -> tuple[dict[str, Any], dict[str, Any]]:
    """An acceptable object, and those of its fields that carry the marker."""
    properties = {name: item for name, item in (schema.get("properties") or {}).items()
                  if isinstance(item, dict) and not item.get("readOnly")}
    wanted = [name for name in (schema.get("required") or []) if isinstance(name, str) and name in properties]
    body = {name: value_for(name, properties[name], marker, invent, depth) for name in dict.fromkeys(wanted)}
    if not depth and not any(_marked(value, marker) for value in body.values()):
        # Without a recognisable field nothing could be followed, so use an optional one.
        extra = next((name for name, item in properties.items() if name not in body and _free_text(name, item)), None)
        if extra:
            body[extra] = text_for(extra, properties[extra], marker)
    marks = {name: value for name, value in body.items() if _marked(value, marker) and not PRIVATE_NAME.search(name)}
    return body, marks


def _marked(value: Any, marker: str) -> bool:
    return isinstance(value, str) and "{{" + marker + "}}" in value


def safe_body(body: Any, *extra: str) -> bool:
    """Braces in a project's own example must not be taken for a placeholder, and size is bounded."""
    text = json.dumps(body)
    return len(text) <= MAX_BODY and not set(re.findall(r"\{\{([a-z][a-z0-9_]{0,30})\}\}", text)) - {
        "unique", "changed", "other", *extra}


# --- recognising journeys ------------------------------------------------------------------------


def recognise(known: list[Operation], optional: bool, gaps: list[str]) -> list[Journey]:
    """Create, read back, update, list and delete, for every resource whose description says how."""
    by_place = {(item.method, shape(item.path)): item for item in known}
    journeys: list[Journey] = []
    unreadable, undescribed, nested, risky, entrances = [], [], [], [], []
    for create in sorted(known, key=lambda item: item.path):
        name = f"POST {create.path}"
        if create.method != "POST":
            continue
        if SIGN_IN.search(create.path):
            entrances.append(name)
            continue
        if RISKY.search(create.path) or UNSAFE.search(create.path):
            risky.append(name)
            continue
        place = shape(create.path)
        item = {method: by_place.get((method, f"{place}/{{}}")) for method in ("GET", "PUT", "PATCH", "DELETE")}
        listing = by_place.get(("GET", place))
        if PARAMETER.search(create.path):
            nested.append(name)
        elif not item["GET"] and not listing:
            unreadable.append(name)
        elif not isinstance(create.body, dict) or not create.body.get("properties"):
            undescribed.append(name)
        else:
            body, marks = body_for(create.body, "unique")
            examples, _ = body_for(create.body, "unique", invent=False)
            if not safe_body(body) or not safe_body(examples):
                undescribed.append(name)
                continue
            fallback = examples if examples != body else None
            journeys.append(_life_cycle(create, item, listing, body, marks, fallback, optional))
            if checked := _limits(create, listing, body, marks, fallback):
                journeys.append(checked)
    for names, why in ((unreadable, "nothing reads back what they create"),
                       (undescribed, "no API description says which JSON object they accept"),
                       (nested, "they need an existing parent item"),
                       (entrances, "they belong to signing in or registering"),
                       (risky, "their address suggests an effect that cannot be undone")):
        if names:
            gaps.append(f"No journey for {', '.join(names[:10])}{' and others' if len(names) > 10 else ''}: {why}")
    if len(journeys) > MAX_JOURNEYS:
        gaps.append(f"Only {MAX_JOURNEYS} of {len(journeys)} recognised journeys were followed")
    return journeys[:MAX_JOURNEYS]


def _life_cycle(create: Operation, item: dict[str, Operation | None], listing: Operation | None, body: dict[str, Any],
                marks: dict[str, Any], fallback: Any, optional: bool) -> Journey:
    first = next((found for found in item.values() if found), None)
    match = PARAMETER.search(first.path, len(create.path.rstrip("/"))) if first else None
    words = re.split(r"[:=]", match[0].strip("{}<>[]:")) if match else ["id"]
    parameter = words[-1] if match and match[0].startswith("<") else words[0]  # <int:id>, but {id:path}
    singular = re.sub(r"(?i)ies$", "y", create.path.rstrip("/").rpartition("/")[2])
    singular = singular if singular.endswith("y") else singular.removesuffix("s")
    names = [parameter, "id", "_id", "uuid", "guid", f"{singular}_id", f"{singular}Id"]
    steps: list[JourneyStep] = []

    def add(label: str, check: Check, operation: Operation, **extra: Any) -> None:
        path = PARAMETER.sub("{{id}}", operation.path) if operation is not create else create.path
        steps.append(JourneyStep(label=label, check=check, method=operation.method, path=path, template=operation.path,
                                 documented=operation.documented, **extra))

    if create.promised and not optional:
        add("Try to create without signing in", "denied", create, body=body, signed_in=False, optional=True)
    add("Create", "create", create, body=body, fallback=fallback, save={"id": list(dict.fromkeys(names))} if first else {})
    if read := item["GET"]:
        add("Read back", "read", read, compare=marks)
        if change := item["PATCH"] or item["PUT"]:
            wanted, changed = _update(change, set(marks), parameter)
            if changed:
                add("Update", "update", change, body=wanted)
                add("Read the update", "reread", read, compare=changed)
    if listing:
        add("List", "list", listing, listing=bool(first), optional=True)
    if remove := item["DELETE"]:
        add("Delete", "delete", remove)
        if read:
            add("Read after deleting", "gone", read, optional=True)
    verbs = [step.label.lower() for step in steps if step.check not in {"denied", "reread"}]
    return Journey(journey_id="", title=f"{create.path}: {', '.join(verbs)}", steps=steps, parameter=parameter)


def _update(change: Operation, marks: set[str], parameter: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """A body that changes a field the creation filled in. Empty if the description allows no such change."""
    schema = change.body if isinstance(change.body, dict) else {}
    body, changed = body_for(schema, "changed")
    properties = schema.get("properties") or {}
    if change.method == "PATCH" or not changed.keys() & marks:
        for name in sorted(marks & properties.keys()):
            if isinstance(properties[name], dict) and _free_text(name, properties[name]):
                body[name] = changed[name] = text_for(name, properties[name], "changed")
                break
    for name in {parameter, "id"} & body.keys():
        body[name] = "{{id}}"
    changed = {name: value for name, value in changed.items() if name in marks and body.get(name) == value}
    return (body, changed) if safe_body(body, "id") else ({}, {})


def _limits(create: Operation, listing: Operation | None, body: dict[str, Any], marks: dict[str, Any],
            fallback: Any) -> Journey | None:
    """Values just outside the documented limits. A missing or mistyped field is the business of api.contract."""
    path, properties = create.path, create.body["properties"]
    steps = [JourneyStep(label="Create with accepted values", check="valid", method="POST", path=path, template=path,
                         body=body, fallback=fallback)]
    for label, name, value in list(outside(properties))[:8]:
        wrong = {key: item.replace("{{unique}}", "{{other}}") if isinstance(item, str) else item
                 for key, item in body.items()} | {name: value}
        steps.append(JourneyStep(label=label, check="limit", method="POST", path=path, template=path, body=wrong,
                                 wrong={name: value}, optional=True))
    if len(steps) == 1:
        return None
    if listing and marks:
        steps.append(JourneyStep(label="List: nothing that was refused is stored", check="unstored", method="GET",
                                 path=listing.path, template=listing.path, optional=True))
    return Journey(journey_id="", title=f"POST {path} enforces its documented limits", category="validation", steps=steps)


def outside(properties: dict[str, Any]) -> Iterator[tuple[str, str, Any]]:
    for name, schema in properties.items():
        if not isinstance(schema, dict) or schema.get("readOnly") or not name.isprintable() or len(name) > 100:
            continue
        kind = schema.get("type")
        if kind == "string" and not {"format", "enum", "pattern"} & schema.keys():
            shortest, longest = _number(schema, "minLength"), _number(schema, "maxLength")
            if shortest and 1 <= shortest <= 1000:
                yield f"{name} shorter than {shortest:g}", name, "x" * (int(shortest) - 1)
            if longest and longest <= 5000:
                yield f"{name} longer than {longest:g}", name, "x" * (int(longest) + 1)
        elif kind == "string" and isinstance(schema.get("enum"), list):
            yield f"{name} not in the documented list", name, "shrike-not-in-the-list"
        elif kind in {"integer", "number"}:
            low, high = _number(schema, "minimum"), _number(schema, "maximum")
            if low is not None:
                yield f"{name} below {low:g}", name, low - 1
            if high is not None:
                yield f"{name} above {high:g}", name, high + 1
