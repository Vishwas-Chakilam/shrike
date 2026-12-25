"""Follows multi-step journeys inside the sandbox network and prints what happened as JSON.

Standard library only. The host decides which requests are sent and what the observations mean. Sessions and saved
values live only in this process. Whatever is printed is masked, because the output is kept as a log.
Usage: python journeys.py JOB.json --base URL [--account FILE]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from typing import Any
from urllib.parse import quote, unquote, urlsplit
from uuid import uuid4

try:
    import probe  # type: ignore[import-not-found]  # mounted next to this file
    from redaction import redact  # type: ignore[import-not-found]
except ImportError:
    from shrike.redaction import redact
    from shrike.sidecar import probe

EXCERPT = 600
PLACEHOLDER = re.compile(r"\{\{([a-z][a-z0-9_]{0,30})\}\}")
SOFT_DELETE = re.compile(r"(?i)delete|archiv|removed|trash|inactive|is_?active|^active$|^status$|^state$|cancel")
MARKERS = ("unique", "changed", "other")


class Follower:
    """One round of one journey: the values saved so far, and the clients to send with."""

    def __init__(self, anonymous: probe.Client, user: probe.Client | None, secrets: list[str]) -> None:
        self.anonymous, self.user, self.secrets = anonymous, user, secrets
        self.values: dict[str, Any] = {name: uuid4().hex[:8] for name in MARKERS}
        self.replaced: dict[str, Any] = {}  # what was created instead of the first choice
        self.id_names: set[str] = set()

    def fill(self, value: Any) -> Any:
        if isinstance(value, str):
            whole = PLACEHOLDER.fullmatch(value)
            return self.values[whole[1]] if whole else PLACEHOLDER.sub(lambda m: str(self.values[m[1]]), value)
        if isinstance(value, list):
            return [self.fill(item) for item in value]
        if isinstance(value, dict):
            return {key: self.fill(item) for key, item in value.items()}
        return value

    def send(self, step: dict[str, Any], body: Any) -> dict[str, Any]:
        client = self.user if step["signed_in"] and self.user else self.anonymous
        path = PLACEHOLDER.sub(lambda m: quote(str(self.values[m[1]]), safe=""), step["path"])
        headers, data = {"Accept": "application/json, */*;q=0.5"}, None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(self.fill(body)).encode()
        reply = client.request(step["method"], path, headers, data)
        learn(client, self.secrets)
        return reply

    def step(self, step: dict[str, Any]) -> dict[str, Any]:
        # A value outside the limits is tested in a body that is otherwise known to be accepted.
        reply = self.send(step, self.replaced | step["wrong"] if step["wrong"] and self.replaced else step["body"])
        fallback = step["fallback"] is not None and reply["status"] in {400, 409, 422}
        if fallback:  # the first body used invented text; this one uses the examples in the description
            reply = self.send(step, step["fallback"])
            self.replaced = step["fallback"]
        try:
            data = json.loads(reply["text"])
        except (ValueError, RecursionError):
            data = None
        seen: dict[str, Any] = {
            "status": reply["status"], "error": str(reply.get("error", ""))[:300], "ms": reply["ms"], "json": data is not None,
            "asks_password": probe.asks_password(reply["text"]), "fallback": fallback, "saved": {},
            "fields": {name: compare(data, name, self.fill(value if step["body"] else self.replaced.get(name, value)))
                       for name, value in step["compare"].items()},
            "markers": [name for name in MARKERS if self.values[name] in reply["text"].lower()],
            "listed": None, "soft_delete": any(SOFT_DELETE.search(name) for name in keys(data)),
            "exchange": show(reply, self.secrets)}
        if step["listing"] and data is not None:
            seen["listed"] = listed(data, self.values.get("id"), self.id_names)
        if 200 <= reply["status"] < 300:
            for name, wanted in step["save"].items():
                value, source = pick(data, wanted, reply["headers"].get("location", ""), step["path"])
                if source:
                    self.values[name], seen["saved"][name] = value, source
                    self.id_names |= set(wanted)
        return seen


def learn(client: probe.Client, secrets: list[str]) -> None:
    """Remember session values, so that they are masked wherever the application repeats them."""
    for value in [*client.cookies.values(), client.token]:
        if len(value) >= 6 and value not in secrets:
            secrets += probe.disguises(value)


def show(reply: dict[str, Any], secrets: list[str]) -> str:
    """Masked before it is shortened: half a secret would no longer be recognised."""
    order = sorted(set(secrets), key=len, reverse=True)
    return probe.mask(probe.exchange(reply | {name: redact(probe.mask(reply[name], order)) for name in ("text", "body")},
                                     EXCERPT), order)


def objects(data: Any) -> list[dict[str, Any]]:
    """The answer itself and what it wraps, as in {"data": {...}}."""
    found = [data] if isinstance(data, dict) else []
    return found + [item for item in (data.values() if found else []) if isinstance(item, dict)]


def keys(data: Any) -> list[str]:
    return [name for item in objects(data) for name in item][:200]


def pick(data: Any, wanted: list[str], location: str, path: str) -> tuple[Any, str]:
    """The identifier of a new item and where it was found. `wanted` starts with the name of the path parameter."""
    def usable(value: Any) -> bool:
        return isinstance(value, (str, int)) and not isinstance(value, bool) and 0 < len(str(value)) <= 200

    def named(name: str) -> Any:
        return next((item[name] for item in objects(data) if usable(item.get(name))), None)

    if (value := named(wanted[0])) is not None:
        return value, "parameter"
    parts = urlsplit(location).path
    if location and parts.startswith(path.rstrip("/") + "/"):
        last = unquote(parts.rstrip("/").rpartition("/")[2])
        if usable(last) and last not in {".", ".."}:
            return last, "location"
    for name in wanted[1:]:
        if (value := named(name)) is not None:
            return value, "convention"
    return None, ""


def compare(data: Any, name: str, sent: Any) -> str:
    """same, differs or missing. Applications may trim text or change its case, and write 1 as "1" or 1.0."""
    for item in objects(data):
        if name in item:
            got = item[name]
            if got == sent or (isinstance(sent, str) and isinstance(got, str)
                               and " ".join(got.lower().split()) == " ".join(sent.lower().split())):
                return "same"
            return "same" if not isinstance(got, (dict, list)) and str(got) == str(sent) else "differs"
    return "missing"


def listed(data: Any, identifier: Any, names: set[str]) -> bool | None:
    """Whether a list holds an item with this identifier. None if the answer has no list."""
    lists = [data] if isinstance(data, list) else [value for item in objects(data) for value in item.values()
                                                   if isinstance(value, list)]
    if not lists:
        return None
    return any(isinstance(item, dict) and str(identifier) in {str(item[name]) for name in names if name in item}
               for found in lists for item in found)


def satisfied(step: dict[str, Any], seen: dict[str, Any]) -> bool:
    """Whether the next step still makes sense. The verdict is made elsewhere."""
    if step["optional"]:
        return bool(seen["status"])
    if any(name not in seen["saved"] for name in step["save"]):  # later steps need these values
        return False
    if step["expect"] == "status":
        return seen["status"] in step["status"] and "differs" not in seen["fields"].values()
    return 200 <= seen["status"] < 300


def follow(journey: dict[str, Any], follower: Follower) -> list[dict[str, Any]]:
    records = []
    for step in journey["steps"]:
        records.append(follower.step(step))
        if not satisfied(step, records[-1]):
            break
    return records


def shown(client: probe.Client, path: str, text: str) -> tuple[bool, dict[str, Any]]:
    """Whether a page is there for this client, and not only its login form."""
    reply = client.request("GET", path)
    fine = 200 <= reply["status"] < 300 and not probe.asks_password(reply["text"])
    return fine and (not text or text in reply["text"]), reply


def refused(reply: dict[str, Any]) -> bool:
    """Whether the application asks for a sign-in. A page that is missing or broken says nothing about that."""
    return reply["status"] in {401, 403} or 300 <= reply["status"] < 400 or probe.asks_password(reply["text"])


def session(anonymous: probe.Client, account: dict[str, str], job: dict[str, Any], secrets: list[str]) -> dict[str, Any]:
    """Sign in, see a page only a signed-in user sees, sign out, and ask for that page again."""
    client = anonymous.session()
    first = client.follow(account["login_path"])
    login = probe.sign_in(client, account)
    learn(client, secrets)
    result: dict[str, Any] = {"login": login["ok"], "page": "", "template": "", "refused": False, "sign_out": None, "known": False,
                              "still_shown": None, "refused_after": False, "token": bool(client.token), "exchanges": []}
    if not login["ok"]:
        return result
    text = account.get("success_text", "")
    pages = [(path, probe.fill(path)) for path in job["protected"]] + [(login["path"], login["path"]), ("/", "/")]
    for template, path in pages:
        seen, reply = shown(client, path, text)
        visible, other = shown(anonymous, path, text)
        if seen and not visible and (refused(other) or not result["page"]):
            result |= {"page": path, "template": template, "refused": refused(other), "exchanges": [
                ["Signed in", show(reply, secrets)], ["Not signed in", show(other, secrets)]]}
        if result["refused"]:
            break
    if not result["page"]:
        return result
    home = client.request("GET", "/")
    screens = [{"path": login["path"], "text": login["text"]}, home, first]
    left = probe.sign_out(client, screens, job["endpoints"])
    if left is None:
        return result
    offered = [client.local(link, page["path"]) for page in screens for link in probe.Forms(page["text"]).links]
    offered += [client.local(form["action"], page["path"]) for page in screens
                for form in probe.Forms(page["text"]).forms]
    result["known"] = left["path"] in {*offered, *(item["path"] for item in job["endpoints"])}
    confirm = next((form for form in probe.Forms(left["text"]).forms
                    if probe.LOGOUT.search(form["action"] or left["path"])), None)
    if confirm and left["status"] == 200:  # some applications ask "Do you really want to sign out?"
        left = probe.submit(client, left, confirm, {}) or left
    learn(client, secrets)
    result["sign_out"] = left["status"]
    result["still_shown"], after = shown(client, result["page"], text)
    result["after"], result["refused_after"] = after["status"], refused(after)
    result["exchanges"] += [["Signing out", show(left, secrets)], ["After signing out", show(after, secrets)]]
    return result


def run(base: str, job: dict[str, Any], account: dict[str, str] | None, secrets: list[str]) -> dict[str, Any]:
    anonymous = probe.Client(base)
    first = anonymous.request("GET", "/")
    if not first["status"]:
        return {"reachable": False, "error": str(first.get("error", ""))[:300]}
    if job["mode"] == "describe":
        spec, source = probe.find_spec(anonymous)
        return {"reachable": True, "openapi": spec, "source": source}
    deadline = time.monotonic() + job["time_limit_s"]
    result: dict[str, Any] = {"reachable": True, "login": None, "sessions": [], "rounds": {}}
    user = None
    if account:
        client = anonymous.session()
        login = probe.prove_sign_in(client, account)
        learn(client, secrets)
        result["login"] = {name: login[name] for name in ("ok", "found", "detail")}
        user = client if login["ok"] else None
    # Twice, so that something that happens once, such as a job that tidies up, is not taken for a defect.
    for _ in range(2):
        for journey in job["journeys"]:
            if time.monotonic() < deadline:
                result["rounds"].setdefault(journey["journey_id"], []).append(
                    follow(journey, Follower(anonymous, user, secrets)))
    # Signing out comes last: some applications end every session of the account.
    for _ in range(2 if account and user else 0):
        if account and time.monotonic() < deadline:
            result["sessions"].append(session(anonymous, account, job, secrets))
    last = anonymous.request("GET", "/")
    return result | {"alive_after": bool(last["status"])}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("job")
    parser.add_argument("--base", required=True)
    parser.add_argument("--account", help="File with the test account. It is deleted as soon as it has been read")
    options = parser.parse_args()
    with open(options.job, encoding="utf-8") as handle:
        job = json.load(handle)
    account, secrets = None, []
    if options.account:
        with open(options.account, encoding="utf-8") as handle:
            account = json.load(handle)
        os.unlink(options.account)
        secrets = probe.disguises(account["password"]) + probe.disguises(f"{account['username']}:{account['password']}")
    try:
        result = run(options.base, job, account, secrets)
    except Exception as error:  # noqa: BLE001
        # A traceback could quote a value from the application or the account.
        print(probe.mask(redact(f"{type(error).__name__}: {error}"), secrets), file=sys.stderr)
        return 1
    json.dump(probe.mask(result, sorted(set(secrets), key=len, reverse=True)), sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
