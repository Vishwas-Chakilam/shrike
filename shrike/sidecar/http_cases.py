"""Runs declarative HTTP cases inside the sandbox network and prints the results as JSON.

Standard library only: this file runs in a plain python image. It makes no judgement, it only records what the
application did, with secrets masked because its output is kept as a log.
Usage: python http_cases.py CASES.json
"""

import http.client
import json
import sys
import time
from urllib.parse import urlsplit

try:
    from redaction import redact  # type: ignore[import-not-found]  # mounted next to this file
except ImportError:
    from shrike.redaction import redact

CASE_TIMEOUT_S = 10
BODY_LIMIT = 256 * 1024
BODY_SHOWN = 2000


def elapsed(started):
    return round((time.monotonic() - started) * 1000, 1)


def send(base, method, path, headers, body, timeout=CASE_TIMEOUT_S):
    """One request without following redirects. Returns a dict with either `status` or `error`."""
    started = time.monotonic()
    result: dict[str, object] = {"status": None, "error": None, "detail": "", "headers": {}, "body": "", "keys": None}
    connection = http.client.HTTPConnection(base.hostname, base.port or 80, timeout=timeout)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        result["status"] = response.status
        result["headers"] = {
            name.lower(): redact(f"{name}: {value}").partition(": ")[2][:500]
            for name, value in response.getheaders()[:50]}
        data = b""
        try:
            while len(data) < BODY_LIMIT and time.monotonic() - started < timeout:
                chunk = response.read1(65536)
                if not chunk:
                    break
                data += chunk
        except (OSError, http.client.HTTPException) as error:
            result["detail"] = f"The body was not complete: {type(error).__name__}"
        result["duration_ms"] = elapsed(started)  # before the work of masking
        text = data.decode("utf-8", "replace")
        result["body"] = redact(text)[:BODY_SHOWN]
        try:
            parsed = json.loads(text)
        except (ValueError, RecursionError):
            parsed = None
        if isinstance(parsed, dict):
            result["keys"] = sorted(parsed)[:200]
    except TimeoutError:
        result["error"] = "timeout"
    except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError) as error:
        result["error"], result["detail"] = "disconnected", type(error).__name__
    except (OSError, http.client.HTTPException, ValueError) as error:
        result["error"], result["detail"] = "failed", f"{type(error).__name__}: {error}"[:300]
    finally:
        connection.close()
    result.setdefault("duration_ms", elapsed(started))
    return result


def answers(base, path, seconds):
    """Any HTTP response counts: the question is only whether the application is there."""
    deadline = time.monotonic() + seconds
    while True:
        if send(base, "GET", path, {}, None, timeout=5)["status"] is not None:
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(0.5)


def main():
    with open(sys.argv[1], encoding="utf-8") as file:
        job = json.load(file)
    base = urlsplit(job["base_url"])
    deadline = time.monotonic() + job["time_limit_s"]
    output = {"reachable": answers(base, job["probe_path"], 15), "alive_after": False, "results": []}
    if output["reachable"]:
        for case in job["cases"]:
            if time.monotonic() > deadline:
                break
            body = case["body"].encode("utf-8") if case["body"] is not None else None
            result = send(base, case["method"], case["path"], case["headers"], body)
            output["results"].append({"case_id": case["case_id"], **result})
        output["alive_after"] = answers(base, job["probe_path"], 30)  # a restart is not a crash
    json.dump(output, sys.stdout)


if __name__ == "__main__":
    main()
