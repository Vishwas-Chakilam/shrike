"""Measures response times inside the sandbox network. Standard library only.

Usage: python load.py CONFIG OUTPUT. The request limit is enforced here for every request, including the baseline.
"""

import http.client
import json
import math
import sys
import threading
import time
from collections import Counter
from typing import Any
from urllib.parse import urlsplit

BODY_LIMIT = 5_000_000
Result = tuple[str, str, float]  # path, status code or kind of failure, milliseconds


class Load:
    def __init__(self, config: dict[str, Any]) -> None:
        address = urlsplit(config["base_url"])
        self.host, self.port, self.tls = address.hostname or "", address.port, address.scheme == "https"
        self.prefix = address.path.rstrip("/")
        self.timeout = config["timeout_s"]
        self.limit = config["max_requests"]
        self.deadline = time.monotonic() + config["max_seconds"]
        self.sent = 0
        self.lock = threading.Lock()

    def permit(self) -> bool:
        with self.lock:
            if self.sent >= self.limit or time.monotonic() > self.deadline:
                return False
            self.sent += 1
            return True

    def get(self, path: str) -> tuple[str, float]:
        """Return (outcome, milliseconds). Redirects are not followed."""
        kind = http.client.HTTPSConnection if self.tls else http.client.HTTPConnection
        connection = kind(self.host, self.port, timeout=self.timeout)
        started = time.perf_counter()
        try:
            connection.request("GET", self.prefix + path, headers={"User-Agent": "shrike-load", "Connection": "close"})
            response = connection.getresponse()
            response.read(BODY_LIMIT)
            outcome = str(response.status)
        except TimeoutError:
            outcome = "timeout"
        except (OSError, http.client.HTTPException):
            outcome = "connection"
        finally:
            connection.close()
        return outcome, (time.perf_counter() - started) * 1000

    def stage(self, paths: list[str], count: int, concurrency: int) -> tuple[list[Result], float]:
        results: list[Result] = []
        turn = iter(range(count))

        def work() -> None:
            while True:
                with self.lock:
                    number = next(turn, None)
                if number is None or not self.permit():
                    return
                path = paths[number % len(paths)]
                results.append((path, *self.get(path)))

        started = time.perf_counter()
        threads = [threading.Thread(target=work) for _ in range(concurrency)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        return results, time.perf_counter() - started


def percentile(values: list[float], percent: int) -> float:
    return round(sorted(values)[max(0, math.ceil(len(values) * percent / 100) - 1)], 2)


def failed(outcome: str) -> bool:
    return outcome in {"timeout", "connection"} or outcome.startswith("5")


def summarize(results: list[Result], seconds: float, concurrency: int) -> dict[str, Any]:
    times = [item[2] for item in results]
    outcomes = Counter(item[1] for item in results)
    errors = sum(number for outcome, number in outcomes.items() if failed(outcome))
    return {"concurrency": concurrency, "requests": len(results), "errors": errors,
            "rate_limited": outcomes["429"], "outcomes": dict(outcomes), "seconds": round(seconds, 3),
            "requests_per_second": round(len(results) / seconds, 1) if seconds else None,
            "p50_ms": percentile(times, 50), "p95_ms": percentile(times, 95), "p99_ms": percentile(times, 99),
            "max_ms": round(max(times), 2)}


def stepped(load: Load, config: dict[str, Any]) -> dict[str, Any]:
    """One request at a time, then rising concurrency."""
    results, seconds = load.stage(config["paths"], config["baseline_requests"], 1)
    by_path: dict[str, list[str]] = {}
    for path, outcome, _ in results:
        by_path.setdefault(path, []).append(outcome)
    # Load on an endpoint that already fails, or needs a login, would measure the error page.
    good = [path for path, outcomes in by_path.items() if all(o[0] in "23" for o in outcomes)]
    dropped = {path: "/".join(sorted(set(outcomes))) for path, outcomes in by_path.items() if path not in good}
    kept = [item for item in results if item[0] in good]
    if not kept:
        return {"baseline": None, "stages": [], "dropped": dropped, "stopped": "", "paths": []}
    baseline = summarize(kept, seconds, 1) | {"requests_per_second": None}  # the time includes dropped endpoints
    stages: list[dict[str, Any]] = []
    stopped = ""
    share = (load.limit - load.sent) // len(config["levels"])
    for level in config["levels"]:
        results, seconds = load.stage(good, share, level)
        if not results:
            stopped = "the request or time limit was reached"
            break
        stages.append(summarize(results, seconds, level))
        if stages[-1]["errors"] * 2 > len(results):
            stopped = f"more than half of the requests failed at concurrency {level}"
            break
    return {"baseline": baseline, "stages": stages, "dropped": dropped, "stopped": stopped, "paths": good}


def steady(load: Load, config: dict[str, Any]) -> dict[str, Any]:
    """One request at a time at a fixed low rate, to see whether anything drifts."""
    interval = config["max_seconds"] / config["max_requests"]
    began = time.monotonic()
    results: list[Result] = []
    for number in range(config["max_requests"]):
        time.sleep(max(0.0, began + number * interval - time.monotonic()))
        if not load.permit():
            break
        path = config["paths"][number % len(config["paths"])]
        results.append((path, *load.get(path)))
    if not results:
        return {"requests": 0}
    seconds = time.monotonic() - began
    part = max(1, len(results) // 4)
    return summarize(results, seconds, 1) | {"first_quarter": summarize(results[:part], 0, 1),
                                             "last_quarter": summarize(results[-part:], 0, 1)}


def main() -> None:
    with open(sys.argv[1], encoding="utf-8") as file:
        config = json.load(file)
    load = Load(config)
    report = (steady if config["steady"] else stepped)(load, config)
    report["sent"] = load.sent
    with open(sys.argv[2], "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)


if __name__ == "__main__":
    main()
