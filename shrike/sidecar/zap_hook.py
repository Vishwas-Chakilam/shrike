"""Loaded by zap-baseline.py inside the ZAP image. Keeps ZAP on the target and away from links that change things."""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
from typing import Any
from urllib.parse import urljoin, urlsplit

WORK = "/zap/wrk"


def origin(url: str) -> tuple[str, str | None, int]:
    parts = urlsplit(url)
    return parts.scheme, parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


def elsewhere(target: str) -> str:
    """A pattern for every URL that is not on the target's own scheme, host and port."""
    scheme, host, port = origin(target)
    host = f"[{host}]" if host and ":" in host else host
    default = port == (443 if scheme == "https" else 80)
    suffix = f"(:{port})?" if default else f":{port}"
    return f"(?i)^(?!{scheme}://{re.escape(str(host))}{suffix}([/?#]|$)).*$"


def unsafe(words: str) -> str:
    """A pattern for URLs whose path or query, but not host, contains one of the words."""
    # The words may start with "^" or a non-letter; the lookahead leaves the slash after the host to match that.
    return f"(?i)^[a-z]+://[^/?#]+(?=[/?#]).*({words}).*$"


def stop(message: str) -> None:
    print(message, flush=True)
    os._exit(3)


def cli_opts(opts: list[tuple[str, str]]) -> None:
    """Before ZAP starts: write the only name it will be able to look up."""
    target = next(value for name, value in opts if name == "-t")
    host = os.environ["SHRIKE_VIA"].rsplit(":", 1)[0].strip("[]")
    try:
        found = sorted({str(item[4][0]) for item in socket.getaddrinfo(host, None)}, key=lambda item: ":" in item)
    except OSError:
        found = []
    with open(f"{WORK}/hosts", "w", encoding="utf-8") as handle:
        handle.writelines(f"{address} {origin(target)[1]}\n" for address in found)


def redirect(url: str) -> str | None:
    """Where the target sends a request for `url`, or None. The connection always goes to the approved address."""
    parts, (host, _, port) = urlsplit(url), os.environ["SHRIKE_VIA"].rpartition(":")
    connection = http.client.HTTPConnection(host.strip("[]"), int(port), timeout=20) if parts.scheme == "http" else \
        http.client.HTTPSConnection(host.strip("[]"), int(port), timeout=20,
                                    context=ssl._create_unverified_context())
    try:
        connection.request("GET", (parts.path or "/") + (f"?{parts.query}" if parts.query else ""),
                           headers={"Host": parts.netloc})
        reply = connection.getresponse()
        location = reply.getheader("Location")
        return urljoin(url, location) if location and 300 <= reply.status < 400 else None
    except (OSError, http.client.HTTPException):
        return None  # ZAP reports an unreachable target itself
    finally:
        connection.close()


def zap_started(zap: Any, target: str) -> None:
    with open(f"{WORK}/exclude.txt", encoding="utf-8") as handle:
        words = handle.read()
    # The spider treats other ports of the same host as part of the site.
    for pattern in (elsewhere(target), unsafe(words)):
        if zap.spider.exclude_from_scan(pattern) != "OK":
            stop("Shrike could not restrict the spider")
    # ZAP follows redirects while opening the start page, wherever they lead.
    url = target
    for _ in range(10):
        onward = redirect(url)
        if onward is None:
            return
        if origin(onward) != origin(target):
            stop(f"SHRIKE-REDIRECT {urlsplit(onward).netloc}")
        if re.match(unsafe(words), onward):
            stop(f"SHRIKE-REDIRECT {urlsplit(onward).path}")
        url = onward
    stop("SHRIKE-REDIRECT itself without end")


def zap_pre_shutdown(zap: Any) -> None:
    """Record which links were left out, so that the report can say so."""
    with open(f"{WORK}/exclude.txt", encoding="utf-8") as handle:
        pattern = re.compile(unsafe(handle.read()))
    found = set()
    for scan in zap.spider.scans:
        for part in zap.spider.full_results(scan["id"]):
            for item in part.get("urlsOutOfScope", []):
                if pattern.match(str(item)):
                    parts = urlsplit(str(item))
                    found.add(parts.path + (f"?{parts.query}" if parts.query else ""))
    with open(f"{WORK}/excluded.json", "w", encoding="utf-8") as handle:
        json.dump(sorted(found)[:200], handle)
