"""HTTP security configuration, judged from ordinary responses. No exploit payloads are sent."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from shrike import provisioning as p
from shrike.context import StepContext
from shrike.contracts import (
    CaseStatus,
    Confidence,
    Finding,
    FindingStatus,
    Severity,
    StepResult,
    StepStatus,
    TestCase,
    fingerprint_of,
)

NAME = "dast.passive"
MISCONFIGURED = "A05:2021 Security Misconfiguration"
ACCESS = "A01:2021 Broken Access Control"
SESSION = re.compile(r"(?i)sess|sid|auth|token|jwt|login|user|remember")
VERSION = re.compile(r"\d+\.\d+")
PUBLIC = {"", "none", "public", "anonymous", "optional"}


@dataclass
class Issue:
    """One kind of problem, however many URLs show it."""

    rule: str
    title: str
    severity: Severity
    cwe: str
    impact: str
    recommendation: str
    owasp: str = MISCONFIGURED
    confidence: Confidence = Confidence.HIGH
    verified: bool = True
    reason: str = "Observed directly in the server's response"
    paths: list[str] = field(default_factory=list)
    exchanges: list[str] = field(default_factory=list)


class Issues:
    def __init__(self) -> None:
        self.found: dict[str, Issue] = {}

    def add(self, issue: Issue, path: str, exchange: str) -> None:
        kept = self.found.setdefault(issue.rule, issue)
        if path not in kept.paths:
            kept.paths.append(path)
            kept.exchanges.append(exchange)


def run(ctx: StepContext) -> StepResult:
    target = p.find_target(ctx)
    if isinstance(target, StepResult):
        return target
    endpoints = [{"method": item.method.upper(), "path": item.path,
                  "auth": (item.auth_hint or "").strip().lower() not in PUBLIC} for item in ctx.manifest().endpoints
                 if item.path.startswith("/")]
    with p.account_for(ctx, "security", "dast-passive", target) as login:
        seen = p.run_probe(ctx, "security", "dast-passive", "passive", {"endpoints": endpoints, "max_pages": 25},
                           "Check HTTP security configuration with ordinary requests", target, login=login)
    if isinstance(seen, StepResult):
        return seen
    if not seen["alive_after"]:
        return StepResult(status=StepStatus.ERROR, summary="The application stopped answering during the check",
                          reason=f"No response after the probe: {seen['last_error']}")

    issues = Issues()
    gaps: list[str] = []
    _headers(seen, target, issues)
    _cookies(seen, target, issues)
    _cors(seen, issues)
    _exposure(seen, issues)
    _access(seen, issues, gaps)
    _transport(seen, target, issues, gaps)
    cases: list[TestCase] = []
    if login:
        cases = _session(seen["session"], login, issues, gaps)
    elif seen["asks_password"] or any(item["auth"] for item in endpoints):
        gaps.append(p.LOGIN_HELP)
    if seen["skipped"]:
        gaps.append("Not requested because the address suggests a change or a logout: " + ", ".join(seen["skipped"][:20]))
    protected = [item for item in endpoints if item["auth"] and item["method"] not in {"GET", "ANY", "*"}]
    if protected:
        gaps.append(f"{len(protected)} protected endpoints change data, so anonymous access to them was not tried")
    if len(endpoints) > 25:
        gaps.append("Headers were checked on at most 25 pages")
    findings = [_finding(ctx, issue, target) for issue in issues.found.values()]
    return StepResult(
        # Informational notes alone do not make a check fail.
        status=StepStatus.FAILED if any(item.severity is not Severity.INFO for item in findings)
        or any(case.status is CaseStatus.FAILED for case in cases)
        else StepStatus.PASSED, findings=findings, cases=cases, coverage_gaps=gaps,
        summary=f"{len(findings)} HTTP configuration problems on {len(seen['pages'])} pages of {target.shown_url}",
        metrics={"pages": len(seen["pages"]), "protected_endpoints_tried": len(seen["auth"])})


def _session(seen: dict[str, Any] | None, login: p.Login, issues: Issues, gaps: list[str]) -> list[TestCase]:
    """Test cases for the login, for access with and without it, and for the life of the session."""
    first, gap = login.case("AUTH-001", seen)
    cases = [first]
    gaps += [gap] if gap else []
    if not seen:
        return cases

    def add(title: str, status: CaseStatus, detail: str) -> None:
        cases.append(TestCase(case_id=f"AUTH-{len(cases) + 1:03d}", title=title, category="authentication",
                              status=status, detail=detail))

    owasp = "A07:2021 Identification and Authentication Failures"
    if seen["ok"] and seen["wrong_password"]:
        accepted = seen["wrong_password"] == "accepted"
        add("A wrong password is refused", CaseStatus.FAILED if accepted else CaseStatus.PASSED,
            "The success text appeared after signing in with a wrong password" if accepted else "Refused")
        if accepted:
            issues.add(Issue("login-any-password", "Login accepts a wrong password", Severity.HIGH, "CWE-287",
                             "Anyone who knows a user name can sign in.", "Check the password on the server.", owasp,
                             Confidence.MEDIUM, False, "Confirm that success_text is shown only after a login"),
                       "/", "A login with a wrong password showed the configured success text")
    if not seen["ok"]:
        return cases
    for item in seen["endpoints"]:
        path, code = item["path"], item["status"]
        works = 200 <= code < 300 and not item["asks"]
        add(f"{path} works for the signed-in user",
            CaseStatus.PASSED if works else CaseStatus.BLOCKED if code in {403, 404} else CaseStatus.FAILED,
            f"Answered {code}" + (". The account may lack the role, or the sample identifier may not exist"
                                  if code in {403, 404} else ""))
        add(f"{path} is refused without signing in",
            CaseStatus.PASSED if item["refused"] else CaseStatus.BLOCKED if item["anonymous"] in {0, 404}
            else CaseStatus.FAILED, f"Answered {item['anonymous']}")
    if seen["fixation"] == "unknown":
        gaps.append("Session renewal and logout were not judged: no page tells a signed-in user from an anonymous one. "
                    "Set test_account.success_text")
        return cases
    kept = seen["fixation"] == "kept"
    add("The session identifier changes at login", CaseStatus.FAILED if kept else CaseStatus.PASSED,
        {"kept": "The identifier issued before the login gives access after it",
         "renewed": "The identifier issued before the login gives no access after it"}.get(
            seen["fixation"], "No identifier was issued before the login"))
    if kept:
        issues.add(Issue("session-fixation", "The session identifier does not change at login", Severity.HIGH, "CWE-384",
                         "An attacker who plants an identifier in a victim's browser is signed in with the victim.",
                         "Issue a new session identifier when a user signs in.", owasp),
                   "/", "A client that held only the cookies issued before the login was signed in after it")
    if seen["logout"] in {"ended", "still valid"}:
        ended = seen["logout"] == "ended"
        add("Logging out ends the session", CaseStatus.PASSED if ended else CaseStatus.FAILED,
            f"The old session was {'refused' if ended else 'still accepted'} after {seen['logout_path']}")
        if not ended:
            issues.add(Issue("session-survives-logout", "The session still works after logging out", Severity.MEDIUM,
                             "CWE-613", "A stolen cookie or token stays usable after the user has signed out.",
                             "Invalidate the session on the server at logout.", owasp),
                       seen["logout_path"], seen["logout_exchange"])
    else:
        gaps.append({"not found": "No logout was found, so ending the session was not tested",
                     "failed": "The application refused Shrike's logout request, so ending the session was not tested"}
                    .get(seen["logout"], "Ending the session was not tested"))
    return cases


def _finding(ctx: StepContext, issue: Issue, target: p.Target) -> Finding:
    text = "\n\n----------\n\n".join(issue.exchanges[:5])
    if len(issue.paths) > 1:
        text = f"Affected paths: {', '.join(issue.paths[:50])}\n\n{text}"
    return Finding(
        fingerprint=fingerprint_of(NAME, issue.rule), category="DAST", title=issue.title, severity=issue.severity,
        confidence=issue.confidence, scanner="shrike-http", rule_id=issue.rule, cwe=[issue.cwe], owasp=[issue.owasp],
        status=FindingStatus.VERIFIED if issue.verified else FindingStatus.UNVERIFIED, status_reason=issue.reason,
        url=target.shown_url + issue.paths[0], impact=issue.impact, recommendation=issue.recommendation,
        evidence=[ctx.evidence("http", f"{issue.title}: {len(issue.paths)} path(s)",
                               f"dast-passive-{issue.rule}.txt", text)])


def _headers(seen: dict[str, Any], target: p.Target, issues: Issues) -> None:
    for page in seen["pages"]:
        headers, path, exchange = page["headers"], page["path"], page["exchange"]
        policy = headers.get("content-security-policy", "")
        if page["html"] and page["status"] < 400:
            if not policy:
                issues.add(Issue("missing-csp", "No Content-Security-Policy", Severity.LOW, "CWE-693",
                                 "Injected scripts would run without a second line of defence.",
                                 "Send a Content-Security-Policy that lists the script sources you use."),
                           path, exchange)
            elif re.search(r"(?:script-src|default-src)[^;]*'unsafe-inline'", policy) and "'nonce-" not in policy:
                issues.add(Issue("weak-csp", "Content-Security-Policy allows inline scripts", Severity.LOW, "CWE-693",
                                 "The policy does not stop injected inline scripts.",
                                 "Replace 'unsafe-inline' with nonces or hashes."), path, exchange)
            if "x-frame-options" not in headers and "frame-ancestors" not in policy:
                issues.add(Issue("clickjacking", "Pages can be framed by any site", Severity.LOW, "CWE-1021",
                                 "Another site could overlay the page and trick users into clicking.",
                                 "Send frame-ancestors in the CSP, or X-Frame-Options: DENY."), path, exchange)
            if "referrer-policy" not in headers:
                issues.add(Issue("missing-referrer-policy", "No Referrer-Policy", Severity.INFO, "CWE-200",
                                 "URLs may be disclosed to other sites, depending on browser defaults.",
                                 "Send Referrer-Policy: strict-origin-when-cross-origin."), path, exchange)
        if page["status"] < 400 and headers.get("x-content-type-options", "").lower() != "nosniff":
            issues.add(Issue("missing-nosniff", "No X-Content-Type-Options: nosniff", Severity.LOW, "CWE-693",
                             "Browsers may interpret a response as a different content type.",
                             "Send X-Content-Type-Options: nosniff on every response."), path, exchange)
        for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
            if VERSION.search(headers.get(name, "")):
                issues.add(Issue("version-banner", "Server software version is disclosed", Severity.LOW, "CWE-200",
                                 "Attackers can look up known vulnerabilities for the exact version.",
                                 "Remove version numbers from Server and X-Powered-By headers."), path, exchange)
        if target.base_url.startswith("https") and "strict-transport-security" not in headers:
            issues.add(Issue("missing-hsts", "No Strict-Transport-Security", Severity.LOW, "CWE-319",
                             "A first visit over HTTP can be intercepted.",
                             "Send Strict-Transport-Security with a long max-age.",
                             "A02:2021 Cryptographic Failures"), path, exchange)


def _cookies(seen: dict[str, Any], target: p.Target, issues: Issues) -> None:
    for page in seen["pages"]:
        for cookie in page["cookies"]:
            sensitive = bool(SESSION.search(cookie["name"])) and not re.search(r"(?i)csrf|xsrf", cookie["name"])
            level = Severity.MEDIUM if sensitive else Severity.INFO
            kind = "Session cookie" if sensitive else "Cookie"
            name, session = cookie["name"], "session" if sensitive else "other"
            problems = []
            if not cookie["httponly"] and not re.search(r"(?i)csrf|xsrf", name):
                problems.append(("httponly", "HttpOnly", "CWE-1004", level, "Scripts in the page can read it."))
            if not cookie["secure"]:
                # The sandbox has no TLS. An application may add Secure only when it is served over HTTPS.
                sure = target.base_url.startswith("https")
                problems.append(("secure", "Secure", "CWE-614", level if sure else min(
                    level, Severity.LOW, key=lambda item: item.rank), "It can be sent over unencrypted HTTP."))
            if not cookie["samesite"]:
                problems.append(("samesite", "SameSite", "CWE-1275", min(level, Severity.LOW,
                                 key=lambda item: item.rank), "Other sites' requests may carry it."))
            for flag, label, cwe, severity, impact in problems:
                unsure = flag == "secure" and target.base_url.startswith("http:")
                issues.add(Issue(f"cookie-{flag}-{session}", f"{kind} without {label}: {name}", severity, cwe,
                                 impact, f"Set {label} on the cookie.", "A07:2021 Identification and Authentication "
                                 "Failures", Confidence.MEDIUM if unsure else Confidence.HIGH, not unsure,
                                 "Seen over plain HTTP in the sandbox; check it behind TLS" if unsure
                                 else "Observed directly in the server's response"), page["path"], page["exchange"])


def _cors(seen: dict[str, Any], issues: Issues) -> None:
    for item in seen["cors"]:
        if item["allowed"] == "*":
            issues.add(Issue("cors-any", "Any site may read responses (CORS *)", Severity.INFO, "CWE-942",
                             "Acceptable for public data only.", "List the origins that need access."),
                       item["path"], item["exchange"])
        else:
            level = Severity.HIGH if item["credentials"] else Severity.LOW
            issues.add(Issue("cors-reflected" + ("-credentials" if item["credentials"] else ""),
                             "CORS accepts any origin" + (" with credentials" if item["credentials"] else ""),
                             level, "CWE-942", "Any website a signed-in user visits can read their data."
                             if item["credentials"] else "Any website can read these responses.",
                             "Compare Origin with a fixed list and never reflect it."), item["path"], item["exchange"])


def _exposure(seen: dict[str, Any], issues: Issues) -> None:
    for item in seen["files"]:
        secret = item["kind"] not in {"compose file", "Dockerfile", "macOS folder index"}
        issues.add(Issue(f"exposed-{p.slug(item['kind'])}", f"{item['kind'][:1].upper()}{item['kind'][1:]} can be "
                         f"downloaded: {item['path']}", Severity.HIGH if secret else Severity.LOW,
                         "CWE-538", "It can contain credentials, source code or details of the infrastructure.",
                         "Keep the file out of the web root and rotate any credentials it held.",
                         ACCESS), item["path"], item["exchange"] + "\n\n[content recognized and not stored]")
    for item in seen["debug"]:
        quiet = item["kind"] in {"Prometheus metrics", "Spring Boot actuator index"}
        issues.add(Issue(f"debug-{p.slug(item['kind'])}", f"{item['kind']} is reachable without signing in",
                         Severity.LOW if quiet else Severity.HIGH, "CWE-489",
                         "Diagnostic pages disclose configuration and may allow control of the application.",
                         "Disable it in production or restrict it to an internal network."),
                   item["path"], item["exchange"])
    for item in seen["listings"]:
        issues.add(Issue("directory-listing", "Directory listing is enabled", Severity.MEDIUM, "CWE-548",
                         "Visitors can find files that are not linked anywhere.", "Turn off automatic indexes."),
                   item["path"], item["exchange"])
    for item in seen["errors"]:
        debugger = item["kind"] in {"Werkzeug debugger", "Django debug page"}
        issues.add(Issue("debug-mode" if debugger else "verbose-errors",
                         "Debug mode is on" if debugger else "Error pages disclose internals",
                         Severity.HIGH if debugger else Severity.MEDIUM, "CWE-489" if debugger else "CWE-209",
                         "Stack traces show file paths, library versions and code.",
                         "Show a generic error page and log the details on the server."),
                   item["path"], f"[{item['kind']}]\n{item['exchange']}")
    if seen["trace"]["enabled"]:
        issues.add(Issue("trace-enabled", "TRACE method is enabled", Severity.LOW, "CWE-693",
                         "The server echoes request headers back.", "Disable TRACE."), "/", seen["trace"]["exchange"])


def _access(seen: dict[str, Any], issues: Issues, gaps: list[str]) -> None:
    unclear = []
    for item in seen["auth"]:
        if item["status"] in {200, 201, 202, 204, 206} and not item["login"] and not item["catch_all"]:
            issues.add(Issue(f"no-auth-{p.slug(item['path'])}",
                             f"{item['path']} answers without authentication", Severity.HIGH, "CWE-306",
                             "Anyone who can reach the server may use a function the code marks as protected.",
                             "Enforce authentication on the server for this route.", ACCESS, Confidence.MEDIUM, False,
                             "The source marks this route as protected, but it answered an anonymous request. "
                             "Confirm that the content is not meant to be public"), item["path"], item["exchange"])
        elif item["status"] not in {301, 302, 303, 307, 308, 401, 403} and not item["login"]:
            unclear.append(f"{item['path']} ({item['status'] or 'no response'})")
    if unclear:
        gaps.append(f"Authentication could not be judged for: {', '.join(unclear[:10])}")


def _transport(seen: dict[str, Any], target: p.Target, issues: Issues, gaps: list[str]) -> None:
    tls = seen["tls"]
    if tls is None:
        gaps.append("TLS was not assessed: the target was tested over plain HTTP")
    elif tls["error"]:
        # A loopback address is renamed inside the sandbox, so its certificate cannot be judged fairly.
        if "host.docker.internal" in target.base_url:
            gaps.append(f"The local TLS certificate was not judged: {tls['error']}")
        else:
            issues.add(Issue("tls-certificate", "TLS certificate is not trusted", Severity.HIGH, "CWE-295",
                             "Browsers warn users, and traffic can be intercepted.",
                             "Install a valid certificate with its full chain.", "A02:2021 Cryptographic Failures"),
                       "/", tls["error"])
