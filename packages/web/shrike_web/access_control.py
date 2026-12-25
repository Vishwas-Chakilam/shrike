"""Do the application's own access rules hold? Ordinary requests, signed out and as the two accounts the user supplied."""

from __future__ import annotations

from typing import Any

from shrike import target as p
from shrike.context import StepContext
from shrike.contracts import (
    CaseStatus,
    Confidence,
    Evidence,
    Finding,
    FindingKind,
    FindingStatus,
    ReportSection,
    Severity,
    StepResult,
    StepStatus,
    TestCase,
    fingerprint_of,
)
from shrike.sidecar.probe import fill
from shrike_web.api_contract import _openapi
from shrike_web.dast_passive import PUBLIC

NAME = "access.control"
MAX_ENDPOINTS = 100
ACCESS = "A01:2021 Broken Access Control"
HELP = ("Set two accounts with the same role under test_accounts in your own configuration ($SHRIKE_HOME/shrike.yaml or "
        "--config)")


class Report:
    def __init__(self, ctx: StepContext, target: p.Target) -> None:
        self.ctx, self.target = ctx, target
        self.cases: list[TestCase] = []
        self.findings: list[Finding] = []
        self.gaps: list[str] = []

    def case(self, title: str, status: CaseStatus, detail: str, category: str = "access",
             evidence: list[Evidence] | None = None) -> None:
        self.cases.append(TestCase(case_id=f"ACCESS-{len(self.cases) + 1:03d}", title=title, category=category,
                                   status=status, detail=detail, evidence=evidence or []))

    def evidence(self, summary: str, text: str) -> list[Evidence]:
        return [self.ctx.evidence("http", summary, f"access-{len(self.cases) + 1:03d}.txt", text)]

    def finding(self, rule: str, path: str, title: str, severity: Severity, cwe: str, owasp: str, impact: str, advice: str,
                evidence: list[Evidence], reason: str, sure: bool = True, confidence: Confidence = Confidence.HIGH) -> None:
        self.findings.append(Finding(
            fingerprint=fingerprint_of(NAME, rule, title), category="API", kind=FindingKind.SECURITY, title=title,
            severity=severity, confidence=confidence, scanner="shrike-access", rule_id=rule, cwe=[cwe], owasp=[owasp],
            status=FindingStatus.VERIFIED if sure else FindingStatus.UNVERIFIED, status_reason=reason,
            url=self.target.shown_url + path, impact=impact, recommendation=advice, evidence=evidence))


def run(ctx: StepContext) -> StepResult:
    target = p.find_target(ctx)
    if isinstance(target, StepResult):
        return target
    if target.external:
        return StepResult(status=StepStatus.SKIPPED, summary="Access rules are tested only in Shrike's own sandbox",
                          reason="This step creates records, so it does not run against a target URL")
    manifest, report = ctx.manifest(), Report(ctx, target)
    spec, _ = _openapi(ctx, manifest.openapi_files, report.gaps)
    endpoints = [{"method": item.method.upper(), "path": item.path,
                  "auth": (item.auth_hint or "").strip().lower() not in PUBLIC} for item in manifest.endpoints
                 if item.path.startswith("/") and not (spec and item.framework == "OpenAPI")]
    graphql = [item.path for item in manifest.endpoints if "graphql" in item.path.lower() and item.path.startswith("/")]
    if "graphql" in manifest.app_types:
        graphql.append("/graphql")
    with p.accounts_for(ctx, "api", "access-control", target) as login:
        seen = p.run_probe(ctx, "api", "access-control", "access", {
            "openapi": spec, "endpoints": endpoints, "graphql": list(dict.fromkeys(graphql)),
            "max_endpoints": MAX_ENDPOINTS}, "Compare what signed-out visitors and the test accounts can read", target,
            timeout_s=900, login=login)
    if isinstance(seen, StepResult):
        return seen
    if not seen["alive_after"]:
        return StepResult(status=StepStatus.ERROR, summary="The application stopped answering during the check",
                          reason=f"No response after the probe: {seen['last_error']}", coverage_gaps=report.gaps)
    return judge(ctx, target, seen, login, report, bool(manifest.auth))


def judge(ctx: StepContext, target: p.Target, seen: dict[str, Any], login: p.Login | None, report: Report,
          has_auth: bool) -> StepResult:
    accounts = ctx.config.accounts
    for index, account in enumerate(accounts if login else []):
        case, gap = login.case("", seen["logins"][index] if index < len(seen["logins"]) else None)  # type: ignore[union-attr]
        report.case(f"Sign in as account {'AB'[index]} ({account.name or account.username})", case.status, case.detail,
                    "authentication")
        if gap and gap not in report.gaps:
            report.gaps.append(gap)
    working = bool(seen["logins"]) and all(item["ok"] for item in seen["logins"])
    both = working and len(accounts) == 2
    guarded = [row for row in seen["rows"] if row["needs"]]
    signs_in = bool(accounts or guarded or has_auth or seen["asks_password"] or any(item["needs"] for item in seen["no_identifier"])
                    or any(row["seen"][0] == "refused" for row in seen["rows"]))
    artifacts = _matrix(ctx, seen, working, len(accounts), report)
    _signed_out(ctx, target, guarded, report)
    if both:
        _records(seen, report, accounts[0].role.strip().casefold() == accounts[1].role.strip().casefold())
    elif signs_in:
        why = "The test accounts could not be used" if len(accounts) == 2 else f"Not tested. {HELP}"
        report.case("Account B is refused what belongs to account A",
                    CaseStatus.BLOCKED if len(accounts) == 2 else CaseStatus.SKIPPED, why)
        report.gaps.append(f"Whether one user can read another user's records was not tested. {HELP}"
                           if len(accounts) < 2 else "Whether one user can read another user's records was not tested")
    else:
        report.gaps.append("No sign-in was found in this application, so there were no access rules between users to test")
    _secrets(seen, report)
    _graphql(seen, report)
    _gaps(seen, report)

    judged = [case for case in report.cases if case.category not in {"authentication", "matrix"}
              and case.status in {CaseStatus.PASSED, CaseStatus.FAILED}]
    metrics = {"endpoints": len(seen["rows"]), "protected": len(guarded), "accounts": len(accounts) if working else 0,
               "records": sum(item["outcome"] in {"refused", "read"} for item in seen["records"])}
    failed = sum(case.status is CaseStatus.FAILED for case in report.cases)
    if not judged and not failed and not report.findings:
        return StepResult(
            status=StepStatus.BLOCKED if signs_in else StepStatus.SKIPPED, summary="No access rule could be judged",
            reason=HELP if signs_in and len(accounts) < 2 else "Nothing the application answered could be judged",
            cases=report.cases, coverage_gaps=report.gaps, artifacts=artifacts, metrics=metrics)
    return StepResult(
        status=StepStatus.FAILED if failed or report.findings else StepStatus.PASSED, findings=report.findings,
        cases=report.cases, coverage_gaps=report.gaps, artifacts=artifacts, metrics=metrics,
        summary=f"{len(seen['rows'])} endpoints and {metrics['records']} records compared, {failed} checks failed")


def _matrix(ctx: StepContext, seen: dict[str, Any], working: bool, accounts: int, report: Report) -> list[str]:
    """The table of who gets an answer, for the report and as evidence."""
    def cells(row: dict[str, Any]) -> list[str]:
        columns = [row["seen"][index] if index < len(row["seen"]) else "not tested" for index in range(3)]
        return [f"GET {row['url']}", " and ".join(row["needs"]) or "nothing", *columns]

    rows = [cells(row) for row in seen["rows"]]
    rows += [[f"GET {item['path']}", " and ".join(item["needs"]) or "nothing", *["not tested"] * 3]
             for item in seen["no_identifier"]]
    if not rows:
        return []
    section = ReportSection(
        title="Who can read what", columns=["Endpoint", "Sign-in required by", "Signed out", "Account A", "Account B"],
        introduction="Answers of the application in the sandbox to ordinary GET requests.", rows=rows,
        note="" if working and accounts == 2 else f"Not every column was tested. {HELP}")
    text = "\n".join(" | ".join(row) for row in [section.columns, *rows])
    unclear = sum(cell.startswith("unclear") for row in rows for cell in row)
    whole = working and accounts == 2 and not unclear and not seen["no_identifier"]
    # The table records facts. Whether they are right is judged by the cases that follow.
    report.case("Access matrix recorded", CaseStatus.PASSED if whole else CaseStatus.PARTIAL if seen["rows"] else CaseStatus.SKIPPED,
                f"{len(seen['rows'])} endpoints were asked for" + ("" if whole else "; some answers are missing or unclear"),
                "matrix", report.evidence("Access matrix", text))
    return [ctx.save(f"sections/{NAME}/01-matrix", section)]


def _signed_out(ctx: StepContext, target: p.Target, guarded: list[dict[str, Any]], report: Report) -> None:
    known = {fill(item.url.removeprefix(target.shown_url)): item.finding_id for item in ctx.store.findings(ctx.scan_id)
             if item.url and "CWE-306" in item.cwe and item.scanner != "shrike-access"}
    for row in guarded:
        title, verdict = f"GET {row['path']} is refused without signing in", row["seen"][0]
        if verdict != "answers":
            refused = verdict == "refused"
            report.case(title, CaseStatus.PASSED if refused else CaseStatus.BLOCKED,
                        "Refused" if refused else f"Not judged: {verdict}")
            continue
        source = " and the ".join(row["needs"])
        evidence = report.evidence(title, row["exchange"])
        detail = f"It answered, although the {source} asks for a sign-in"
        other = known.get(fill(row["path"]))
        if other:
            detail += f". Reported as {other}"
        else:
            report.finding(
                "signed-out-access", row["path"], f"GET {row['path']} answers without signing in", Severity.HIGH, "CWE-306",
                ACCESS, "Anyone who can reach the server can read what should need a sign-in.",
                "Check the session on the server for this route, or correct the description if it is meant to be public.",
                evidence, detail, confidence=Confidence.HIGH if "OpenAPI description" in row["needs"] else Confidence.MEDIUM)
        report.case(title, CaseStatus.FAILED, detail, evidence=evidence)


def _records(seen: dict[str, Any], report: Report, same_role: bool) -> None:
    for item in seen["records"]:
        title = f"Account B is refused a record of account A at {item['item']}"
        detail = item["detail"][:1].upper() + item["detail"][1:]
        if item["outcome"] != "read":
            report.case(title, CaseStatus.PASSED if item["outcome"] == "refused" else CaseStatus.BLOCKED,
                        detail if item["outcome"] == "refused" else f"Not judged: {item['detail']}")
            continue
        # The application itself says whose record it is when only A's list shows it.
        private = item["in_lists"] == [True, False] and same_role
        both = item["in_lists"] == [True, True]
        why = "Only account A's own list shows the record" if private else (
            "The accounts have different roles, so B may be allowed to read it. Confirm that it is not" if not same_role
            else "Account B's own list shows it too, so it may be shared on purpose. Confirm that it is" if both
            else "The application does not show whether these records are shared. Confirm that they are not")
        evidence = report.evidence(title, item["exchange"])
        report.finding(
            "other-users-record", item["item"], f"One user can read another user's record at {item['item']}",
            Severity.HIGH if private else Severity.LOW if both else Severity.MEDIUM, "CWE-639", ACCESS,
            # Verification writes its own reason, so what is uncertain has to be said here as well.
            f"Any signed-in user who has or learns an identifier can read other users' data. {why}.",
            "Look the record up together with the signed-in user, and answer 404 when it belongs to somebody else.",
            evidence, f"{detail}. {why}", private, Confidence.HIGH if private else Confidence.LOW)
        report.case(title, CaseStatus.FAILED if private else CaseStatus.PARTIAL, f"{detail}. {why}", evidence=evidence)
    if not seen["records"]:
        report.case("Account B is refused what belongs to account A", CaseStatus.BLOCKED,
                    "Not tested: the OpenAPI description has no operation that creates a record with a JSON body and one "
                    "that reads it back by its identifier")
        report.gaps.append("Whether one user can read another user's records was not tested, because Shrike found no "
                           "documented way to create one")
    else:
        report.gaps.append("Between accounts only reading was tested. Changing or deleting another user's record was not")


def _secrets(seen: dict[str, Any], report: Report) -> None:
    title = "Responses contain no passwords, password hashes or keys"
    if not seen["json_replies"]:
        return
    if not seen["secrets"]:
        report.case(title, CaseStatus.PASSED, f"{seen['json_replies']} JSON responses looked at", "api")
        return
    texts = [f"{item['field']} ({item['kind']}), seen {' and '.join(item['who'])}\n\n{item['exchange']}\n\n"
             "[body not stored]" for item in seen["secrets"]]
    evidence = report.evidence(title, "\n\n----------\n\n".join(texts[:20]))
    for item in seen["secrets"]:
        strong = item["kind"] != "secret"
        report.finding(
            "secret-in-response", item["path"], f"{item['path']} returns a {item['kind']} in {item['field']}",
            Severity.HIGH if strong else Severity.MEDIUM, "CWE-200",
            "API3:2023 Broken Object Property Level Authorization",
            "Whoever can read the response can try to recover the password or use the key.",
            "List the fields that a response may contain, and leave this one out.", evidence,
            f"Seen {' and '.join(item['who'])}", confidence=Confidence.HIGH if strong else Confidence.MEDIUM)
    report.case(title, CaseStatus.FAILED, ", ".join(item["field"] for item in seen["secrets"][:10]), "api", evidence)


def _graphql(seen: dict[str, Any], report: Report) -> None:
    for item in seen["graphql"]:
        if not item["found"]:
            continue
        path = item["path"]
        for query in item["queries"]:
            report.case(f"GraphQL query {query['query'][:120]} works", CaseStatus(query["status"]), query["detail"], "api",
                        report.evidence("GraphQL query", query["exchange"]) if query["status"] != "passed" else None)
        if not item["queries"]:
            report.gaps.append(f"No valid query was sent to {path}: " + (
                "no query of the schema works without arguments" if item["described"]
                else "its description is larger than Shrike reads" if item["cut"] else "it does not describe its schema"))
        title = f"GraphQL errors at {path} show no stack trace"
        if not item["traces"]:
            report.case(title, CaseStatus.PASSED, "Two faulty queries were answered without one", "negative")
            continue
        evidence = report.evidence(title, "\n\n----------\n\n".join(
            f"[{trace['kind']}]\n{trace['exchange']}" for trace in item["traces"][:3]))
        report.finding("graphql-stack-trace", path, "GraphQL errors disclose a stack trace", Severity.MEDIUM, "CWE-209",
                       "A05:2021 Security Misconfiguration", "Stack traces show file paths, library versions and code.",
                       "Turn off debug mode, and return a short message without the exception.", evidence,
                       "Observed in the answer to a faulty query")
        report.case(title, CaseStatus.FAILED, item["traces"][0]["kind"], "negative", evidence)


def _gaps(seen: dict[str, Any], report: Report) -> None:
    def add(names: list[str], text: str) -> None:
        if names:
            report.gaps.append(f"{text}: {', '.join(names[:20])}" + (" and more" if len(names) > 20 else ""))

    add(seen["skipped"], "Not requested because the address suggests a change or a logout")
    add([item["path"] for item in seen["no_identifier"]],
        "Not requested because the address needs an identifier, and Shrike does not guess any")
    add(seen["left_alone"], "No record was created, because the address concerns accounts, may act on the outside world, "
                            "or is beyond the limit of 5")
    add(seen["unread"], "No record was created, because no operation reads one back by its identifier, or the address itself "
                        "needs an identifier")
    if seen["total"] > MAX_ENDPOINTS:
        report.gaps.append(f"Only {MAX_ENDPOINTS} of {seen['total']} GET endpoints were compared")
    if seen["json_replies"] and not seen["rate_headers"]:
        report.gaps.append("No response announced a rate limit (RateLimit, X-RateLimit or Retry-After headers). Shrike did "
                           "not send many requests to find out whether there is one")
