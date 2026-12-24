"""Browser checks with Playwright: navigation, errors, layout, forms and basic accessibility."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from shrike import target as p
from shrike import toolspecs
from shrike.context import StepContext
from shrike.contracts import (
    CaseStatus,
    Confidence,
    Evidence,
    Finding,
    FindingKind,
    FindingStatus,
    Severity,
    StepResult,
    StepStatus,
    TestCase,
    fingerprint_of,
)
from shrike.paths import discard
from shrike.redaction import redact
from shrike.sandbox import Sandbox, tail
from shrike.sidecar.probe import UNSAFE, UNSAFE_LINK

SIDECAR = Path(__file__).resolve().parent / "sidecar"
NAME = "ui.browser"
IMAGE = toolspecs.PLAYWRIGHT_IMAGE
LIMITS = {"quick": (5, 120), "standard": (15, 300), "deep": (40, 900)}  # pages, seconds
A11Y = {  # rule: title, severity, WCAG success criterion, advice
    "html-lang": ("Page language is not declared", Severity.LOW, "3.1.1", "Set lang on the <html> element."),
    "document-title": ("Page has no title", Severity.MEDIUM, "2.4.2", "Give every page a descriptive <title>."),
    "image-alt": ("Images without alternative text", Severity.MEDIUM, "1.1.1",
                  "Add alt text, or alt=\"\" for decoration."),
    "label": ("Form fields without a label", Severity.MEDIUM, "1.3.1", "Connect a <label> to each field."),
    "button-name": ("Buttons without a name", Severity.MEDIUM, "4.1.2", "Add text or an aria-label."),
    "link-name": ("Links without text", Severity.MEDIUM, "2.4.4", "Add text or an aria-label."),
    "heading-order": ("Heading levels are skipped", Severity.LOW, "1.3.1", "Use heading levels in order."),
    "missing-h1": ("Page has headings but no main heading", Severity.INFO, "1.3.1", "Start with one <h1>."),
    "viewport-zoom": ("Zooming is disabled", Severity.MEDIUM, "1.4.4", "Remove user-scalable=no and maximum-scale."),
    "color-contrast": ("Text has too little contrast", Severity.LOW, "1.4.3", "Aim for a ratio of at least 4.5:1."),
}

# Chromium says this about security headers that only work over HTTPS.
IGNORED_HEADER = "header has been ignored, because the URL's origin was untrustworthy"


class Report:
    """Collects one test case per check and one finding per kind of problem."""

    def __init__(self, ctx: StepContext, target: p.Target) -> None:
        self.ctx, self.target = ctx, target
        self.cases: list[TestCase] = []
        self.findings: list[Finding] = []

    def case(self, title: str, category: str, ok: bool, detail: str = "", evidence: list[Evidence] | None = None,
             ms: float | None = None) -> None:
        self.cases.append(TestCase(case_id=f"UI-{len(self.cases) + 1:03d}", title=redact(title), category=category,
                                   status=CaseStatus.PASSED if ok else CaseStatus.FAILED, detail=redact(detail)[:500],
                                   evidence=evidence or [], duration_ms=ms))

    def finding(self, rule: str, title: str, severity: Severity, places: list[tuple[str, str]], impact: str,
                advice: str, *, kind: FindingKind = FindingKind.FUNCTIONAL, category: str = "UI",
                shots: list[Evidence] | None = None) -> None:
        """`places` are (path, detail). Nothing is recorded when there are none."""
        if not places:
            return
        text = "\n".join(f"{path}\n    {detail}" for path, detail in places[:60])
        self.findings.append(Finding(
            fingerprint=fingerprint_of(NAME, rule), kind=kind, category=category, title=title, severity=severity,
            confidence=Confidence.HIGH, status=FindingStatus.VERIFIED, status_reason="Observed in Chromium",
            scanner="playwright", rule_id=rule, url=self.target.shown_url + places[0][0], impact=impact,
            recommendation=advice, evidence=[self.ctx.evidence(
                "test_result", f"{title}: {len(places)} occurrence(s)", f"ui-{rule}.txt", text), *(shots or [])[:3]]))


def run(ctx: StepContext) -> StepResult:
    target = p.find_target(ctx)
    if isinstance(target, StepResult):
        return target
    app = ctx.app()
    if not target.external and app and app.html is False and "web" not in ctx.manifest().app_types:
        return StepResult(status=StepStatus.SKIPPED, summary="No web pages to check",
                          reason="The running application answered, but none of its known addresses is an HTML page")
    sandbox = Sandbox(ctx.gateway, "browser")
    if blocked := p.tool_image(ctx, sandbox, IMAGE):
        return blocked
    routes = [item.path for item in ctx.manifest().endpoints if item.method.upper() == "GET"
              and item.path.startswith("/") and not set(item.path) & set("{<:[(*")
              and not item.path.startswith("/api")]
    skipped = [path for path in routes if UNSAFE.search(path)]
    routes = [path for path in routes if path not in skipped][:30]
    with p.account_for(ctx, "browser", "ui-browser", target) as login:
        return _run(ctx, sandbox, target, login, routes, skipped)


def _run(ctx: StepContext, sandbox: Sandbox, target: p.Target, login: p.Login | None, routes: list[str],
         skipped: list[str]) -> StepResult:
    pages, seconds = LIMITS[ctx.config.scan.mode]
    folder = p.output_dir(ctx, "ui-browser")
    (folder / "input.json").write_text(json.dumps({
        "routes": routes, "maxPages": pages, "seconds": seconds, "maxShots": 30, "unsafe": UNSAFE_LINK,
        # Forms and buttons may change data, so they are used only in Shrike's own copy of the application.
        "interact": not target.external}), encoding="utf-8")
    outcome = sandbox.run(
        "ui-browser", IMAGE, ["/shrike/browser.cjs", "--start", target.user_url, "--via", target.via,
                                  *(["--account", "/login/account.json"] if login and login.folder else [])],
        "Open the application in Chromium: crawl, check layout, forms and accessibility", entrypoint="node",
        mounts=[(SIDECAR / "browser.cjs", "/shrike/browser.cjs", True), (folder, "/work", False),
                *(login.mounts if login else [])],
        memory="2g", shm_size="512m", timeout_s=seconds + 180, **target.placement)
    if login:
        login.clean_logs(outcome)
    if outcome.timed_out:
        return StepResult(status=StepStatus.ERROR, summary="Browser checks timed out",
                          reason=f"No result within {seconds + 180} s")
    try:
        seen: dict[str, Any] = json.loads(p.read_output(folder / "result.json"))
        if login:
            seen = login.clean(seen)
        seen["skipped"] = [f"page {path}" for path in skipped] + seen["skipped"]
        if not seen["reachable"]:
            error = next((page["navigation"] for page in seen["pages"] if page.get("navigation")), "no page loaded")
            return p.unreachable(target, error)
        return _judge(ctx, target, seen, _screenshots(ctx, folder, seen), login)
    except (OSError, ValueError, RecursionError):
        return StepResult(status=StepStatus.ERROR, summary="Browser checks failed",
                          reason=f"exit {outcome.exit_code}: {redact(tail(outcome.stderr_path, 800)).strip()}")
    finally:
        discard(folder)  # raw observations are kept only after redaction


def _screenshots(ctx: StepContext, folder: Path, seen: dict[str, Any]) -> dict[str, Evidence]:
    evidence = ctx.run_dir / "evidence"
    evidence.mkdir(exist_ok=True)
    kept = {}
    for page in seen["pages"]:
        for name in page["shots"]:
            source = folder / Path(name).name
            try:
                data = p.read_output(source, 20 * 1024 * 1024)
            except OSError:  # missing, too large, or not a plain file
                continue
            (evidence / f"ui-{source.name}").write_bytes(data)
            width = source.stem.rsplit("-", 1)[1]
            kept[name] = Evidence(kind="screenshot", summary=redact(f"{page['path']} at {width} px"),
                                  artifact=f"evidence/ui-{source.name}", sha256=hashlib.sha256(data).hexdigest())
    return kept


def _judge(ctx: StepContext, target: p.Target, seen: dict[str, Any], shots: dict[str, Evidence],
           login: p.Login | None) -> StepResult:
    report, pages = Report(ctx, target), seen["pages"]
    if target.shown_url.startswith("http://"):  # about the sandbox's plain HTTP, not about the application
        for page in pages:
            page["console"] = [text for text in page["console"] if IGNORED_HEADER not in text]
    loaded = [page for page in pages if page["status"] and page["status"] < 400]
    gaps = []
    if login:
        case, gap = login.case("UI-001", seen["login"])
        report.cases.append(case)
        gaps += [gap] if gap else []
        report.finding("password-in-url", "The login puts the password in the URL", Severity.HIGH, [
            (ctx.config.test_account.login_path if ctx.config.test_account else "/", "Password found in a request URL")]
            if seen["login"] and seen["login"]["inUrl"] else [],
            "URLs are kept in browser history, server logs and Referer headers.",
            "Send the login form with POST.", kind=FindingKind.SECURITY)

    def images(page: dict[str, Any]) -> list[Evidence]:
        return [shots[name] for name in page["shots"] if name in shots]

    for page in pages:
        problem = page.get("navigation") or (f"HTTP {page['status']}" if page["status"] >= 400 else "") \
            or ("The page is empty" if page["empty"] else "")
        # A route found in the source may need a sign-in or a parameter; only a server error is a defect there.
        linked = any(link["path"] == page["path"] for link in seen["links"])
        if page["status"] in {401, 403, 404, 405} and not linked:
            continue
        report.case(f"Page {page['path']} loads", "ui", not problem, problem, images(page)[:1], page["ms"])
    report.finding("page-load", "Pages fail to load", Severity.HIGH, [
        (page["path"], page.get("navigation") or f"HTTP {page['status']}") for page in pages
        if page.get("navigation") or page["status"] >= 500], "Users cannot open these pages.",
        "Fix the server error or the route.")
    report.finding("empty-page", "Pages render nothing", Severity.HIGH, [
        (page["path"], "No visible content") for page in loaded if page["empty"]],
        "Users see a blank page.", "Check the console errors and the build output.")

    for page in loaded:
        errors = page["errors"] + page["console"]
        report.case(f"Page {page['path']} runs without script errors", "ui", not errors, "; ".join(errors))
        layout = ", ".join(f"{item['extra']} px too wide at {item['width']} px" for item in page["overflow"])
        report.case(f"Page {page['path']} fits phone, tablet and desktop widths", "ui", not layout, layout,
                    images(page)[1:] if layout else [])
        rules = ", ".join(item["rule"] for item in page["a11y"])
        report.case(f"Page {page['path']} passes basic accessibility checks", "accessibility", not rules, rules)
    report.finding("script-error", "Uncaught JavaScript errors", Severity.MEDIUM, [
        (page["path"], text) for page in loaded for text in page["errors"]],
        "Parts of the page may not work.", "Fix the exception shown in the evidence.")
    report.finding("console-error", "Errors in the browser console", Severity.LOW, [
        (page["path"], text) for page in loaded for text in page["console"]],
        "The application reports a problem to its own console.", "Investigate the message.")
    report.finding("failed-request", "Requests made by pages fail", Severity.MEDIUM, [
        (page["path"], f"{item['kind']} {item['url']}: {item['why']}") for page in loaded for item in page["failed"]
        if item["url"] not in page["images"] and not item["url"].endswith("/favicon.ico")],
        "Content or functions that depend on them are missing.", "Fix the URL or the endpoint.")
    report.finding("broken-image", "Broken images", Severity.LOW, [
        (page["path"], url) for page in loaded for url in page["images"]],
        "Users see a placeholder instead of the image.", "Correct the path or add the file.")
    report.finding("overflow", "Layout is wider than the screen", Severity.LOW, [
        (page["path"], f"{item['extra']} px too wide at {item['width']} px") for page in loaded
        for item in page["overflow"]], "Users must scroll sideways.",
        "Use flexible widths and wrap wide content.", kind=FindingKind.NONFUNCTIONAL,
        shots=[image for page in loaded if page["overflow"] for image in images(page)[1:]])

    dead = [link for link in seen["links"] if link["status"] == 404 or link["status"] == 410 or link["status"] >= 500]
    if seen["links"]:
        report.case(f"{len(seen['links'])} internal links lead somewhere", "ui", not dead,
                    ", ".join(link["path"] for link in dead))
    report.finding("broken-link", "Broken internal links", Severity.MEDIUM, [
        (link["from"], f"{link['path']}: HTTP {link['status']}") for link in dead],
        "Navigation leads to an error page.", "Correct or remove the links.")

    _forms(report, seen)
    for rule, (title, severity, criterion, advice) in A11Y.items():
        report.finding(f"a11y-{rule}", title, severity, [
            (page["path"], f"{item['count']}x {' | '.join(item['samples'])}") for page in loaded
            for item in page["a11y"] if item["rule"] == rule],
            f"People who use assistive technology are affected (WCAG {criterion}).", advice,
            kind=FindingKind.NONFUNCTIONAL, category="ACCESSIBILITY")

    if seen["unvisited"]:
        gaps.append(f"{seen['unvisited']} pages were found but not opened because of the page or time limit")
    if seen["skipped"]:
        gaps.append("Not used because they suggest a change or a logout: " + redact(", ".join(seen["skipped"][:15])))
    if seen["thirdParty"]:
        gaps.append("Requests to other hosts were blocked, so content from them is missing: "
                    + ", ".join(seen["thirdParty"][:10]))
    if not login and any(page["login"] for page in loaded):
        gaps.append(p.LOGIN_HELP)
    if seen["withheld"]:
        gaps.append(f"{seen['withheld']} screenshots were not taken because the page shows the test account's password")
    if target.external:
        gaps.append("Forms and buttons were not used, because the target is not Shrike's own copy")
    if not loaded:
        gaps.append("No HTML page could be examined")
    failed = sum(case.status is CaseStatus.FAILED for case in report.cases)
    if not report.cases:
        return StepResult(status=StepStatus.SKIPPED, summary="The application serves no HTML pages",
                          reason="The browser found no HTML at the start page or known routes", coverage_gaps=gaps)
    bad = failed or any(item.severity is not Severity.INFO for item in report.findings)
    return StepResult(
        status=StepStatus.FAILED if bad else StepStatus.PASSED, findings=report.findings, cases=report.cases,
        coverage_gaps=gaps, artifacts=[str(item.artifact) for item in shots.values()],
        summary=f"{len(loaded)} pages opened in Chromium, {failed} of {len(report.cases)} checks failed",
        metrics={"pages": len(pages), "links": len(seen["links"]), "forms": len(seen["forms"]),
                 "buttons": len(seen["buttons"]), "signed_in": bool(seen["login"] and seen["login"]["ok"]),
                 "chromium": seen["version"]})


def _forms(report: Report, seen: dict[str, Any]) -> None:
    broken, unusable = [], []
    for form in seen["forms"]:
        if form["required"] or form["typed"]:
            ok = form.get("emptyValid") is False
            report.case(f"Form {form['label']} rejects missing or malformed values", "negative", ok,
                        "" if ok else "The browser would submit it")
        errors = [f"{item['method']} {item['url']}: HTTP {item['status']}" for item in form["responses"]
                  if item["status"] >= 500] + form["errors"]
        if form.get("error"):
            unusable.append((form["path"], f"{form['label']}: {form['error']}"))
        report.case(f"Form {form['label']} handles valid synthetic input", "ui", not errors and not form.get("error"),
                    "; ".join(errors) or form.get("error", ""))
        broken += [(form["path"], f"{form['label']}: {text}") for text in errors]
    report.finding("form-error", "Submitting a form causes an error", Severity.MEDIUM, broken,
                   "Users cannot complete the form.", "Handle the submitted values and show a clear message.")
    report.finding("form-unusable", "Forms cannot be submitted", Severity.LOW, unusable,
                   "The form did not respond to filling and submitting.", "Check the form's scripts.")
    clicks = []
    for button in seen["buttons"]:
        report.case(f"Button \"{button['text']}\" on {button['path']} works", "ui",
                    not button["errors"] and not button["problem"], "; ".join(button["errors"]) or button["problem"])
        clicks += [(button["path"], f"{button['text']}: {text}") for text in button["errors"]]
    report.finding("button-error", "Clicking a button causes a script error", Severity.MEDIUM, clicks,
                   "The control does not work.", "Fix the exception shown in the evidence.")
