"""Collects what each page shows. Everything comes from the model that the reports use, or passes the same cleaning."""

from __future__ import annotations

import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

from jinja2 import Environment, PackageLoader, StrictUndefined

from shrike.catalog import limits
from shrike.contracts import FindingKind, FindingStatus
from shrike.orchestration.runner import cancel_requested, is_finished, saved_config
from shrike.orchestration.service import worker_alive
from shrike.reporting.model import SEVERITIES, Coverage, ReportData, ReportFinding, build, case_groups
from shrike.reporting.text import clean, duration, plural, when
from shrike.spec import PHASES
from shrike.store import Store
from shrike_dashboard.files import evidence_url, reports

SCANS_PER_PAGE, FINDINGS_PER_PAGE, CASES_PER_PAGE = 25, 50, 100
LIVE_S = 3  # how old the data of a running scan may be; the pages ask again every few seconds
ENDED_S = 60
MAX_CACHED = 60
MAX_REQUEST = 1_000_000  # an approval request is shown whole
PHASE_TEXT = {
    "discover": ("Look at the project", "Reads the files to learn the languages, framework, endpoints and dependencies."),
    "static": ("Check the files", "Checks the code and its dependencies without running the project."),
    "plan": ("Plan", "Decides which later steps suit this project."),
    "provision": ("Start the application", "Builds the application and starts it in isolated containers."),
    "dynamic": ("Test the running application", "Tests the application, its programs and its own test suites."),
    "cleanup": ("Clean up", "Removes the containers and images that this scan made."),
    "verify": ("Confirm and compare", "Looks for evidence for or against each finding, and compares results."),
    "report": ("Write the report", "Saves the report, including what was not checked."),
}
# Colour and words for each status. "failed" means that the check did run and found problems.
LOOK = {
    "passed": ("good", "passed"), "completed": ("good", "done"), "failed": ("bad", "found problems"),
    "error": ("bad", "error"), "blocked": ("warn", "blocked"), "skipped": ("none", "skipped"),
    "unsupported": ("warn", "not supported"), "running": ("busy", "running"), "waiting": ("warn", "waiting for you"),
    "not_run": ("none", "no result"), "partial": ("warn", "partly passed"), "not_tested": ("warn", "not tested"),
}
STATUSES = {"open": "Open (not a false alarm)", "verified": "Verified", "unverified": "Not confirmed",
            "false_positive": "False alarm", "all": "All"}


class NotFound(Exception):
    pass


class BadRequest(Exception):
    pass


@dataclass
class Question:
    """An approval request that a running scan waits for."""

    number: str
    action: str
    agent: str
    purpose: str
    command: str


@dataclass
class Phase:
    name: str
    title: str
    text: str
    steps: list[Coverage]

    @property
    def done(self) -> int:
        return sum(step.status not in {"running", "waiting", "not_run"} for step in self.steps)


@dataclass
class ScanView:
    data: ReportData
    active: bool
    alive: bool
    cancelling: bool
    phases: list[Phase]
    questions: list[Question]
    limits: list[str]
    reports: list[str]
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def scan_id(self) -> str:
        return self.data.scan_id

    @property
    def steps(self) -> list[Coverage]:
        return [step for phase in self.phases for step in phase.steps]

    @property
    def stopped(self) -> bool:
        """Steps that never ran because the scan was stopped are saved as skipped."""
        return not self.active and self.data.scan_status in {"cancelled", "error"}

    @property
    def incomplete(self) -> bool:
        return bool(self.problems) or not self.active and not self.data.complete

    @property
    def problems(self) -> list[Coverage]:
        """Steps in scope that should have given an answer and did not. Those that tried come first."""
        absent = set() if self.active else {"not_run", "running", "waiting"}
        if self.stopped:
            absent |= {"skipped", "unsupported"}
        found = [step for step in self.steps if step.status in {"blocked", "error"} | absent and not step.out_of_scope]
        return sorted(found, key=lambda step: step.status in absent)

    @property
    def quiet(self) -> list[Coverage]:
        """Steps in scope that had nothing to look at, or could not look at it."""
        return [] if self.stopped else [
            step for step in self.steps if step.status in {"skipped", "unsupported"} and not step.out_of_scope]

    @property
    def state(self) -> tuple[str, str]:
        status = self.data.scan_status
        if self.active:
            if self.questions:
                return "warn", "waiting for your answer"
            if self.cancelling:
                return "warn", "stopping"
            return ("busy", "running") if self.alive else ("warn", "not running")
        if status == "completed" and not self.data.complete:
            return "warn", "finished, with gaps"
        return {"completed": ("good", "finished"), "incomplete": ("warn", "finished, with gaps"),
                "cancelled": ("none", "cancelled")}.get(status, ("bad", status))

    @property
    def summary(self) -> str:
        done = sum(phase.done for phase in self.phases)
        return f"{done} of {plural(len(self.steps), 'step')} ended, {self.state[1]}"""


def _reason(step: Coverage, active: bool) -> str:
    """The report's wording for these is about the report file, which would confuse on a live page."""
    if step.status == "not_run":
        return "" if active else ("There is no result for this step. It never started, or this scan is "
                                                 "older than the step")
    if step.status in {"running", "waiting"} and not active:
        return "It never finished"
    if step.status == "running":
        return ""
    return step.reason


class Reader:
    def __init__(self, store: Store) -> None:
        self.store = store
        self._cache: dict[str, tuple[object, float, ReportData]] = {}
        self._lock = threading.Lock()

    def data(self, scan_id: str) -> ReportData:
        """Building reads every screenshot, so keep the result until something changes."""
        scan = self.store.scan(scan_id)
        mark = (scan["status"], scan["updated"], [(row["name"], row["status"], row["attempt"], row["finished"])
                                                  for row in self.store.steps(scan_id)])
        limit = ENDED_S if is_finished(self.store, scan_id) else LIVE_S
        with self._lock:
            saved = self._cache.get(scan_id)
            if saved and saved[0] == mark and time.monotonic() - saved[1] < limit:
                return saved[2]
            data = build(self.store, scan_id)
            self._cache.pop(scan_id, None)
            self._cache[scan_id] = (mark, time.monotonic(), data)
            while len(self._cache) > MAX_CACHED:
                del self._cache[next(iter(self._cache))]
            return data

    def view(self, scan_id: str) -> ScanView:
        try:
            data = self.data(scan_id)
        except KeyError:
            raise NotFound("There is no scan with this number. It may have been deleted.") from None
        active = not is_finished(self.store, scan_id)
        cancelling = active and cancel_requested(self.store, scan_id)
        steps = [step.model_copy(update={"reason": _reason(step, active)}) for step in [*data.coverage, self._report_step(scan_id)]]
        try:
            narrowed = limits(saved_config(self.store, scan_id).scan)
        except ValueError:
            narrowed = ["The saved settings could not be read"]
        counts = Counter(item.severity.value for item in data.findings)
        return ScanView(
            data=data, active=active, alive=worker_alive(self.store, scan_id), cancelling=cancelling,
            phases=[Phase(name, *PHASE_TEXT[name], steps=[step for step in steps if step.phase == name]) for name in PHASES],
            # Without a waiting step, a scan that may not ask has already moved on.
            questions=self._questions(scan_id) if active and not cancelling and any(
                step.status == "waiting" for step in steps) else [], limits=[clean(line) for line in narrowed],
            reports=reports(self.store, scan_id), counts={level: counts[level] for level in SEVERITIES})

    def _report_step(self, scan_id: str) -> Coverage:
        """The report leaves itself out, but here a report that could not be written must show."""
        row = next((row for row in self.store.steps(scan_id) if row["name"] == "report"), None)
        result = row["result"] if row and row["finished"] else None
        status = row["status"] if row else "not_run"
        return Coverage(name="report", title="Report generation", agent="reporting", phase="report", section="core",
                        status=status, ran=status in {"passed", "failed", "completed"},
                        summary=clean(result.summary) if result else "", reason=clean(result.reason) if result else "")

    def _questions(self, scan_id: str) -> list[Question]:
        found = []
        for row in self.store.approvals(scan_id, pending_only=True):
            purpose, _, command = clean(row["summary"] or "", MAX_REQUEST).partition(" — ")
            found.append(Question(row["digest"][:12], clean(row["action"]), clean(row["agent"]), purpose, command))
        return found


def _page(query: Mapping[str, str]) -> int:
    value = query.get("page") or "1"
    if not (value.isascii() and value.isdigit() and len(value) < 7 and int(value)):
        raise BadRequest("The page number is not valid.")
    return int(value)


@dataclass
class Slice:
    """One page of a longer list."""

    items: Sequence[Any]
    total: int
    page: int
    pages: int
    query: dict[str, str]

    def link(self, page: int) -> str:
        return "?" + urlencode(self.query | {"page": str(page)})


def _slice(items: Sequence[Any], size: int, query: Mapping[str, str]) -> Slice:
    pages = max(1, -(-len(items) // size))
    page = min(_page(query), pages)
    kept = {key: value for key, value in query.items() if value and key != "page"}
    return Slice(items[(page - 1) * size:page * size], len(items), page, pages, kept)


def _filtered(data: ReportData, query: Mapping[str, str]) -> list[ReportFinding]:
    severity, status = query.get("severity", ""), query.get("status") or "open"
    kind, words = query.get("type", ""), query.get("q", "").casefold().split()
    if status not in STATUSES or severity and severity not in SEVERITIES:
        raise BadRequest("This filter is not valid.")

    def matches(item: ReportFinding) -> bool:
        text = " ".join(filter(None, (item.finding_id, item.title, item.file, item.url, item.package, item.rule_id,
                                      item.advisory, *item.cwe))).casefold()
        return (severity in ("", item.severity.value) and kind in ("", item.category)
                and (status == "all" or item.status.value == status
                     or status == "open" and item.status is not FindingStatus.FALSE_POSITIVE)
                and all(word in text for word in words))

    return [item for item in [*data.findings, *data.false_positives] if matches(item)]


class Pages:
    """Renders each page to HTML."""

    TABS = {"": "Overview", "progress": "Progress", "findings": "Findings", "tests": "Tests",
            "requirements": "Requirements and standards", "gaps": "Not checked"}

    def __init__(self, store: Store) -> None:
        self.store = store
        self.reader = Reader(store)
        self.templates = Environment(loader=PackageLoader("shrike_dashboard", "pages"), autoescape=True,
                                     undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
        self.templates.filters.update(when=when, duration=duration)
        self.templates.globals.update(look=lambda status: LOOK.get(status, ("none", str(status).replace("_", " "))),
                                      plural=plural, severities=SEVERITIES)

    def _render(self, template: str, **values: object) -> str:
        return self.templates.get_template(f"{template}.html.j2").render(
            **{"live": False, "killed": (self.store.root / "KILL").exists()} | values)

    def message(self, title: str, text: str, command: str = "") -> str:
        return self._render("message", title=title, text=text, command=command, killed=False)

    def scans(self, query: Mapping[str, str]) -> str:
        page = _slice(self.store.scans(), SCANS_PER_PAGE, query)
        rows: list[tuple[dict[str, str], ScanView | None]] = []
        for row in page.items:
            try:
                view = self.reader.view(row["scan_id"])
            except Exception:  # noqa: BLE001 - one damaged scan must not hide the others
                view = None
            rows.append(({key: clean(str(row[key])) for key in ("scan_id", "target", "mode", "created")}, view))
        return self._render("scans", rows=rows, page=page, live=any(view and view.active for _, view in rows))

    def scan(self, scan_id: str, tab: str, query: Mapping[str, str]) -> str:
        view = self.reader.view(scan_id)
        data = view.data
        extra: dict[str, Any] = {}
        if tab == "findings":
            everything = [*data.findings, *data.false_positives]
            extra = {"page": _slice(_filtered(data, query), FINDINGS_PER_PAGE, query), "statuses": STATUSES,
                     "query": {"severity": "", "status": "open", "type": "", "q": ""} | dict(query),
                     "categories": sorted({item.category for item in everything}), "total": len(everything)}
        elif tab == "tests":
            groups = case_groups(data)
            cases = [case for name in ("functional", "nonfunctional", "security", "integration") for case in groups[name]]
            extra = {"page": _slice(cases, CASES_PER_PAGE, query),
                     "results": Counter(case.status.value for case in cases)}
        return self._show(tab or "overview", tab, view, **extra)

    def finding(self, scan_id: str, finding_id: str) -> str:
        view = self.reader.view(scan_id)
        for item in [*view.data.findings, *view.data.false_positives]:
            if item.finding_id == finding_id:
                return self._show("finding", "findings", view, item=item)
        raise NotFound("This scan has no finding with this number.")

    def _show(self, template: str, tab: str, view: ScanView, **values: object) -> str:
        data = view.data
        security = [item for item in data.findings if item.kind is FindingKind.SECURITY]
        href: Callable[[str | None], str | None] = lambda artifact: evidence_url(self.store, data, artifact)
        badges = {"findings": len(data.findings), "tests": len(data.cases), "gaps": len(view.problems) + len(view.quiet)}
        return self._render(
            template, view=view, data=data, tab=tab, tabs=self.TABS, badges=badges, href=href, security=len(security),
            verified=sum(item.status is FindingStatus.VERIFIED for item in security),
            defects=len(data.findings) - len(security), live=view.active and tab in {"", "progress"}, **values)
