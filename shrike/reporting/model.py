"""The one view model every report format is rendered from."""

from __future__ import annotations

import json
import math
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path, PurePath
from typing import Any, TypeVar

from pydantic import BaseModel, Field, ValidationError

from shrike.catalog import STEPS, exclusion, limits
from shrike.config import Config
from shrike.contracts import (
    CaseStatus,
    Evidence,
    Finding,
    FindingKind,
    FindingStatus,
    Manifest,
    Model,
    ReportSection,
    RequirementSet,
    ScanPlan,
    Severity,
    StepStatus,
    TestCase,
    ThreatModel,
    TraceMatrix,
    TraceRow,
    now,
)
from shrike.reporting.images import Screenshot, collect
from shrike.reporting.text import clean_all, plural
from shrike.store import Store, installed_version

M = TypeVar("M", bound=BaseModel)

SCHEMA_VERSION = "2.1"
MAX_SECTIONS = 20  # per step
MAX_SECTION_ROWS = 500
MAX_SECTION_BYTES = 2 * 1024 * 1024
RAN = {StepStatus.PASSED.value, StepStatus.FAILED.value, StepStatus.COMPLETED.value}
SKIPPED = StepStatus.SKIPPED.value
NOT_RUN = "not_run"  # no result yet; the store also uses "running" and "waiting"
SEVERITIES = [item.value for item in sorted(Severity, key=lambda item: -item.rank)]
# Functional and nonfunctional defects get a priority. They never get a CVSS score.
PRIORITY = {
    Severity.CRITICAL: "P1 (fix now)",
    Severity.HIGH: "P2 (fix before release)",
    Severity.MEDIUM: "P3 (plan a fix)",
    Severity.LOW: "P4 (fix when convenient)",
    Severity.INFO: "Note",
}


class ReportFinding(Finding):
    priority: str | None = None  # defects only


class Coverage(Model):
    """One catalog step. `status` is a StepStatus value, or running, waiting or not_run."""

    name: str
    title: str
    agent: str
    phase: str
    section: str
    status: str
    ran: bool
    out_of_scope: bool = False
    summary: str = ""
    reason: str = ""
    gaps: list[str] = []
    attempt: int = 0
    duration_s: float | None = None  # last attempt only
    metrics: dict[str, Any] = {}
    artifacts: list[str] = []


class ReportCase(TestCase):
    __test__ = False
    step: str
    section: str


class StepSection(ReportSection):
    step: str


class DependencyRow(Model):
    package: str
    version: str
    severity: Severity
    advisories: list[str]
    fixed_versions: list[str]
    files: list[str]
    finding_ids: list[str]
    scanners: list[str]


class Remediation(Model):
    recommendation: str
    severity: Severity
    finding_ids: list[str]
    verified: int


class AgentStat(Model):
    agent: str
    steps: int = 0
    seconds: float = 0
    retries: int = 0


class ToolStat(Model):
    agent: str
    tool: str
    runs: int = 0
    seconds: float = 0
    nonzero_exits: int = 0
    timeouts: int = 0
    truncated: int = 0
    cancelled: int = 0


class LLMStat(Model):
    agent: str
    model: str
    calls: int = 0
    failed: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    seconds: float = 0
    cost_usd: float | None = None  # None: at least one call has no known price


class Denial(Model):
    at: str
    agent: str
    what: str
    reason: str
    by_user: bool


class Approval(Model):
    action: str
    agent: str
    summary: str
    status: str
    created: str
    answered: str | None = None
    note: str = ""


class Statistics(Model):
    started: str | None = None
    finished: str | None = None
    elapsed_s: float | None = None
    retries: int = 0
    agents: list[AgentStat] = []
    tools: list[ToolStat] = []
    llm: list[LLMStat] = []
    llm_calls: int = 0
    llm_tokens: int = 0
    llm_cost_usd: float | None = None
    llm_cost: str = ""
    skills: list[str] = []  # notes a person installed that were added to the model's instructions
    denials: list[Denial] = []
    approvals: list[Approval] = []


class Architecture(Model):
    files_total: int
    dependencies_total: int
    dependencies_by_ecosystem: dict[str, int]
    manifest: Manifest


class ReportData(Model):
    schema_name: str = "shrike-report"
    schema_version: str = SCHEMA_VERSION
    shrike_version: str = Field(description="The version that ran the scan")
    rendered_by: str = Field("", description="The version that wrote this file, which may be a later one")
    generated_at: str
    scan_id: str
    project: str
    target: str
    mode: str
    scan_status: str
    created: str
    scope: list[str]
    complete: bool
    limited: list[str] = []  # how the user narrowed the scan, so a clean result covers only part of the project
    incomplete_reasons: list[str]
    not_checked: list[str]  # in scope, but skipped or unsupported
    executive_summary: list[str]
    methodology: list[str]
    posture: list[str]
    limitations: list[str]
    severity_counts: dict[str, dict[str, int]]
    findings: list[ReportFinding]
    false_positives: list[ReportFinding]
    coverage: list[Coverage]
    cases: list[ReportCase]
    architecture: Architecture | None = None
    threat_model: ThreatModel | None = None
    traceability: list[TraceRow]
    traceability_note: str = ""
    dependencies: list[DependencyRow]
    remediation: list[Remediation]
    screenshots: list[Screenshot]
    evidence_included: bool = True
    statistics: Statistics
    sections: list[StepSection] = []

    def select(self, kind: FindingKind, status: FindingStatus | None = None) -> list[ReportFinding]:
        return [item for item in self.findings if item.kind is kind and status in (None, item.status)]

    def not_run(self) -> list[Coverage]:
        return [item for item in self.coverage if not item.ran]


# --- collecting ----------------------------------------------------------------------------------


def _seconds(start: str | None, end: str | None) -> float | None:
    try:
        return (datetime.fromisoformat(end or "") - datetime.fromisoformat(start or "")).total_seconds()
    except (ValueError, TypeError):
        return None


def _coverage(store: Store, scan_id: str, config: Config,
              plan: ScanPlan | None) -> tuple[list[Coverage], list[ReportCase]]:
    rows = {row["name"]: row for row in store.steps(scan_id)}
    planned = {step.name: step for step in plan.steps} if plan else {}
    coverage: list[Coverage] = []
    cases: list[ReportCase] = []
    for spec in STEPS:
        if spec.name == "report":
            continue  # it is writing this report
        row = rows.get(spec.name)
        excluded = exclusion(spec, config.scan)
        result = row["result"] if row else None
        status = row["status"] if row else NOT_RUN
        # A row left "running" or "waiting" may still carry the result of an earlier attempt: ignore it.
        current = result if result and result.status.value == status else None
        reason = current.reason if current else ""
        added_later = not row and store.scan(scan_id)["status"] == "completed"  # it could not be missing otherwise
        if not row and (excluded or added_later):
            status, reason = SKIPPED, excluded or "This check was added to Shrike after the scan"
        elif not row:
            reason = "It had not run when this report was written"
        elif status == "waiting":
            reason = "Waiting for an answer to an approval request"
        elif status == "running":
            reason = "It had not finished when this report was written"
        elif status not in RAN and not reason:
            reason = "The step recorded no reason"
        choice = planned.get(spec.name)
        unwanted = spec.name == "ext.mcp" and not config.mcp  # an optional extra nobody asked for
        coverage.append(Coverage(
            name=spec.name, title=spec.title, agent=spec.agent, phase=spec.phase, section=spec.section,
            status=status, ran=status in RAN,
            out_of_scope=status == SKIPPED and bool(excluded or added_later or unwanted or (choice and not choice.enabled)),
            summary=current.summary if current else "", reason=reason,
            gaps=current.coverage_gaps if current else [], attempt=row["attempt"] if row else 0,
            duration_s=_seconds(row["started"], row["finished"]) if row and current else None,
            metrics=current.metrics if current else {}, artifacts=current.artifacts if current else []))
        for case in current.cases if current else []:
            section = "integration" if spec.name == "ext.mcp" else spec.section
            cases.append(ReportCase(**case.model_dump(), step=spec.name, section=section))
    return coverage, cases


def _sections(run_dir: Path, coverage: list[Coverage], broken: list[str]) -> list[StepSection]:
    """What steps saved as `sections/<step>/<name>`. A step that did not run to completion adds nothing."""
    found: list[StepSection] = []
    for step in coverage:
        files = sorted((run_dir / "state" / "sections" / step.name).glob("*.json")) if step.ran else []
        for path in files[:MAX_SECTIONS]:
            try:
                if path.stat().st_size > MAX_SECTION_BYTES:
                    raise ValueError
                section = StepSection(**ReportSection.model_validate_json(path.read_bytes()).model_dump(), step=step.name)
            except (ValueError, OSError):
                broken.append(f"{step.title}: the section {path.stem} is too large or could not be read, so it is "
                              "missing from this report.")
                continue
            if (extra := len(section.rows) - MAX_SECTION_ROWS) > 0:
                section.rows = section.rows[:MAX_SECTION_ROWS]
                section.note = f"{plural(extra, 'more row')} left out of this report. {section.note}".strip()
            found.append(section)
        if len(files) > MAX_SECTIONS:
            broken.append(f"{step.title}: {plural(len(files) - MAX_SECTIONS, 'more section')} left out of this report.")
    return found


def _finding(item: Finding) -> ReportFinding:
    data = item.model_dump()
    score = item.cvss
    security = item.kind is FindingKind.SECURITY
    if not security or score is None or not math.isfinite(score) or not 0 <= score <= 10:
        data["cvss"] = None
    return ReportFinding(**data, priority=None if security else PRIORITY[item.severity])


def _worst(items: Iterable[ReportFinding]) -> Severity:
    return max((item.severity for item in items), key=lambda level: level.rank)


def _unique(values: Iterable[str | None]) -> list[str]:
    return sorted({value for value in values if value})


def _dependencies(findings: Iterable[ReportFinding]) -> list[DependencyRow]:
    groups: dict[tuple[str, str], list[ReportFinding]] = defaultdict(list)
    for item in findings:
        if item.kind is FindingKind.SECURITY and item.package:
            groups[item.package, item.package_version or "unknown"].append(item)
    rows = [DependencyRow(
        package=package, version=number, severity=_worst(items),
        advisories=_unique(item.advisory or item.rule_id for item in items),
        fixed_versions=_unique(item.fixed_version for item in items), files=_unique(item.file for item in items),
        finding_ids=_unique(item.finding_id for item in items), scanners=_unique(item.scanner for item in items))
        for (package, number), items in groups.items()]
    return sorted(rows, key=lambda row: (-row.severity.rank, row.package))


def _remediation(findings: Iterable[ReportFinding]) -> list[Remediation]:
    groups: dict[str, list[ReportFinding]] = defaultdict(list)
    for item in findings:
        groups[item.recommendation.strip() or "No recommendation was recorded. Review the finding."].append(item)
    rows = [Remediation(recommendation=text, severity=_worst(items), finding_ids=[item.finding_id for item in items],
                        verified=sum(item.status is FindingStatus.VERIFIED for item in items))
            for text, items in groups.items()]
    return sorted(rows, key=lambda row: (-row.severity.rank, -row.verified, row.finding_ids))


def _detail(text: str) -> dict[str, Any]:
    try:
        value = json.loads(text)
    except ValueError:  # redaction can cut through the JSON
        return {}
    return value if isinstance(value, dict) else {}


def _tools_and_denials(store: Store, scan_id: str) -> tuple[list[ToolStat], list[Denial]]:
    tools: dict[tuple[str, str], ToolStat] = {}
    denials: list[Denial] = []
    for row in store.audit_log(scan_id):
        detail = _detail(row["detail"])
        if row["event"] == "tool.finished":
            name = str(detail.get("tool", "unknown"))
            tool = tools.setdefault((row["agent"], name), ToolStat(agent=row["agent"], tool=name))
            tool.runs += 1
            tool.seconds += float(detail.get("duration_s") or 0)
            tool.timeouts += bool(detail.get("timed_out"))
            tool.truncated += bool(detail.get("truncated"))
            tool.cancelled += bool(detail.get("cancelled"))
            stopped = any(detail.get(key) for key in ("timed_out", "truncated", "cancelled"))
            tool.nonzero_exits += not stopped and detail.get("exit_code") != 0
        elif row["event"] == "policy.deny":
            reason = str(detail.get("reason", "The audit entry could not be read"))
            denials.append(Denial(at=row["at"], agent=row["agent"], reason=reason,
                                  what=str(detail.get("action") or detail.get("tool") or "unknown"),
                                  by_user=reason == "Denied by the user"))
    return sorted(tools.values(), key=lambda item: -item.seconds), denials


def _llm(rows: list[dict[str, Any]]) -> tuple[list[LLMStat], float | None, str]:
    """Usage per agent and model, the total cost if it is known, and the cost in words."""
    models: dict[tuple[str, str], LLMStat] = {}
    for row in rows:
        stat = models.setdefault((row["agent"], row["model"]),
                                 LLMStat(agent=row["agent"], model=row["model"], cost_usd=0))
        stat.calls += 1
        stat.failed += not row["ok"]
        stat.input_tokens += row["input_tokens"] or 0
        stat.output_tokens += row["output_tokens"] or 0
        stat.seconds += row["duration_s"] or 0
        if stat.cost_usd is not None:
            stat.cost_usd = None if row["cost_usd"] is None else stat.cost_usd + row["cost_usd"]
    prices = [row["cost_usd"] for row in rows]
    known = sum(price for price in prices if price is not None)
    if not rows:
        return [], 0.0, "No LLM calls were made"
    if missing := prices.count(None):
        text = f"Unknown. No cost was recorded for {missing} of {plural(len(rows), 'call')}"
        return list(models.values()), None, text + (f". The other calls cost ${known:.4f}" if known else "")
    return list(models.values()), known, f"${known:.4f}, calculated from the configured token prices"


def _skills(store: Store, scan_id: str) -> list[str]:
    used = {(str(item["name"]), str(item["source"])) for row in store.audit_log(scan_id) if row["event"] == "llm.skills"
            for item in _detail(row["detail"]).get("used", [])}
    return [f"{name} ({source})" for name, source in sorted(used)]


def _statistics(store: Store, scan_id: str, coverage: list[Coverage], generated: str) -> Statistics:
    agents: dict[str, AgentStat] = {}
    for step in coverage:
        if step.attempt and step.status != SKIPPED:  # skipped steps are recorded without having run
            agent = agents.setdefault(step.agent, AgentStat(agent=step.agent))
            agent.steps += 1
            agent.seconds += step.duration_s or 0
            agent.retries += step.attempt - 1
    tools, denials = _tools_and_denials(store, scan_id)
    llm, cost, cost_text = _llm(store.llm_usage(scan_id))
    timed = [row for row in store.steps(scan_id) if row["name"] != "report" and row["started"]]
    started = min((row["started"] for row in timed), default=None)
    finished = max((row["finished"] for row in timed), default=None) if all(r["finished"] for r in timed) else None
    return Statistics(
        started=started, finished=finished, elapsed_s=_seconds(started, finished or generated),
        retries=sum(item.retries for item in agents.values()),
        agents=sorted(agents.values(), key=lambda item: -item.seconds), tools=tools, llm=llm,
        llm_calls=sum(item.calls for item in llm),
        llm_tokens=sum(item.input_tokens + item.output_tokens for item in llm),
        llm_cost_usd=cost, llm_cost=cost_text, denials=denials, skills=_skills(store, scan_id),
        approvals=[Approval(action=row["action"], agent=row["agent"], summary=row["summary"] or "",
                            status=row["status"], created=row["created"], answered=row["answered"],
                            note=row["note"] or "") for row in store.approvals(scan_id)])


# --- wording -------------------------------------------------------------------------------------


def _missing(coverage: list[Coverage], scan_status: str) -> tuple[list[str], list[str]]:
    """What makes the assessment incomplete, and what was in scope but skipped or unsupported.

    This matches how the orchestrator decides that a scan is incomplete.
    """
    incomplete: list[str] = []
    not_checked: list[str] = []
    stopped = scan_status in {"cancelled", "error"}  # then the steps that never ran are recorded as skipped
    if stopped:
        incomplete.append(f"The scan ended with status {scan_status}")
    for item in coverage:
        if not item.ran and not item.out_of_scope:
            quiet = item.status in {SKIPPED, StepStatus.UNSUPPORTED.value} and not stopped
            (not_checked if quiet else incomplete).append(
                f"{item.title}: {item.status.replace('_', ' ')}. {item.reason}")
    if not incomplete and not any(item.ran and item.section != "core" and item.phase != "verify" for item in coverage):
        incomplete.append("No assessment step ran to completion, so nothing was checked")
    return incomplete, not_checked


def _count_text(counts: Counter[Severity]) -> str:
    return ", ".join(f"{counts[level]} {level.value}" for level in sorted(counts, key=lambda s: -s.rank))


def _executive(project: str, mode: str, findings: list[ReportFinding], coverage: list[Coverage],
               cases: list[ReportCase], trace: list[TraceRow], incomplete: list[str],
               not_checked: list[str]) -> list[str]:
    ran = [item for item in coverage if item.ran]
    skipped = [item for item in coverage if item.out_of_scope]
    text = [(f"Shrike assessed {project} in {mode} mode. {len(ran)} of the "
            f"{plural(len(coverage) - len(skipped), 'step')} in scope ran to completion.")]
    if incomplete:
        text.append("This assessment is incomplete. The areas that were not checked may contain problems this report "
                    "does not mention, so do not treat them as safe.")
    if not_checked:
        text.append(f"{plural(len(not_checked), 'step')} in scope did not run, for the reasons listed at the top of "
                    "this report. That is not a pass.")
    if skipped:
        text.append(f"{plural(len(skipped), 'step')} did not run because of the chosen mode, settings or plan: "
                    f"{', '.join(item.title for item in skipped)}.")

    security = [item for item in findings if item.kind is FindingKind.SECURITY]
    verified = Counter(item.severity for item in security if item.status is FindingStatus.VERIFIED)
    possible = Counter(item.severity for item in security if item.status is FindingStatus.UNVERIFIED)
    if verified:
        text.append(f"{plural(verified.total(), 'verified security problem')} ({_count_text(verified)}).")
    if possible:
        text.append(f"{plural(possible.total(), 'unconfirmed security problem')} ({_count_text(possible)}). "
                    "A person should review these, because some may be false alarms.")
    if not security:
        text.append("The security checks that ran reported no problems. That does not prove the application is secure."
                    if any(item.section == "security" and item.status != "completed" for item in ran) else
                    "No security check ran to completion, so this report says nothing about security.")

    tests = [case for case in cases if case.section in {"functional", "ui", "nonfunctional"}]
    if tests:
        counts = Counter(case.status.value for case in tests)
        passed = counts.pop("passed", 0)
        others = ", ".join(f"{number} {name}" for name, number in counts.items())
        text.append(f"{passed} of {plural(len(tests), 'functional or quality test')} passed"
                    + (f" ({others})." if others else "."))
    else:
        text.append("No functional or quality test produced a result, so this report does not show whether the "
                    "application works as intended.")
    defects = [item for item in findings if item.kind is not FindingKind.SECURITY]
    if defects:
        text.append(f"{plural(len(defects), 'functional or quality defect')} reported.")
    if trace:
        text.append(f"{sum(row.result == 'passed' for row in trace)} of {plural(len(trace), 'business requirement')} "
                    "passed the tests linked to them.")
    urgent = [item for item in findings if item.severity.rank >= Severity.HIGH.rank]
    if urgent:
        text.append(f"Start with the {plural(len(urgent), 'critical or high item')} at the top of "
                    "Remediation recommendations.")
    return text


def _posture(findings: list[ReportFinding], coverage: list[Coverage]) -> list[str]:
    """Counts and check results only. Shrike does not calculate an overall score."""
    checks = [item for item in coverage if item.section == "security"]
    lines = []
    for status, label in (("passed", "Ran and reported nothing"), ("failed", "Ran and reported problems"),
                          ("completed", "Ran for information")):
        if titles := [item.title for item in checks if item.status == status]:
            lines.append(f"{label}: {', '.join(titles)}.")
    if missing := [f"{item.title} ({item.status.replace('_', ' ')})" for item in checks if not item.ran]:
        lines.append(f"No result, so nothing is known about these areas: {', '.join(missing)}.")
    if fixable := {item.package for item in findings if item.package and item.fixed_version}:
        lines.append(f"{plural(len(fixable), 'vulnerable package')} with a fixed version available.")
    return lines


def _methodology(coverage: list[Coverage]) -> list[str]:
    ran = [item.title for item in coverage if item.ran]
    return [
        ("Deterministic tools produce the results. A language model, when configured, may plan, explain or propose "
        "tests, but its opinion alone never marks a finding as verified."),
        ("Every program, container and model call needs permission from one authorization gateway. Risky actions wait "
        "for approval."),
        "Project code runs only in containers. The project's own files are not modified.",
        ("Severity is critical, high, medium, low or info. A CVSS score is shown only when a tool or advisory "
        "supplied one. Functional and nonfunctional defects get a priority instead."),
        ("Verified means evidence reproduces or independently supports the finding. Unverified means a tool reported "
        "it and nothing has confirmed it."),
        f"Steps that ran: {', '.join(ran) or 'none'}.",
    ]


def _scope(config: Config, options: dict[str, Any]) -> list[str]:
    scan = config.scan
    lines = [f"Mode: {scan.mode}."]
    if off := [name for name in ("security", "functional", "ui", "nonfunctional") if not getattr(scan, name)]:
        lines.append(f"Turned off in the configuration: {', '.join(off)}.")
    lines += [f"{line}." for line in limits(scan)]
    if scan.offline:
        lines.append("Offline: scanners could not contact the network, so vulnerability data may be old or missing.")
    lines.append(f"Requirements document: {options.get('brd') or 'none supplied'}.")
    lines.append(f"External target: {options.get('target_url') or 'none supplied'}.")
    return lines


def _limitations(coverage: list[Coverage], manifest: Manifest | None, llm_calls: int, evidence: bool) -> list[str]:
    lines = [
        "Automated checks cannot find every problem. An empty result does not prove that nothing is wrong.",
        "Static analysis matches patterns. It can miss problems and raise false alarms.",
        "Dynamic checks look at behaviour and configuration. Shrike does not attempt exploitation.",
        ("Secrets are redacted by pattern matching, which can miss some, and text inside screenshots is not redacted. "
        "Check this report before sharing it."),
    ]
    if not llm_calls:
        lines.append("No language model was used, so work that depends on one was skipped or simplified.")
    if not evidence:
        lines.append("Evidence was left out because report.include_evidence is false.")
    lines += [f"{item.title}: {gap}" for item in coverage for gap in item.gaps]
    return lines + [f"Discovery: {blocker}" for blocker in (manifest.blockers if manifest else [])]


def _name(target: str) -> str:
    return PurePath(target.replace("\\", "/")).name or "the project"


def build(store: Store, scan_id: str) -> ReportData:
    scan = store.scan(scan_id)
    broken: list[str] = []
    try:
        config = Config.model_validate_json(scan["config"])
    except ValidationError:
        config = Config()
        config.report.include_evidence = False  # nobody can tell any more whether the user wanted it left out
        broken.append("The scan's saved configuration could not be read, so default settings are shown and evidence is "
                      "left out.")

    def load(name: str, model: type[M]) -> M | None:
        try:
            return store.load_model(scan_id, name, model)
        except (ValueError, OSError):
            broken.append(f"The saved {name.replace('_', ' ')} could not be read and is missing from this report.")
            return None

    manifest = load("manifest", Manifest)
    threat_model = load("threat_model", ThreatModel)
    requirements = load("requirements", RequirementSet)
    matrix = load("trace", TraceMatrix)
    coverage, cases = _coverage(store, scan_id, config, load("plan", ScanPlan))
    sections = _sections(store.run_dir(scan_id), coverage, broken)
    generated = now()
    statistics = _statistics(store, scan_id, coverage, generated)

    everything = [_finding(item) for item in store.findings(scan_id)]
    include = config.report.include_evidence
    screenshots: list[Screenshot] = []
    omitted: list[str] = []
    if include:
        proofs = [(item.finding_id, proof) for item in everything for proof in item.evidence]
        proofs += [(case.case_id, proof) for case in cases for proof in case.evidence]
        proofs += [(step.title, Evidence(kind="screenshot", summary=step.title, artifact=path))
                   for step in coverage for path in step.artifacts if path.lower().endswith(".png")]
        screenshots, omitted = collect(store.run_dir(scan_id), proofs)
    else:
        for finding in everything:
            finding.evidence = []
        for case in cases:
            case.evidence = []
    findings = [item for item in everything if item.status is not FindingStatus.FALSE_POSITIVE]

    trace = matrix.rows if matrix else []
    note = ""
    if not trace and requirements:
        trace = [TraceRow(requirement_id=item.requirement_id, text=item.text, origin=item.origin, result="not_tested",
                          note="No traceability result was recorded") for item in requirements.requirements]
    if not trace:
        step = next(item for item in coverage if item.name == "brd.trace")
        note = f"No requirements were traced. {step.reason or step.summary}".strip()

    counts = {status.value: dict.fromkeys(SEVERITIES, 0)
              for status in (FindingStatus.VERIFIED, FindingStatus.UNVERIFIED)}
    for item in findings:
        if item.kind is FindingKind.SECURITY:
            counts[item.status.value][item.severity.value] += 1

    project = config.project.name or _name(scan["target"])
    incomplete, not_checked = _missing(coverage, scan["status"])
    incomplete += broken
    data = ReportData(
        shrike_version=scan["options"].get("shrike_version") or "unknown", rendered_by=installed_version(),
        generated_at=generated, scan_id=scan_id, project=project,
        target=scan["target"], mode=scan["mode"], scan_status=scan["status"], created=scan["created"],
        scope=_scope(config, scan["options"]), complete=not incomplete, limited=limits(config.scan),
        incomplete_reasons=incomplete,
        not_checked=not_checked,
        executive_summary=_executive(project, scan["mode"], findings, coverage, cases, trace, incomplete,
                                     not_checked),
        methodology=_methodology(coverage), posture=_posture(findings, coverage),
        limitations=_limitations(coverage, manifest, statistics.llm_calls, include) + broken + omitted,
        severity_counts=counts, findings=findings,
        false_positives=[item for item in everything if item.status is FindingStatus.FALSE_POSITIVE],
        coverage=coverage, cases=cases,
        architecture=Architecture(
            files_total=manifest.files_total, dependencies_total=len(manifest.dependencies),
            dependencies_by_ecosystem=dict(Counter(item.ecosystem for item in manifest.dependencies)),
            manifest=manifest) if manifest else None,
        threat_model=threat_model, traceability=trace, traceability_note=note,
        dependencies=_dependencies(findings), remediation=_remediation(findings), screenshots=screenshots,
        evidence_included=include, statistics=statistics, sections=sections)
    # Everything above may quote the project, a tool or a model, so clean it all in one place.
    return ReportData.model_validate(clean_all(data.model_dump()))


def case_groups(data: ReportData) -> dict[str, list[ReportCase]]:
    """Test cases by report section, worst first.

    Security cases appear under security posture. An answer from an MCP tool only shows that the tool ran, so those
    cases ("integration") are kept away from the other results.
    """
    order = [CaseStatus.FAILED, CaseStatus.PARTIAL, CaseStatus.BLOCKED, CaseStatus.SKIPPED, CaseStatus.PASSED]
    groups: dict[str, list[ReportCase]] = {"functional": [], "nonfunctional": [], "security": [], "integration": []}
    for case in sorted(data.cases, key=lambda case: order.index(case.status)):
        groups[case.section if case.section in groups else "functional"].append(case)
    return groups
