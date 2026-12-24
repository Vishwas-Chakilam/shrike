"""OWASP ZAP baseline: a time-limited spider plus passive rules. It sends no attacks."""

from __future__ import annotations

import html
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from shrike import target as p
from shrike import toolspecs
from shrike.context import StepContext
from shrike.contracts import Confidence, Finding, Severity, StepResult, StepStatus, fingerprint_of
from shrike.paths import discard
from shrike.redaction import redact
from shrike.sandbox import Sandbox, tail
from shrike.sidecar.probe import UNSAFE_LINK

SIDECAR = Path(__file__).resolve().parent / "sidecar"
NAME = "dast.zap"
IMAGE = toolspecs.ZAP_IMAGE
RISK = {"0": Severity.INFO, "1": Severity.LOW, "2": Severity.MEDIUM, "3": Severity.HIGH}
CONFIDENCE = {"1": Confidence.LOW, "2": Confidence.MEDIUM, "3": Confidence.HIGH, "4": Confidence.HIGH}
FALSE_POSITIVE = "0"
ZAP_OPTIONS = "-silent -config spider.postform=false -config spider.processform=false"
SPIDER_MINUTES, PASSIVE_MINUTES = 2, 10


def run(ctx: StepContext) -> StepResult:
    target = p.find_target(ctx)
    if isinstance(target, StepResult):
        return target
    sandbox = Sandbox(ctx.gateway, "security")
    if blocked := p.tool_image(ctx, sandbox, IMAGE):
        return blocked
    folder = p.output_dir(ctx, "dast-zap")
    (folder / "exclude.txt").write_text(UNSAFE_LINK, encoding="utf-8")
    # ZAP can use the name the user knows, so the application sees the right Host. Java never looks up an address that
    # is already a number, so those are reached under the sidecar's name.
    numeric = urlsplit(target.shown_url).hostname != urlsplit(target.base_url).hostname and not re.search(
        "[a-z]", urlsplit(target.shown_url).hostname or "")
    base = target.base_url if numeric else target.shown_url
    url = target.start_url if numeric else target.user_url
    outcome = sandbox.run(
        "dast-zap", IMAGE,
        # -silent stops ZAP from fetching add-ons, so results depend only on the image. Its spider would otherwise
        # submit every form it finds, including ones that delete things. The automation framework ignores those
        # settings, hence --autooff.
        ["zap-baseline.py", "-t", url, "-J", "report.json", "-m", str(SPIDER_MINUTES), "-T",
         str(PASSIVE_MINUTES), "--autooff", "--hook", "/shrike/zap_hook.py", "-z", ZAP_OPTIONS],
        "OWASP ZAP baseline scan: follows every link and applies passive rules",
        mounts=[(SIDECAR / "zap_hook.py", "/shrike/zap_hook.py", True), (folder, "/zap/wrk", False)],
        # Java then knows no other host than the target, wherever a page or a redirect points.
        env={"SHRIKE_VIA": target.via, "JAVA_TOOL_OPTIONS": "-Djdk.net.hosts.file=/zap/wrk/hosts"},
        memory="3g", timeout_s=60 * (SPIDER_MINUTES + PASSIVE_MINUTES + 8), **target.placement)
    if outcome.timed_out:
        return StepResult(status=StepStatus.ERROR, summary="ZAP timed out", reason="No result within 20 minutes")
    # ZAP exits with 1 or 2 when it has findings, so only the report says whether it worked.
    report = folder / "report.json"
    log = redact(tail(outcome.stdout_path, 1500) + tail(outcome.stderr_path, 1500)).strip()
    if moved := re.search(r"SHRIKE-REDIRECT (.+)", log):
        return StepResult(status=StepStatus.BLOCKED, summary="ZAP was not run",
                          reason=f"{target.shown_url} redirects to {moved[1].strip()}, which was not approved")
    if not os.path.lexists(report):
        return StepResult(status=StepStatus.ERROR, summary="ZAP produced no report",
                          reason=f"exit {outcome.exit_code}: {log[-800:]}")
    try:
        text = redact(p.read_output(report).decode("utf-8"))
        sites = json.loads(text)["site"]
        sites = sites if isinstance(sites, list) else [sites]
        excluded = json.loads(p.read_output(folder / "excluded.json"))
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return StepResult(status=StepStatus.ERROR, summary="ZAP's report is not readable",
                          reason=f"exit {outcome.exit_code}: report.json could not be parsed")
    finally:
        discard(folder)  # the raw report may quote secrets
    if not sites or outcome.exit_code not in {0, 1, 2}:
        return StepResult(status=StepStatus.ERROR, summary="ZAP could not scan the application",
                          reason=f"exit {outcome.exit_code}: {log[-800:]}")
    saved = ctx.evidence("scanner_output", "ZAP baseline report", "dast-zap.json", text)
    origin = urlsplit(base).netloc
    sites = [site for site in sites
             if urlsplit(p.without_default_port(str(site.get("@name")))).netloc.lower() == origin.lower()]
    if not sites:
        return StepResult(status=StepStatus.ERROR, summary="ZAP did not reach the application",
                          reason=f"The report has no results for {target.shown_url}")
    findings = [_finding(ctx, alert, target, base) for site in sites
                for alert in site.get("alerts") or [] if str(alert.get("confidence")) != FALSE_POSITIVE]
    gaps = [f"ZAP ran passive rules only and crawled for at most {SPIDER_MINUTES} minutes",
            "ZAP did not sign in or submit forms, and used the rules bundled with its image"]
    if excluded:
        paths = sorted({redact(str(item)) for item in excluded})
        gaps.append(f"Not requested because the address suggests a change or a logout: {', '.join(paths[:20])}")
    if numeric:
        gaps.append(f"ZAP opened the application as {urlsplit(base).netloc}, which may change its behaviour")
    return StepResult(
        status=StepStatus.FAILED if any(item.severity is not Severity.INFO for item in findings)
        else StepStatus.PASSED, findings=findings, artifacts=[str(saved.artifact)],
        summary=f"ZAP baseline reported {len(findings)} kinds of alert on {target.shown_url}",
        coverage_gaps=gaps,
        metrics={"alerts": len(findings), "exit_code": outcome.exit_code})


def _plain(text: Any) -> str:
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", str(text or ""))).split())


def _finding(ctx: StepContext, alert: dict[str, Any], target: p.Target, base: str) -> Finding:
    rule = str(alert.get("alertRef") or alert.get("pluginid"))
    instances = alert.get("instances") or []
    urls = [p.without_default_port(str(item.get("uri", ""))).replace(base, target.shown_url, 1) for item in instances]
    lines = [f"{item.get('method')} {url} {item.get('param', '')}\n    {str(item.get('evidence', ''))[:300]}"
             for item, url in zip(instances[:20], urls, strict=False)]
    cwe = str(alert.get("cweid", ""))
    title = _plain(alert.get("name") or alert.get("alert"))
    return Finding(
        fingerprint=fingerprint_of(NAME, rule), category="DAST", title=title, scanner="zap", rule_id=rule,
        severity=RISK.get(str(alert.get("riskcode")), Severity.INFO),
        confidence=CONFIDENCE.get(str(alert.get("confidence")), Confidence.LOW), url=urls[0] if urls else None,
        cwe=[f"CWE-{cwe}"] if cwe.isdigit() and int(cwe) > 0 else [], owasp=[],
        status_reason="Reported by a ZAP passive rule", impact=_plain(alert.get("desc"))[:1500],
        recommendation=_plain(alert.get("solution"))[:1500],
        evidence=[ctx.evidence("scanner_output", f"{title}: {alert.get('count', len(instances))} instance(s)",
                               f"dast-zap-{p.slug(rule)}.txt", "\n".join(lines))])
