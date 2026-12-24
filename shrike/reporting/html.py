"""One self-contained HTML file: no scripts, no external requests, everything escaped."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup

from shrike.contracts import FindingKind, FindingStatus
from shrike.reporting.images import data_uri, link
from shrike.reporting.model import SEVERITIES, ReportData, case_groups
from shrike.reporting.text import duration, plain, short, when

FIELD = 4000  # characters shown per value; the JSON report keeps more


def _show(value: Any) -> Any:
    """Runs on every value the template prints, before autoescaping."""
    return short(value, FIELD) if isinstance(value, str) and not isinstance(value, Markup) else value


def to_html(data: ReportData, run_dir: Path, output: Path) -> str:
    environment = Environment(loader=PackageLoader("shrike.reporting", "."), autoescape=True, finalize=_show,
                              undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
    environment.filters["duration"] = duration
    environment.filters["when"] = when
    environment.filters["plain"] = plain
    environment.filters["label"] = lambda text: str(text).replace("_", " ")

    def image(shot: Any) -> Markup | None:
        try:
            return Markup(data_uri(run_dir, shot))  # base64 of a validated PNG
        except (OSError, ValueError):
            return None

    source = environment.loader.get_source(environment, "report.css.j2")[0]  # type: ignore[union-attr]
    style = source.replace("\r\n", "\n")  # browsers normalise line endings before checking the hash
    digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    policy = f"default-src 'none'; img-src data:; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    security, functional, nonfunctional = FindingKind.SECURITY, FindingKind.FUNCTIONAL, FindingKind.NONFUNCTIONAL
    return environment.get_template("report.html.j2").render(
        data=data, stats=data.statistics, style=Markup(style), policy=Markup(policy), severities=SEVERITIES,
        cases=case_groups(data), not_run=data.not_run(), image=image,
        verified=data.select(security, FindingStatus.VERIFIED),
        unverified=data.select(security, FindingStatus.UNVERIFIED),
        functional=data.select(functional), nonfunctional=data.select(nonfunctional),
        href=lambda artifact: link(run_dir, output, artifact))
