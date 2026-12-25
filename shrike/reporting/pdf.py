"""PDF report. All text goes through `_Text.markup`, which escapes it and handles missing glyphs."""

from __future__ import annotations

import io
from collections.abc import Iterable, Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFError, TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Flowable,
    Frame,
    Image,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

from shrike.contracts import Evidence, FindingKind, FindingStatus, Severity
from shrike.reporting.images import read_png
from shrike.reporting.model import SEVERITIES, Coverage, ReportCase, ReportData, ReportFinding, case_groups
from shrike.reporting.text import duration, plain, plural, short, when

FIELD = 1500    # characters per paragraph
CELL = 300      # a table cell must never be taller than a page
MAX_FINDINGS = 500
MAX_ROWS = 500
MAX_LINES = 50  # per paragraph
WIDTH = A4[0] - 36 * mm
SIDE = 18 * mm

INK, SOFT, LINE = colors.HexColor("#1b1f27"), colors.HexColor("#5a6272"), colors.HexColor("#d5d9e0")
PANEL, BAD, WARN = colors.HexColor("#f5f6f8"), colors.HexColor("#a3131c"), colors.HexColor("#7a4b00")
BADBG, WARNBG = colors.HexColor("#fdecec"), colors.HexColor("#fff4dc")

# System fonts only; nothing is bundled. The first pair found is the main font, the others fill in missing characters.
FONTS = (
    ("C:/Windows/Fonts/segoeui.ttf", "C:/Windows/Fonts/segoeuib.ttf"),
    ("C:/Windows/Fonts/arial.ttf", "C:/Windows/Fonts/arialbd.ttf"),
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf", "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
     "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"),
    ("/System/Library/Fonts/Supplemental/Arial.ttf", "/System/Library/Fonts/Supplemental/Arial Bold.ttf"),
    ("C:/Windows/Fonts/msyh.ttc", "C:/Windows/Fonts/msyhbd.ttc"),
    ("C:/Windows/Fonts/malgun.ttf", "C:/Windows/Fonts/malgunbd.ttf"),
    ("C:/Windows/Fonts/seguisym.ttf", "C:/Windows/Fonts/seguisym.ttf"),
    ("/System/Library/Fonts/Supplemental/Arial Unicode.ttf", "/System/Library/Fonts/Supplemental/Arial Unicode.ttf"),
)


@lru_cache(maxsize=1)
def system_fonts() -> tuple[tuple[str, str, frozenset[int]], ...]:
    """(regular, bold, characters covered) for each usable system font. Cached: loading takes a while."""
    found = []
    for number, (regular, bold) in enumerate(FONTS):
        names = (f"Shrike{number}", f"Shrike{number}Bold")
        try:
            faces = [TTFont(name, path) for name, path in zip(names, (regular, bold), strict=True)]
        except (TTFError, OSError, ValueError, KeyError):
            continue  # not installed, or not a TrueType font
        for face in faces:
            pdfmetrics.registerFont(face)
        covered = frozenset(faces[0].face.charToGlyph) & frozenset(faces[1].face.charToGlyph)
        found.append((*names, covered))
    return tuple(found)


class _Text:
    def __init__(self, fonts: Sequence[tuple[str, str, frozenset[int]]]) -> None:
        # Helvetica is built into every PDF reader but only has Western European characters.
        latin = frozenset(ord(bytes([code]).decode("cp1252", "ignore") or " ") for code in range(32, 256))
        self.fonts = list(fonts) or [("Helvetica", "Helvetica-Bold", latin)]
        self.regular, self.bold = self.fonts[0][:2]

    def markup(self, text: object, limit: int = FIELD, bold: bool = False) -> str:
        """Escaped Paragraph markup. A character no font has is shown as U+XXXX."""
        pieces: list[str] = []
        run: list[str] = []
        current = 0

        def flush() -> None:
            if run:
                body = escape("".join(run)).replace("\n", "<br/>").replace("\t", "    ")
                pieces.append(body if current == 0 else f'<font name="{self.fonts[current][bold]}">{body}</font>')
                run.clear()

        shown = short(str(text), limit)
        if shown.count("\n") > MAX_LINES:  # splitting a very long paragraph over many pages is slow
            shown = "\n".join([*shown.split("\n")[:MAX_LINES], "[more lines in the JSON report]"])
        for char in shown:
            code = ord(char)
            index = 0 if char in "\n\t" else next(
                (number for number, font in enumerate(self.fonts) if code in font[2]), None)
            if index is None:
                index, char = 0, f"[U+{code:04X}]"
            if index != current:
                flush()
                current = index
            run.append(char)
        flush()
        return "".join(pieces)


class _Document(BaseDocTemplate):
    """Adds bookmarks, contents entries and page numbers."""

    footer = ""
    font = "Helvetica"

    def afterFlowable(self, flowable: Flowable) -> None:
        entry = getattr(flowable, "shrike_heading", None)
        if entry:
            level, key, title = entry
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(title, key, level=level, closed=level > 0)
            if level == 0:
                self.notify("TOCEntry", (0, escape(title), self.page, key))

    def decorate(self, canvas: Any, _document: Any) -> None:
        canvas.saveState()
        canvas.setFont(self.font, 8)
        canvas.setFillColor(SOFT)
        canvas.drawString(SIDE, 10 * mm, self.footer)
        canvas.drawRightString(A4[0] - SIDE, 10 * mm, f"Page {canvas.getPageNumber()}")
        canvas.restoreState()


class _Builder:
    def __init__(self, data: ReportData, run_dir: Path, fonts: Sequence[tuple[str, str, frozenset[int]]]) -> None:
        self.data = data
        self.run_dir = run_dir
        self.text = _Text(fonts)
        self.story: list[Flowable] = []
        self.keys = 0
        base = ParagraphStyle("body", fontName=self.text.regular, fontSize=9.5, leading=13.5, textColor=INK,
                              spaceAfter=5)
        self.body = base
        self.cell = ParagraphStyle("cell", base, fontSize=8, leading=10.5, spaceAfter=0)
        self.head = ParagraphStyle("head", self.cell, fontName=self.text.bold)
        self.soft = ParagraphStyle("soft", base, fontSize=8.5, leading=12, textColor=SOFT)
        self.item = ParagraphStyle("item", base, leftIndent=12, bulletIndent=2, spaceAfter=2)
        self.code = ParagraphStyle("code", base, fontSize=8, leading=10.5, backColor=PANEL, borderPadding=4)
        self.alert = ParagraphStyle("alert", base, textColor=BAD, backColor=BADBG, borderColor=BAD, borderWidth=0.7,
                                    borderPadding=6, spaceBefore=8, spaceAfter=10)
        self.caution = ParagraphStyle("caution", self.alert, textColor=WARN, backColor=WARNBG, borderColor=WARN)
        self.headings = [
            ParagraphStyle("h1", base, fontName=self.text.bold, fontSize=15, leading=19, spaceBefore=16, spaceAfter=7,
                           keepWithNext=1),
            ParagraphStyle("h2", base, fontName=self.text.bold, fontSize=11.5, leading=15, spaceBefore=9,
                           spaceAfter=4, keepWithNext=1),
            ParagraphStyle("h3", base, fontName=self.text.bold, fontSize=10, leading=13.5, spaceBefore=9,
                           spaceAfter=2, keepWithNext=1)]

    # --- building blocks -----------------------------------------------------------------------

    def heading(self, title: str, level: int = 0) -> None:
        self.keys += 1
        if level == 0:
            self.story.append(CondPageBreak(45 * mm))
        title = " ".join(title.split())
        paragraph = Paragraph(self.text.markup(title, 200, bold=True), self.headings[level])
        paragraph.shrike_heading = (level, f"h{self.keys}", short(title, 120))
        self.story.append(paragraph)

    def write(self, text: object, style: ParagraphStyle | None = None) -> None:
        self.story.append(Paragraph(self.text.markup(text), style or self.body))

    def field(self, name: str, value: object) -> None:
        if value not in (None, "", []):
            shown = ", ".join(value) if isinstance(value, list) else value
            label = f'<font name="{self.text.bold}">{self.text.markup(name, 100, bold=True)}:</font> '
            self.story.append(Paragraph(label + self.text.markup(shown), ParagraphStyle("field", self.body,
                                                                                      spaceAfter=1.5)))

    def bullets(self, lines: Sequence[str], empty: str = "None recorded.") -> None:
        for line in lines[:MAX_ROWS]:
            self.story.append(Paragraph(self.text.markup(line), self.item, bulletText="\u2022"))
        self.more(len(lines), MAX_ROWS, "line")
        if not lines:
            self.write(empty)

    def more(self, total: int, shown: int, noun: str) -> None:
        if total > shown:
            self.write(f"{plural(total - shown, 'more ' + noun)} not shown here. The JSON and HTML reports have all "
                       "of them.", self.soft)

    def table(self, head: Sequence[str], rows: Sequence[Sequence[object]], widths: Sequence[float]) -> None:
        scale = WIDTH / sum(widths)
        cells = [[Paragraph(self.text.markup(name, CELL, bold=True), self.head) for name in head]]
        # Line breaks are dropped because a cell full of them would be taller than the page.
        cells += [[Paragraph(self.text.markup("" if value is None else " ".join(str(value).split()), CELL), self.cell)
                   for value in row] for row in rows[:MAX_ROWS]]
        table = Table(cells, colWidths=[width * scale for width in widths], repeatRows=1, spaceBefore=4, spaceAfter=8,
                      splitInRow=1)
        table.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"), ("BACKGROUND", (0, 0), (-1, 0), PANEL),
            ("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE), ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
        self.story.append(table)
        self.more(len(rows), MAX_ROWS, "row")

    def fitted(self, head: Sequence[str], rows: Sequence[Sequence[str]]) -> None:
        """A table whose column widths follow its content."""
        widths = []
        for name, *cells in zip(head, *rows[:MAX_ROWS], strict=True):
            word = max(len(part) for text in (name, *cells) for part in (text.split() or [""]))
            average = sum(min(len(text), CELL) for text in cells) / max(len(cells), 1)
            widths.append(max(min(word, 18), min(average, 70)) + 5)  # 5: room for the padding
        self.table(head, rows, widths)

    def coverage(self, steps: Iterable[Coverage]) -> None:
        self.table(("Step", "Status", "Result or reason"),
                   [(step.title, step.status.replace("_", " ").upper() if not step.ran else step.status,
                     step.reason or step.summary) for step in steps], (30, 14, 56))

    # --- findings and tests --------------------------------------------------------------------

    def proof(self, items: Sequence[Evidence]) -> str:
        return "; ".join(f"{item.kind.replace('_', ' ')}: {item.summary}"
                         + (f" ({item.artifact})" if item.artifact else "") for item in items)

    def finding(self, item: ReportFinding) -> None:
        self.heading(f"{item.finding_id}: {item.title}", 2)
        rating = f"Priority {item.priority}" if item.priority else f"Severity {item.severity.value}"
        if item.cvss is not None:
            rating += f", CVSS {item.cvss}"
        color = BAD if item.severity.rank >= Severity.HIGH.rank else WARN if item.severity is Severity.MEDIUM else SOFT
        self.write(f"{rating}. {item.status.value.capitalize()}. {item.category}, {item.confidence.value} confidence.",
                   ParagraphStyle("rating", self.body, textColor=color, fontName=self.text.bold, spaceAfter=2))
        self.field("Location", f"{item.file}:{item.line}" if item.file and item.line else item.file)
        self.field("URL", item.url)
        if item.package:
            fixed = f", fixed in {item.fixed_version}" if item.fixed_version else ""
            self.field("Package", f"{item.package} {item.package_version or ''}{fixed}")
        self.field("Advisory", item.advisory)
        self.field("Weakness", [*item.cwe, *item.owasp])
        self.field("Impact", item.impact)
        self.field("Recommendation", item.recommendation)
        self.field("Status reason", item.status_reason)
        self.field("Reported by", f"{item.scanner}, rule {item.rule_id}" if item.rule_id else item.scanner)
        missing = "None was recorded" if self.data.evidence_included else "Left out by configuration"
        self.field("Evidence", self.proof(item.evidence) or missing)

    def findings(self, items: Sequence[ReportFinding]) -> None:
        for item in items[:MAX_FINDINGS]:  # sorted by severity, so the worst are always shown
            self.finding(item)
        self.more(len(items), MAX_FINDINGS, "finding")

    def tests(self, cases: Sequence[ReportCase], noun: str) -> None:
        if cases:
            self.table(("Result", "Test", "Type", "Detail"),
                       [(case.status.value if case.status.value == "passed" else case.status.value.upper(),
                         f"{case.case_id}: {case.title}", case.category, case.detail or self.proof(case.evidence))
                        for case in cases], (13, 38, 14, 35))
        else:
            self.write(f"No {noun} test produced a result. This is not a pass.")

    def defects(self, kind: FindingKind) -> None:
        if items := self.data.select(kind):
            self.heading("Defects", 1)
            self.write("Defects have a priority. They are not security vulnerabilities and have no CVSS score.")
            self.findings(items)

    # --- sections ------------------------------------------------------------------------------

    def cover(self) -> None:
        data = self.data
        title = ParagraphStyle("title", self.body, fontName=self.text.bold, fontSize=21, leading=26, spaceAfter=4)
        self.story.append(Paragraph(self.text.markup(f"Assessment of {data.project}", 200, bold=True), title))
        self.write(f"Shrike {data.shrike_version}, scan {data.scan_id}, {data.mode} mode, written {when(data.generated_at)}",
                   self.soft)
        for text, reasons, style in (
            ("This assessment is incomplete. None of these areas passed:", data.incomplete_reasons, self.alert),
            ("Not checked. These steps in scope did not run. That is not a pass:",
             data.not_checked, self.caution)):
            if reasons:
                self.write(text, style)
                self.bullets([short(reason, CELL) for reason in reasons[:12]])
            if len(reasons) > 12:
                self.write(f"{len(reasons) - 12} more are listed in section 15.", self.soft)
        if data.limited:
            self.write("This scan was limited on purpose, so it does not describe the whole project:", self.caution)
            self.bullets([short(line, CELL) for line in data.limited])
        elif data.complete and not data.not_checked:
            self.write("Every step in scope ran." + (" Steps outside the scope are listed in section 15."
                                                     if data.not_run() else ""))

    def summary(self) -> None:
        for line in self.data.executive_summary:
            self.write(line)
        self.table(("Security findings", *(level.capitalize() for level in SEVERITIES)),
                   [(name.capitalize(), *(counts[level] for level in SEVERITIES))
                    for name, counts in self.data.severity_counts.items()], (30, 14, 14, 14, 14, 14))
        self.story.append(PageBreak())
        self.write("Contents", ParagraphStyle("contents", self.headings[0], keepWithNext=0))
        contents = TableOfContents(dotsMinLevel=0)
        contents.levelStyles = [ParagraphStyle("toc", self.body, spaceAfter=3)]
        self.story += [contents, PageBreak()]

    def scope(self) -> None:
        self.field("Project", self.data.project)
        self.field("Location", self.data.target)
        self.field("Scan created", when(self.data.created))
        self.bullets(self.data.scope)

    def architecture(self) -> None:
        found = self.data.architecture
        if found is None:
            self.write("Repository discovery produced no result, so the architecture is unknown.")
            return
        app = found.manifest
        self.field("Files", found.files_total)
        self.field("Application types", app.app_types)
        self.field("Languages", [f"{name} ({count})" for name, count in app.languages.items()])
        self.field("Package managers", app.package_managers)
        self.field("Dependencies", ", ".join([str(found.dependencies_total), *(
            f"{name} {count}" for name, count in found.dependencies_by_ecosystem.items())]))
        self.field("Container files", [*app.dockerfiles, *app.compose_files])
        for title, items in (("Frameworks", app.frameworks), ("Entry points", app.entry_points),
                             ("Authentication", app.auth), ("Data stores", app.data_stores),
                             ("Integrations", app.integrations), ("Sensitive data", app.sensitive_data)):
            if items:
                self.heading(title, 1)
                self.table(("Name", "Location", "Detail"), [
                    (item.name, f"{item.file}:{item.line}" if item.file and item.line else item.file, item.detail)
                    for item in items], (30, 35, 35))
        if app.endpoints:
            self.heading("Endpoints", 1)
            self.table(("Method", "Path", "Source", "Authentication hint"), [
                (item.method, item.path, f"{item.file}:{item.line}" if item.line else item.file,
                 item.auth_hint or "None found") for item in app.endpoints], (10, 35, 35, 20))
        if app.architecture_mermaid:
            self.heading("Diagram source (Mermaid)", 1)
            # Paragraphs collapse spaces, and the indentation matters here.
            self.write(app.architecture_mermaid.replace("  ", "\u00a0\u00a0"), self.code)

    def threat_model(self) -> None:
        model = self.data.threat_model
        if model is None:
            self.write("No threat model was produced. See section 15 for the reason.")
            return
        for title, items in (("Assets", model.assets), ("Trust boundaries", model.trust_boundaries),
                             ("Data flows", model.data_flows)):
            self.heading(title, 1)
            self.bullets(items, "None identified.")
        self.heading("Threats", 1)
        self.write("These are risks to consider, not confirmed vulnerabilities.")
        if model.threats:
            self.table(("Threat", "STRIDE", "Asset", "Mitigations", "Source"), [
                (f"{item.threat_id}: {item.title}. {item.description}", item.stride, item.asset,
                 "; ".join(item.mitigations), item.source) for item in model.threats], (36, 14, 14, 28, 8))

    def posture(self) -> None:
        self.write("This is a summary of recorded results. Shrike does not calculate an overall score.")
        self.bullets(self.data.posture, "No security check has a recorded result.")
        self.coverage(step for step in self.data.coverage if step.section == "security")
        if cases := case_groups(self.data)["security"]:
            self.tests(cases, "security")

    def vulnerabilities(self) -> None:
        for status, empty in ((FindingStatus.VERIFIED, "No security finding has been verified."),
                              (FindingStatus.UNVERIFIED, "There are no unverified security findings.")):
            items = self.data.select(FindingKind.SECURITY, status)
            self.heading(f"{status.value.capitalize()} ({len(items)})", 1)
            if items and status is FindingStatus.UNVERIFIED:
                self.write("A tool reported these and nothing has confirmed them yet.")
            if not items:
                self.write(empty)
            self.findings(items)
        rejected = self.data.false_positives
        self.heading(f"False positives ({len(rejected)})", 1)
        self.write("These were reported and then rejected. They are not counted anywhere else in this report."
                   if rejected else "None.")
        if rejected:
            self.table(("Finding", "Location", "Why it was rejected"), [
                (f"{item.finding_id}: {item.title}", item.file or item.url,
                 item.status_reason or "No reason was recorded") for item in rejected], (40, 25, 35))

    def functional(self) -> None:
        self.tests(case_groups(self.data)["functional"], "functional")
        self.coverage(step for step in self.data.coverage if step.section in {"functional", "ui"})
        self.defects(FindingKind.FUNCTIONAL)

    def nonfunctional(self) -> None:
        self.tests(case_groups(self.data)["nonfunctional"], "nonfunctional")
        steps = [step for step in self.data.coverage if step.section == "nonfunctional"]
        self.coverage(steps)
        for step in steps:
            for name, value in step.metrics.items():
                self.field(name.replace("_", " "), plain(value))
        self.defects(FindingKind.NONFUNCTIONAL)

    def traceability(self) -> None:
        if rows := self.data.traceability:
            self.table(("Requirement", "Origin", "Result", "Tests", "Note"), [
                (f"{row.requirement_id}: {row.text}", row.origin,
                 row.result if row.result == "passed" else row.result.replace("_", " ").upper(),
                 ", ".join(row.case_ids) or "None", row.note) for row in rows], (40, 11, 13, 16, 20))
        else:
            self.write(self.data.traceability_note)

    def screenshots(self) -> None:
        for shot in self.data.screenshots:
            try:
                raw = read_png(self.run_dir, shot.artifact)[0]
            except (OSError, ValueError):
                self.write(f"{shot.artifact} could not be read.")
                continue
            scale = min(WIDTH / shot.width, 150 * mm / shot.height, 1)
            self.story.append(Image(io.BytesIO(raw), max(shot.width * scale, 1), max(shot.height * scale, 1),
                                    hAlign="LEFT"))
            self.write(f"{shot.source}: {shot.caption} ({shot.artifact})", self.soft)
        if not self.data.screenshots:
            self.write("There are no screenshots.")
        self.write("Text evidence is listed with the finding or test it supports.")
        if cases := case_groups(self.data)["integration"]:
            self.heading("Configured MCP tools", 1)
            self.write("Passed means only that the tool answered. Shrike keeps the answer as evidence and does not "
                       "interpret it.")
            self.tests(cases, "MCP")

    def dependencies(self) -> None:
        if self.data.dependencies:
            self.table(("Package", "Severity", "Advisories", "Fixed in", "Found in", "Findings"), [
                (f"{row.package} {row.version}", row.severity.value, ", ".join(row.advisories),
                 ", ".join(row.fixed_versions) or "No fix recorded", ", ".join(row.files), ", ".join(row.finding_ids))
                for row in self.data.dependencies], (20, 11, 24, 13, 17, 15))
        else:
            self.write("No vulnerable dependency was recorded. The table shows whether the dependency checks ran.")
        self.coverage(step for step in self.data.coverage if step.name.startswith("sca."))

    def remediation(self) -> None:
        if not self.data.remediation:
            self.write("There are no findings to fix. Read section 15 before drawing a conclusion from that.")
            return
        self.table(("Severity", "Recommendation", "Findings", "Verified"), [
            (row.severity.value, row.recommendation, ", ".join(row.finding_ids),
             f"{row.verified} of {len(row.finding_ids)}") for row in self.data.remediation], (12, 54, 22, 12))

    def not_run(self) -> None:
        steps = self.data.not_run()
        self.write("None of these steps passed. They did not run to completion." if steps else "Every step ran.")
        if steps:
            self.coverage(steps)
        self.heading("All steps", 1)
        self.coverage(self.data.coverage)

    def statistics(self) -> None:
        stats = self.data.statistics
        self.field("Elapsed time", duration(stats.elapsed_s))
        self.field("Step retries", stats.retries)
        self.field("LLM calls", stats.llm_calls)
        self.field("LLM tokens", stats.llm_tokens)
        self.field("LLM cost", stats.llm_cost)
        if stats.skills:
            self.field("Skills given to the model", ", ".join(stats.skills))
        if stats.agents:
            self.heading("Agents", 1)
            self.write("Last attempt of each step. Steps can overlap.", self.soft)
            self.table(("Agent", "Steps", "Time", "Retries"), [
                (row.agent, row.steps, duration(row.seconds), row.retries) for row in stats.agents], (40, 20, 20, 20))
        if stats.tools:
            self.heading("Tools", 1)
            self.write("A nonzero exit is not always a failure.", self.soft)
            self.table(("Tool", "Agent", "Runs", "Time", "Nonzero exits", "Timeouts", "Output limit", "Cancelled"), [
                (row.tool, row.agent, row.runs, duration(row.seconds), row.nonzero_exits, row.timeouts, row.truncated,
                 row.cancelled) for row in stats.tools], (17, 18, 8, 13, 12, 11, 10, 11))
        if stats.llm:
            self.heading("Language model use", 1)
            self.table(("Agent", "Model", "Calls", "Failed", "Input tokens", "Output tokens", "Cost"), [
                (row.agent, row.model, row.calls, row.failed, row.input_tokens, row.output_tokens,
                 "unknown" if row.cost_usd is None else f"${row.cost_usd:.4f}") for row in stats.llm],
                (17, 25, 9, 9, 13, 14, 13))
        self.heading("Approvals", 1)
        if stats.approvals:
            self.table(("Action", "Answer", "Request", "Answered"), [
                (row.action.replace("_", " "), row.status, f"{row.summary} {row.note}".strip(),
                 when(row.answered) if row.answered else "Not answered") for row in stats.approvals], (18, 12, 50, 20))
        else:
            self.write("No approval was requested.")
        self.heading("Refused requests", 1)
        if stats.denials:
            self.table(("Time", "Agent", "Request", "Refused by", "Reason"), [
                (when(row.at), row.agent, row.what.replace("_", " "), "The user" if row.by_user else "Policy", row.reason)
                for row in stats.denials], (19, 15, 16, 12, 38))
        else:
            self.write("The gateway refused no request.")

    def additional(self) -> None:
        for section in self.data.sections:
            self.story.append(CondPageBreak(45 * mm))  # room for the start of the table
            self.heading(section.title, 1)
            if section.introduction:
                self.write(section.introduction)
            if section.rows:
                self.fitted(section.columns, section.rows)
            else:
                self.write("This table is empty.")
            if section.note:
                self.write(section.note, self.soft)

    def build(self) -> bytes:
        self.cover()
        extra = [("Additional results", self.additional)] if self.data.sections else []
        for number, (title, section) in enumerate((
            ("Executive summary", self.summary), ("Assessment scope", self.scope),
            ("Application architecture", self.architecture),
            ("Assessment methodology", lambda: self.bullets(self.data.methodology)),
            ("Threat model", self.threat_model), ("Security posture", self.posture),
            ("Vulnerability findings", self.vulnerabilities), ("Functional test results", self.functional),
            ("Nonfunctional test results", self.nonfunctional),
            ("Business requirements traceability", self.traceability),
            ("Screenshots and supporting evidence", self.screenshots),
            ("Dependency vulnerability inventory", self.dependencies),
            ("Remediation recommendations", self.remediation),
            ("Assessment limitations", lambda: self.bullets(self.data.limitations)),
            ("Blocked and skipped tests", self.not_run),
            ("Execution statistics and LLM expenditure", self.statistics), *extra), 1):
            self.heading(f"{number}. {title}")
            section()
        self.story.append(Spacer(1, 1))
        stream = io.BytesIO()
        document = _Document(stream, pagesize=A4, title=short(f"Shrike assessment: {self.data.project}", 200),
                             author="Shrike", lang="en")
        document.footer = f"Shrike scan {self.data.scan_id}" + ("" if self.data.complete else ", INCOMPLETE")
        document.font = self.text.regular
        frame = Frame(SIDE, 18 * mm, WIDTH, A4[1] - 34 * mm, leftPadding=0, rightPadding=0, topPadding=0,
                      bottomPadding=0)
        document.addPageTemplates(PageTemplate(id="page", frames=[frame], onPage=document.decorate))
        document.multiBuild(self.story)
        return stream.getvalue()


def to_pdf(data: ReportData, run_dir: Path) -> bytes:
    return _Builder(data, run_dir, system_fonts()).build()
