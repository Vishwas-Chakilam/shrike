"""PDF text with the structure that a reader sees but plain extraction loses: headings, and tables about scope."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field

import pypdf

from shrike_requirements.scope import KNOWN_TITLE, STATUS, about_scope, in_title, out_title, title_like

BULLET = re.compile(r"^[-*+•▪◦‣–●○■□\uf0b7\x7f]\s")
TABLE_TITLE = re.compile(r"^(?:\w{1,20}\s)?(?:status|priority|scope|phase|release|moscow|decision)\??$", re.IGNORECASE)
MAX_ROWS = 2000


@dataclass
class Line:
    text: str
    size: float = 0.0  # 0 when the fonts are not known
    bold: bool = False
    y: float = 0.0
    pieces: list[tuple[float, str]] = field(default_factory=list)  # (horizontal position, text)

    def cells(self, columns: Sequence[float] = ()) -> list[tuple[float, str]]:
        """Pieces joined into cells. A piece starts a cell after a wide gap, or where a known column starts."""
        found: list[tuple[float, str]] = []
        end = 0.0
        for x, text in self.pieces:
            if found and x < end + self.size and not any(abs(x - column) < 2 for column in columns):
                found[-1] = (found[-1][0], found[-1][1] + text)
            else:
                found.append((x, text))
            end = x + len(text.strip()) * self.size * 0.5  # the width of ordinary text in most fonts
        return [(x, text.strip()) for x, text in found]


Page = list[Line]


def read_page(page: pypdf.PageObject) -> Page:
    """Lines with the smallest font used in them, which is what tells a heading from a sentence with a big word."""
    lines = [Line("")]

    def visit(text: str, cm: list[float], tm: list[float], font: dict[str, object] | None, size: float) -> None:
        scale = abs(size) * (abs(tm[3]) or abs(tm[1]) or 1) * (abs(cm[3]) or abs(cm[1]) or 1)
        bold = bool(re.search(r"bold|black|heavy", str((font or {}).get("/BaseFont", "")), re.IGNORECASE))
        x, y = tm[4] * cm[0] + tm[5] * cm[2] + cm[4], tm[4] * cm[1] + tm[5] * cm[3] + cm[5]
        for number, part in enumerate(text.split("\n")):
            if number:
                lines.append(Line(""))
            line = lines[-1]
            if part.strip():
                line.bold = bold and (line.bold or not line.text.strip())
                line.size = round(min(line.size or scale, scale), 1)
                line.y = line.y or y
                line.pieces.append((x, part))
            line.text += part

    text = page.extract_text(visitor_text=visit) or ""
    if "".join(text.split()) != "".join("".join(line.text for line in lines).split()):
        return [Line(line) for line in text.split("\n")]  # the fonts cannot be matched to the text
    return lines


def to_text(pages: list[Page]) -> str:
    """The text, with headings and tables about scope written as Markdown."""
    levels = _heading_levels(pages)
    out: list[str] = []
    table: Table | None = None
    for line in (line for page in pages for line in page):
        if table and table.add(line, id(line) in levels):
            continue
        if table:
            out += table.lines()
        table = Table.start(line)
        if table is None:
            level = levels.get(id(line))
            out.append(f"{'#' * level} {line.text.strip()}" if level else line.text)
    return "\n".join(out + (table.lines() if table else []))


def _heading_levels(pages: list[Page]) -> dict[int, int]:
    """Lines that stand out by their font, by identity."""
    fonts: Counter[tuple[float, bool]] = Counter()
    edges: Counter[str] = Counter()
    for page in pages:
        filled = [line for line in page if line.text.strip()]
        for line in filled:
            fonts[line.size, line.bold] += len(line.text)
        edges.update({_running(line.text) for line in (*filled[:2], *filled[-2:])})
    body, body_bold = max(fonts, key=lambda font: (fonts[font], font), default=(0.0, False))

    def rank(line: Line) -> float:
        """0 for ordinary text. Repeated page headers are not headings of the document."""
        if not body or not line.size or not title_like(line.text) or edges[_running(line.text)] > 2:
            return 0
        if line.size >= body * 1.08:
            return line.size
        return 0.1 if line.bold and not body_bold and line.size >= body * 0.95 else 0

    ranks = {id(line): size for page in pages for line in page if (size := rank(line))}
    order = {size: min(number, 6) for number, size in enumerate(sorted(set(ranks.values()), reverse=True), 1)}
    return {key: order[size] for key, size in ranks.items()}


def _running(text: str) -> str:
    return re.sub(r"[\d\s]+", " ", text).strip()


@dataclass
class Table:
    """Rows below a header with a column about scope or status. Which column a text is in decides what it means."""

    columns: list[float]
    rows: list[list[str]]
    raw: list[list[str]]  # the lines each row was made of
    last: int = 0         # column of the latest text
    y: float = 0.0

    @classmethod
    def start(cls, line: Line) -> Table | None:
        cells = line.cells()
        texts = [text for _, text in cells]
        if len(cells) < 2:
            return None
        if any(TABLE_TITLE.match(text) or in_title(text.rstrip("?")) or out_title(text.rstrip("?")) for text in texts):
            return cls([x for x, _ in cells], [texts], [[line.text]], len(cells))
        return None

    def add(self, line: Line, is_heading: bool) -> bool:
        """False when the line is no longer part of the table."""
        cells = line.cells(self.columns)
        if not cells:
            return not line.text.strip()
        x, first = cells[0]
        if len(self.rows) >= MAX_ROWS or x < self.columns[0] - 3:
            return False
        if len(cells) == 1 and self._column(x) == 0:
            crosses = len(first) * line.size * 0.42 > self.columns[1] - self.columns[0]
            titled = title_like(first) and (is_heading or KNOWN_TITLE.match(first) or in_title(first) or out_title(first)
                                            or re.match(r"\d{1,2}(?:\.\d{1,2}){0,3}[.)]?\s+[A-Z]", first))
            if crosses or titled:
                return False
        new_line = True
        for x, text in cells:
            column = self._column(x)
            # Text wrapped inside a cell goes on in lower case, or close below a line that filled the column.
            short = len(self.rows[-1][column]) * line.size * 0.5 < (self.columns[1] - self.columns[0]) * 0.5
            below = column == self.last and (short or abs(self.y - line.y) > line.size * 1.6)
            full = len(self.rows[-1][column]) > 5000
            if new_line and (full or (not text[:1].islower() and (column < self.last or below))):
                self.rows.append([""] * len(self.columns))
                self.raw.append([])
            if new_line:
                self.raw[-1].append(line.text)
            new_line = False
            row = self.rows[-1]
            row[column] = f"{row[column]}{' <br> ' if BULLET.match(text) and row[column] else ' '}{text}".strip()
            self.last, self.y = column, line.y
        return True

    def _column(self, x: float) -> int:
        return max((index for index, start in enumerate(self.columns) if start <= x + 3), default=0)

    def lines(self) -> list[str]:
        header, *rows = self.rows
        if not about_scope(self.rows):
            return [text for raw in self.raw for text in raw]
        titles = [text.rstrip("?") for text in header]
        by_column = any(in_title(text) or out_title(text) for text in titles)
        out = [_row(header if by_column else [""] * len(header))]
        for row, raw in zip(rows, self.raw[1:], strict=True):
            only_first = not any(row[1:]) and not out_title(titles[0])
            if (by_column and not only_first) or any(STATUS.match(cell[:200]) for cell in row[1:]):
                out.append(_row(row))
            else:  # an ordinary row, or text after the table: read it as if there were no table
                out += [*raw, _row([""] * len(header) if not by_column else header)]
        return [*out, ""]


def _row(cells: list[str]) -> str:
    return "| " + " | ".join(cell.replace("|", "/") for cell in cells) + " |"
