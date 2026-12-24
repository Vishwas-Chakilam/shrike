"""Which parts of a requirements document say what will NOT be built, so that they do not become requirements.

Sections are recognized in Markdown, underlined, numbered, bold and plain titles, because text taken from a PDF has
no other marks. When it is unclear where an excluded section ends, it goes on: the caller reports what was left out.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

STRONG = (r"(?:out[-\s]{1,3}of[-\s]{1,3}scope|not[-\s]in[-\s](?:the\s)?scope|outside(?:\sof)?(?:\sthe)?(?:\s\w{1,20})?\sscope|"
          r"non[-\s]?goals?|non[-\s]?objectives?|not\s(?:a\s)?goals?|won['’]?t[-\s](?:have|do))\b")
PHRASE = rf"(?:{STRONG}|exclusions?\b|future\s(?:work|scope|enhancements?)\b)"
LEAD = (r"(?:(?:the|and|explicitly|items?|features?|functionality|requirements?|project|product|scope|things|currently|"
        r"what(?:['’]?s|\sis)|[-–—:/&(])\s{0,5}){0,6}")
TAIL = r"(?:\s{0,3}(?:[:(/&)–—-]|(?:for|in|of|items?|features?|functionality|requirements?|and|from|at)\b).{0,80})?"
OUT_TITLE = re.compile(rf"^{LEAD}{PHRASE}{TAIL}$", re.IGNORECASE)
IN_TITLE = re.compile(rf"^{LEAD}in[-\s]scope\b{TAIL}$", re.IGNORECASE)
OUT = re.compile(rf"\b{STRONG}", re.IGNORECASE)
IN = re.compile(r"(?<!not[-\s])\bin[-\s]scope\b|(?<!non[-\s])(?<!non)(?<!not\s)(?<!not\sa\s)\bgoals?\s{0,3}(?:and|&|/|,|vs)",
                re.IGNORECASE)
INLINE = re.compile(rf"{PHRASE}[^:]{{0,60}}:\s{{0,5}}[^\s:]", re.IGNORECASE)  # "Out of scope: chat" is itself the statement
NOT_INCLUDED = re.compile(r"\b(?:not|never)\s(?:be\s)?(?:includ\w{0,5}|cover\w{0,5}|part\sof|deliver\w{0,5}|support\w{0,5})\b",
                          re.IGNORECASE)
BINDING = re.compile(r"\b(?:shall|must)\b", re.IGNORECASE)
MODAL = re.compile(r"\b(?:shall|must|should|can(?:not)?|may not|(?:system|application|app|users?|admins?|service|api|"
                   r"administrators?|customers?)\s+will)\b", re.IGNORECASE)
OWN_ID = re.compile(r"^\s*[A-Z]{1,10}[-_ ]?\d{1,5}(?:\.\d+)*\s*[:.)-]")
MARKED = re.compile(rf"^\W{{0,5}}{STRONG}\s{{0,3}}[:–—-]|[(\[]\s?(?:\w{{1,12}}\s){{0,2}}{STRONG}[^)\]]{{0,60}}[)\]]|"
                    rf"[-–—:]\s?{STRONG}\W{{0,3}}$", re.IGNORECASE)
SAYS = re.compile(rf"\b(?:is|are|be|remains?|considered|deemed|as)\s(?:\w{{1,12}}\s){{0,2}}{STRONG}", re.IGNORECASE)
# The status column of a table whose layout was lost: "Users can chat   Out of scope".
TRAILING = re.compile(rf"\s(?i:{STRONG})\W{{0,3}}$")
KNOWN_TITLE = re.compile(
    r"^(?:(?:[\w/&-]{1,20}\s){0,4}requirements?|scope|user stories|use cases|acceptance criteria|(?:\w{1,12}\s)?features|"
    r"assumptions(?:\s.{1,40})?|constraints|dependencies|risks(?:\s.{1,40})?|glossary|references|appendix(?:\s.{1,40})?|"
    r"goals|objectives|milestones|timeline|success criteria|deliverables):?$", re.IGNORECASE)
STATUS = re.compile(rf"^\W{{0,5}}(?:\w{{1,12}}\s)?(?:{PHRASE}|excluded|won['’]?t|deferred)(?:\s(?:for|in)\s.{{1,40}})?\W{{0,5}}$",
                    re.IGNORECASE)
YES = re.compile(r"^\W{0,3}(?:yes|y|x|true|[✓✔☑✅])\W{0,3}$", re.IGNORECASE)
NO = re.compile(r"^\W{0,3}(?:no|n|false|[✗✘❌×])?\W{0,3}$", re.IGNORECASE)
NUMBER = re.compile(r"^\s*\(?(\d{1,3}(?:\.\d{1,3}){0,4})[.)]?\s+(?=\S)")
MARKDOWN = re.compile(r"^\s{0,3}(#{1,6})\s+(.*)$")
HTML = re.compile(r"^\s{0,20}<h([1-6])\b[^>]{0,200}>(.{0,500}?)</h[1-6]>", re.IGNORECASE)
UNDERLINE = re.compile(r"^\s{0,3}(={3,200}|-{3,200}|~{3,200}|\^{3,200})$")
BOLD = re.compile(r"^(\*\*|__)[^*_].{0,200}\1:?$")
TITLE_LEVEL, LABEL_LEVEL = 7, 9  # below the six levels of real headings


def plain(text: str) -> str:
    """Without Markdown emphasis."""
    return re.sub(r"\*{1,3}|_{2,3}|`", "", text).strip()


def title_like(text: str) -> bool:
    text = plain(text)
    return (0 < len(text) <= 100 and len(text.split()) <= 12 and not text.endswith((".", ";", ","))
            and not MODAL.search(text) and not OWN_ID.match(text))


def out_title(text: str) -> bool:
    text = plain(text)[:200]
    return bool(OUT_TITLE.match(text)) and not IN.search(text) and not INLINE.search(text)


def in_title(text: str) -> bool:
    text = plain(text)[:200]
    return bool(IN_TITLE.match(text)) and not OUT.search(text) and not re.search(r":\s*\S", text)


def label(text: str) -> bool:
    """A line that introduces a list of exclusions: "The following are out of scope:"."""
    text = plain(text)
    return (text.endswith(":") and len(text) <= 200 and not BINDING.search(text) and not IN.search(text)
            and bool(OUT.search(text) or NOT_INCLUDED.search(text)))


def excludes_itself(statement: str) -> bool:
    """A single statement that says it is out of scope. "Must reject tokens that are out of scope" is not one."""
    text = plain(statement)
    end = text[-200:]
    trailing = TRAILING.search(end)
    if trailing and (end[trailing.start() + 1].isupper() or not BINDING.search(text)):
        return True
    return bool(MARKED.search(text)) or (bool(SAYS.search(text)) and not MODAL.search(text))


def heading(line: str, following: str) -> tuple[int, str, bool] | None:
    """Level and text of a real heading, and whether the next line is its underline."""
    if match := MARKDOWN.match(line):
        return len(match.group(1)), match.group(2).strip().rstrip("#").strip(), False
    if match := HTML.match(line):
        return int(match.group(1)), match.group(2).strip(), False
    text = line.strip()
    if (under := UNDERLINE.match(following)) and len(text) <= 100 and text[:1].isalnum() and text[-1] not in ".;,|":
        return {"=": 1, "-": 2}.get(under.group(1)[0], 3), text, True
    return None


@dataclass
class Section:
    level: int
    excluded: bool = True
    number: tuple[int, ...] = ()  # of the heading, or of the numbered heading above it
    own_number: bool = False
    indent: int = -1              # of the list item that opened it
    bullet: str = ""
    filled: bool = False
    last: int = 0                 # number of the latest item of a numbered list inside it


class Sections:
    """The section each line belongs to. `current` is None in ordinary text."""

    def __init__(self, ignored: re.Pattern[str]) -> None:
        self.ignored = ignored
        self.current: Section | None = None
        self.outline: tuple[int, ...] = ()

    def after_heading(self, level: int, text: str) -> Section | None:
        now = self.current
        if (out_title(text) or OUT.search(plain(text))) and not IN.search(plain(text)):
            return now if now and now.excluded and now.level < level else Section(level)
        if now and now.excluded and now.level < level and not in_title(text):
            return now
        return Section(level, excluded=False) if self.ignored.search(text) else None

    def after_line(self, line: str, item: re.Match[str] | None, blank: bool) -> tuple[bool, Section | None]:
        """Whether the line is only a title, and the section that applies from this line on."""
        now = self.current
        body = line[item.end():] if item else line.strip()
        numbered = NUMBER.match(line)
        number = _number(numbered.group(1)) if numbered else ()
        indent = len(line.expandtabs(4)) - len(line.expandtabs(4).lstrip())
        bullet = ""
        if item and not number:
            mark = line.strip()[0]
            bullet = "a" if mark.isalnum() and mark != "o" or mark == "(" else mark
        starts = bool(item) or blank or plain(body)[:1].isupper()

        if now and now.excluded and self._ends(now, bool(item), number, indent, bullet, blank):
            now = None
        if starts and (label(body) or (title_like(body) and out_title(body))):
            if now and now.excluded and now.level < TITLE_LEVEL:
                return True, now
            level = LABEL_LEVEL if plain(body).endswith(":") and not number else TITLE_LEVEL
            return True, Section(level, number=number or self.outline, own_number=bool(number), indent=indent,
                                 bullet=bullet)
        if starts and now and now.excluded and not bullet:
            known = KNOWN_TITLE.match(plain(body)) or (BOLD.match(line.strip()) and title_like(body))
            if in_title(body) or (known and now.level >= TITLE_LEVEL):
                self.outline = number or self.outline
                return True, None
        if now and now.excluded:
            now.filled = True
            now.last = number[0] if len(number) == 1 else now.last
        elif number and title_like(body):
            self.outline = number
        return False, now

    @staticmethod
    def _ends(now: Section, item: bool, number: tuple[int, ...], indent: int, bullet: str, blank: bool) -> bool:
        if number and now.number and (now.filled or now.own_number) and len(number) <= len(now.number):
            size = len(number)
            follows = number == (*now.number[:size - 1], now.number[size - 1] + 1)
            if follows and not (size == 1 and now.last == number[0] - 1 and now.last > 0):
                return True
        if now.bullet:
            if not item:
                return blank and now.filled and indent <= now.indent
            if indent <= now.indent and bullet == now.bullet:
                if now.filled:
                    return True
                now.bullet = ""  # the items it introduces are not indented, so only a title can end it
            return False
        return now.level == LABEL_LEVEL and blank and now.filled and not item


def _number(text: str) -> tuple[int, ...]:
    parts = [int(part) for part in text.split(".")]
    while len(parts) > 1 and parts[-1] == 0:  # "5.0 Out of scope"
        parts.pop()
    return tuple(parts)


def split_row(header: Sequence[str], cells: Sequence[str]) -> tuple[list[str], list[str], list[str]]:
    """Cells of a table row: ordinary ones, those listed as in scope, and those that are excluded."""
    pairs = [(header[index] if index < len(header) else "", cell) for index, cell in enumerate(cells)]
    for title, cell in pairs:
        if (STATUS.match(cell[:200]) or (_asks_in(title) and cell.strip() and NO.match(cell[:20]))
                or (_asks_out(title) and YES.match(cell[:20]))):
            return [], [], [max(cells, key=len)]
        if _asks_in(title) and YES.match(cell[:20]):
            return [], [max((other for name, other in pairs if name != title), key=len, default="")], []
    ordinary = [cell for title, cell in pairs if not _asks_in(title) and not _asks_out(title)]
    inside = [cell for title, cell in pairs if _asks_in(title) and not YES.match(cell[:20]) and not NO.match(cell[:20])]
    outside = [cell for title, cell in pairs if _asks_out(title) and not NO.match(cell[:20])]
    return ordinary, inside, outside


def about_scope(rows: Sequence[Sequence[str]]) -> bool:
    return bool(rows) and (any(_asks_in(cell) or _asks_out(cell) for cell in rows[0])
                           or any(STATUS.match(cell[:200]) for row in rows for cell in row))


def _asks_in(title: str) -> bool:
    return in_title(plain(title).rstrip("?"))


def _asks_out(title: str) -> bool:
    return out_title(plain(title).rstrip("?"))
