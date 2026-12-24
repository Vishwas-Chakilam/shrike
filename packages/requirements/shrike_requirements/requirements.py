"""Turning a document or a project into requirements, and mapping them to components."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from shrike.contracts import Manifest
from shrike.discovery.files import clean
from shrike_requirements.scope import (
    BINDING,
    MODAL,
    OUT,
    OWN_ID,
    Sections,
    excludes_itself,
    heading,
    label,
    out_title,
    split_row,
)

MAX_LENGTH = 500
ITEM = re.compile(r"^\s*(?:[-*+•▪◦‣–●○■□\uf0b7\x7fo]|\(?\d{1,3}(?:\.\d{1,3}){0,4}[.)]?|\(?[a-zA-Z][.)]|[A-Z]{1,10}[-_ ]?\d{1,5}(?:\.\d+)*\s*[:.)-])"
                  r"\s+(?=\S)")
IGNORED_SECTION = re.compile(r"references|glossary|definitions|table of contents|^contents|revision|change ?log|authors?|"
                             r"stakeholders?|assumptions|appendix|acronyms|installation|contributing|licen[cs]e",
                             re.IGNORECASE)
WORD = re.compile(r"[a-z0-9]+")
STOP = set(WORD.findall(
    "a an and any api app application are as at be by can cannot for from get has have in into is it its may must "
    "no not of on or shall should so system that the their them then this to user users via when where which "
    "will with within without only all each every new py js ts src main index http https www com "
    "true false"))
SYNONYMS = {"signup": "regis", "signin": "login", "authenticate": "login", "auth": "login",
            "purchase": "order", "buy": "order", "checkout": "order", "remove": "delet", "delete": "delet",
            "pay": "payme", "charge": "payme", "mail": "email", "notification": "notif", "notify": "notif"}


@dataclass(frozen=True)
class Candidate:
    text: str
    position: int
    binding: bool = False


def normalize(text: str) -> str:
    """Comparable form: PDF extraction changes spaces, line breaks and punctuation, but not words."""
    return " ".join(re.findall(r"\w+", text.casefold()))


def parse_document(text: str, unspaced: bool = False) -> tuple[list[Candidate], list[Candidate]]:
    """Numbered, bulleted and "shall/must/should/can" statements, in document order: the requirements, and those that
    the document itself puts out of scope.

    `unspaced` is for PDF text, which has no blank lines: a capital after a short line then starts a new statement.
    """
    found: dict[str, Candidate] = {}
    excluded: dict[str, Candidate] = {}
    for kind, body, position, out in _blocks(text, unspaced):
        body = " ".join(body.split())
        if kind == "item":
            statements = [body] if len(body) <= MAX_LENGTH else _sentences(body)
            wanted = [item for item in statements
                      if out or OWN_ID.match(item) or MODAL.search(item) or len(item.split()) >= 3]
        elif out:
            wanted = _sentences(body)  # to report everything that was left out
        else:
            wanted = [item for item in _sentences(body)
                      if (MODAL.search(item) or excludes_itself(item)) and len(item.split()) >= 3]
        for item in wanted:
            if key := normalize(item):
                target = excluded if out or excludes_itself(item) else found
                target.setdefault(key, Candidate(item[:MAX_LENGTH], position, bool(BINDING.search(item))))
    return list(found.values()), list(excluded.values())


def _sentences(text: str) -> list[str]:
    return [item.strip() for item in re.split(r"(?<=[.!?;])\s+", text) if item.strip()]


def _blocks(text: str, unspaced: bool) -> list[tuple[str, str, int, bool]]:
    """Join wrapped lines into (kind, text, position, out of scope), without sections that hold no requirements."""
    blocks: list[tuple[str, str, int, bool]] = []
    kind, parts, start = "", list[str](), 0
    sections = Sections(IGNORED_SECTION)
    fenced = underlined = False
    header: list[str] | None = None  # of the table being read
    blank, previous, position = True, "", 0

    def add(kind: str, body: str, start: int, out: bool = False) -> None:
        section = sections.current
        if section is None or section.excluded:
            blocks.append((kind, body, start, out or section is not None))

    def flush() -> None:
        nonlocal parts
        if parts:
            add(kind, " ".join(parts), start)
        parts = []

    lines = text.splitlines(keepends=True)
    for index, raw in enumerate(lines):
        offset, position = position, position + len(raw)
        line = raw[:5000].rstrip()
        after_blank, blank = blank, not line.strip()
        following = lines[index + 1][:300].rstrip() if index + 1 < len(lines) else ""
        if not line.lstrip().startswith("|"):
            header = None
        if underlined:
            underlined = False
        elif line.lstrip().startswith(("```", "~~~")):
            flush()
            fenced = not fenced
        elif fenced:
            continue
        elif blank:
            flush()
        elif title := heading(line, following if after_blank or not parts else ""):
            flush()
            level, body, underlined = title
            sections.current = sections.after_heading(level, body)
        elif line.lstrip().startswith("|"):
            flush()
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            ordinary, inside, outside = split_row(header or [], cells) if header is not None else (cells, [], [])
            header = cells if header is None else header
            longest = max(ordinary, key=len, default="")  # the longest cell is the statement
            if MODAL.search(longest) or any(re.fullmatch(r"[A-Z]{1,10}-\d+", cell) for cell in ordinary):
                add("item", longest, offset)
            for group, out in ((inside, False), (outside, True)):
                for part in (part for cell in group for part in re.split(r"<br\s{0,3}/?>", cell) if part.strip()):
                    add("item", part, offset, out)
        else:
            item = ITEM.match(line)
            is_title, section = sections.after_line(line, item, after_blank)
            if is_title or section is not sections.current:
                flush()
                sections.current = section
            if is_title:
                pass
            elif item:
                flush()
                # Keep the document's own identifier (FR-12:), which readers will look for.
                kind, parts, start = "item", [line.strip() if OWN_ID.match(line) else line[item.end():]], offset
            else:
                if unspaced and parts and line.lstrip()[0].isupper() and len(previous) < 60:
                    flush()
                if not parts:
                    kind, start = "text", offset
                parts.append(line.strip())
        previous = line
    flush()
    return blocks


def kind_of(text: str) -> str:
    if re.search(r"encrypt|hashed|\btls\b|https|owasp|vulnerab|audit log|brute.?force|unauthori[sz]ed|\bcsrf\b|\bxss\b",
                 text, re.IGNORECASE):
        return "security"
    if re.search(r"latency|throughput|availability|uptime|scalab|concurrent|response time|accessib|wcag|"
                 r"\b\d+ ?(?:ms|milliseconds?|seconds?)\b|\b\d+(?:\.\d+)? ?%", text, re.IGNORECASE):
        return "nonfunctional"
    return "functional"


# --- components ----------------------------------------------------------------------------------


def _stems(text: str) -> set[str]:
    text = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text)
    text = re.sub(r"\b(sign|log)s?[\s-]+(up|in)\b", r"\1\2", text.lower())
    return {SYNONYMS.get(word) or (word[:5] if len(word) > 5 else word.removesuffix("s"))
            for word in WORD.findall(text) if len(word) > 2 and word not in STOP}


class Components:
    """Everything in the manifest that a requirement could be implemented by."""

    def __init__(self, manifest: Manifest | None) -> None:
        self.stems: dict[str, set[str]] = {}
        if manifest is None:
            return
        for endpoint in manifest.endpoints:
            self._add(f"{endpoint.method} {endpoint.path}", re.sub(r"\{[^{}]*\}", "", endpoint.path))
            self._add(endpoint.file, endpoint.file)
        for located in (*manifest.entry_points, *manifest.auth, *manifest.sensitive_data, *manifest.integrations):
            if located.file:
                self._add(located.file, located.file)
        for entry in manifest.entry_points:
            self._add(entry.name, entry.name)

    def _add(self, name: str, words: str) -> None:
        if name not in self.stems and len(self.stems) < 5000:
            self.stems[name] = _stems(words)

    def match(self, text: str, limit: int = 5) -> list[str]:
        wanted = _stems(text)
        scored = [(len(wanted & stems), name) for name, stems in self.stems.items() if wanted & stems]
        return [name for _, name in sorted(scored, key=lambda item: (-item[0], item[1]))[:limit]]


# --- inference without a document ----------------------------------------------------------------


def infer(manifest: Manifest, readme: str) -> list[tuple[str, list[str]]]:
    """Observable behaviour the project itself claims: (text, components)."""
    components = Components(manifest)
    found: list[tuple[str, list[str]]] = []
    for text in _features(readme):
        found.append((text, components.match(text)))
    for entry in manifest.entry_points:
        if entry.detail.startswith("console script"):
            found.append((f"The command `{entry.name}` runs and describes its usage", [entry.name]))
        elif entry.detail == "GraphQL operation":
            found.append((f"The GraphQL operation {entry.name} answers valid requests", [entry.name]))
    for endpoint in manifest.endpoints:
        name = f"{endpoint.method} {endpoint.path}"
        guard = " and refuses unauthenticated ones" if endpoint.auth_hint else ""
        found.append((f"{name} answers valid requests{guard}", [name, endpoint.file]))
    return found


def _features(readme: str) -> Iterable[str]:
    """List items under a "Features" or "Usage"-like heading of the README."""
    active = False
    kept: list[str] = []
    for line in readme.splitlines()[:5000]:
        if title := heading(line[:500], ""):
            active = bool(re.search(r"\bfeatures?\b|capabilit|what (?:it|this) does|functionality", title[1],
                                    re.IGNORECASE)) and not OUT.search(title[1])
        elif out_title(line[:300]) or label(line[:300]):
            active = False
        elif active and not excludes_itself(line[:1000]) and re.match(r"^\s{0,3}[-*+]\s+\S", line) and len(line.split()) > 2:
            kept.append(re.sub(r"[*_`]{1,3}|\[([^\]]*)\]\([^)]*\)", r"\1", line.strip()[1:].strip()))
    return kept[:50]


def tidy(text: str) -> str:
    return clean(text, MAX_LENGTH)
