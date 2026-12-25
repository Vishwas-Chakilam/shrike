"""Text from a supplied requirements document. The document is untrusted."""

from __future__ import annotations

import io
import logging
import re
import zipfile
from collections.abc import Callable
from pathlib import Path
from xml.etree.ElementTree import Element

import pypdf

from shrike.discovery.files import decode, is_link, read_regular
from shrike.discovery.structured import Malformed, load_xml
from shrike.paths import real
from shrike_requirements.pdf_text import Page, read_page, to_text
from shrike_requirements.scope import about_scope, title_like

MAX_BYTES = 25 * 1024 * 1024
MAX_TEXT = 2_000_000
MAX_PAGES = 500
MAX_XML = 20 * 1024 * 1024
TEXT_TYPES = {".md", ".markdown", ".txt", ".rst"}


class DocumentError(Exception):
    """The document cannot be used, with a reason meant for the user."""


def read_document(path: Path, target: Path, checkpoint: Callable[[], None] = lambda: None) -> tuple[str, list[str]]:
    """Return the text and any coverage gaps. Raises DocumentError."""
    suffix = path.suffix.lower()
    if suffix not in TEXT_TYPES | {".pdf", ".docx"}:
        raise DocumentError(f"Unsupported document type {suffix or '(none)'}. Use PDF, DOCX, Markdown or text")
    try:
        # A path inside the project belongs to its author, who must not be able to redirect it elsewhere.
        if path.is_relative_to(target) and not real(path).is_relative_to(real(target)):
            raise DocumentError("The document is a link that leaves the project")
        data = read_regular(real(path) if is_link(path) else path, MAX_BYTES)
    except FileNotFoundError:
        raise DocumentError("The document does not exist") from None
    except OSError as error:
        raise DocumentError(f"The document cannot be read: {error.strerror or error}") from error
    except ValueError as error:
        raise DocumentError(f"The document is {error}") from error
    gaps: list[str] = []
    if suffix == ".pdf":
        text = _pdf(data, gaps, checkpoint)
    elif suffix == ".docx":
        text = _docx(data)
    elif b"\0" in data and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise DocumentError("The document is not text")
    else:
        text = decode(data)
    text = text.encode("utf-8", "replace").decode("utf-8")
    if not text.strip():
        raise DocumentError("The document contains no extractable text. A scanned document needs OCR first")
    if len(text) > MAX_TEXT:
        gaps.append(f"Only the first {MAX_TEXT} characters of the requirements document were read")
    return text[:MAX_TEXT], gaps


def _pdf(data: bytes, gaps: list[str], checkpoint: Callable[[], None]) -> str:
    logging.getLogger("pypdf").setLevel(logging.ERROR)  # its warnings quote the document
    try:
        reader = pypdf.PdfReader(io.BytesIO(data))
        if reader.is_encrypted and not reader.decrypt(""):
            raise DocumentError("The PDF is encrypted")
        count = len(reader.pages)
    except DocumentError:
        raise
    except Exception as error:  # pypdf raises many unrelated types on damaged files
        raise DocumentError("The PDF is damaged or not supported") from error
    pages, size, unreadable = list[Page](), 0, 0
    for number in range(min(count, MAX_PAGES)):
        checkpoint()
        try:
            page = read_page(reader.pages[number])
        except Exception:  # noqa: BLE001 - as above; one bad page must not hide the others
            unreadable += 1
            continue
        pages.append(page)
        size += sum(len(line.text) + 1 for line in page)
        if size > MAX_TEXT:
            break
    if unreadable:
        gaps.append(f"{unreadable} page(s) of the requirements document could not be read")
    if count > MAX_PAGES:
        gaps.append(f"Only the first {MAX_PAGES} of {count} pages of the requirements document were read")
    empty = sum(not any(line.text.strip() for line in page) for page in pages)
    if empty and empty < len(pages):
        gaps.append(f"{empty} page(s) of the requirements document have no text and may be images")
    return to_text(pages)


def _docx(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive, archive.open("word/document.xml") as part:
            # Read a bounded amount: the size stated in the archive cannot be trusted.
            xml = part.read(MAX_XML + 1)
    except (zipfile.BadZipFile, KeyError, OSError, RuntimeError, NotImplementedError, EOFError, ValueError) as error:
        raise DocumentError("The file is not a readable DOCX document") from error
    if len(xml) > MAX_XML:
        raise DocumentError("The DOCX content is too large")
    try:
        root = load_xml(xml)
    except Malformed as error:
        raise DocumentError(f"The DOCX content was refused: {error}") from error
    lines, done = list[str](), set[int]()
    for block in root.iter():
        if block.tag == "tbl" and id(block) not in done:
            rows = [[" <br> ".join(filter(None, ("".join(_runs(part)).strip().replace("|", "/") for part in cell.iter("p"))))
                     for cell in row.findall("tc")] for row in block.findall("tr")]
            if about_scope(rows):  # which column or row a cell is in then decides what it means
                lines += ["", *(f"| {' | '.join(row)} |" for row in rows), ""]
                done.update(id(part) for part in block.iter())
        if block.tag != "p" or id(block) in done:
            continue
        text = "".join(_runs(block)).strip()
        style = block.find("pPr/pStyle")
        name = (style.get("val") or "").lower() if style is not None else ""
        if not text:
            lines.append("")
        elif name.startswith("heading") or name == "title":
            level = re.search(r"[1-6]", name)
            lines += ["", f"{'#' * int(level.group() if level else 1)} {text}", ""]
        elif block.find("pPr/numPr") is not None or name.startswith("list"):
            lines += [f"- {text}", ""]
        elif _bold(block) and title_like(text):
            lines += [f"**{text}**", ""]
        else:
            lines += [text, ""]
    return "\n".join(lines)


def _bold(block: Element) -> bool:
    runs = [run for run in block.iter("r") if "".join(_runs(run)).strip()]
    marks = [run.find("rPr/b") for run in runs]
    return bool(runs) and all(mark is not None and mark.get("val") not in {"0", "false"} for mark in marks)


def _runs(block: Element) -> list[str]:
    """Visible text; deleted text (w:delText) is not included."""
    parts = []
    for node in block.iter():
        if node.tag == "t":
            parts.append(node.text or "")
        elif node.tag in {"tab", "br", "cr"}:
            parts.append(" ")
    return parts
