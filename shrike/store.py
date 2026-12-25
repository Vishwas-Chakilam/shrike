"""SQLite state plus on-disk artifacts, kept under $SHRIKE_HOME and never inside the scanned project."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import uuid
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel

from shrike.config import home
from shrike.contracts import Finding, StepResult, now
from shrike.paths import real

M = TypeVar("M", bound=BaseModel)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  scan_id TEXT PRIMARY KEY, target TEXT, mode TEXT, status TEXT, created TEXT, updated TEXT,
  config TEXT, options TEXT);
CREATE TABLE IF NOT EXISTS steps (
  scan_id TEXT, name TEXT, agent TEXT, status TEXT, attempt INTEGER, started TEXT, finished TEXT,
  result TEXT, PRIMARY KEY (scan_id, name));
CREATE TABLE IF NOT EXISTS findings (
  scan_id TEXT, finding_id TEXT, fingerprint TEXT, step TEXT, body TEXT, PRIMARY KEY (scan_id, fingerprint));
CREATE TABLE IF NOT EXISTS observations (
  scan_id TEXT, step TEXT, fingerprint TEXT, body TEXT, PRIMARY KEY (scan_id, step, fingerprint));
CREATE TABLE IF NOT EXISTS approvals (
  scan_id TEXT, digest TEXT, action TEXT, agent TEXT, summary TEXT, status TEXT, created TEXT,
  answered TEXT, note TEXT, PRIMARY KEY (scan_id, digest));
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY, scan_id TEXT, at TEXT, agent TEXT, event TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS llm_usage (
  id INTEGER PRIMARY KEY, scan_id TEXT, at TEXT, agent TEXT, model TEXT, input_tokens INTEGER,
  output_tokens INTEGER, cost_usd REAL, ok INTEGER, duration_s REAL);
CREATE TABLE IF NOT EXISTS llm_reserved (id INTEGER PRIMARY KEY, scan_id TEXT, at TEXT, tokens INTEGER, cost_usd REAL);
"""
SCAN_ID = re.compile(r"^[0-9a-f]{12}$")


def installed_version() -> str:
    try:
        return version("shrike")
    except PackageNotFoundError:
        return "unknown"  # running from a checkout that was never installed


def _clean(value: Any) -> Any:
    """Spell out characters that are not valid Unicode, such as those in a badly encoded file name."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(value, dict):
        return {_clean(key): _clean(item) for key, item in value.items()}
    return [_clean(item) for item in value] if isinstance(value, list) else value


def _json(model: BaseModel, **options: Any) -> str:
    try:
        return model.model_dump_json(**options)
    except ValueError:
        return type(model).model_validate(_clean(model.model_dump())).model_dump_json(**options)


class Store:
    def __init__(self, root: Path | None = None) -> None:
        self.root = real(root or home())
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / "shrike.db"
        with self._db() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def _rows(self, sql: str, *args: object) -> list[dict[str, Any]]:
        with self._db() as db:
            return [dict(row) for row in db.execute(sql, args)]

    # scans
    def create_scan(self, target: Path, mode: str, config: str, options: dict[str, Any]) -> str:
        scan_id = uuid.uuid4().hex[:12]
        with self._db() as db:
            db.execute("INSERT INTO scans VALUES (?,?,?,?,?,?,?,?)",
                       (scan_id, str(target), mode, "pending", now(), now(), config,
                        json.dumps({"shrike_version": installed_version()} | options)))
        self.run_dir(scan_id).mkdir(parents=True, exist_ok=True)
        return scan_id

    def scan(self, scan_id: str) -> dict[str, Any]:
        rows = self._rows("SELECT * FROM scans WHERE scan_id=?", scan_id)
        if not rows:
            raise KeyError(f"Unknown scan {scan_id}")
        return rows[0] | {"options": json.loads(rows[0]["options"])}

    def scans(self) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM scans ORDER BY created DESC, rowid DESC")

    def set_scan_status(self, scan_id: str, status: str) -> None:
        """pending, running, waiting, completed, incomplete, cancelled, error"""
        with self._db() as db:
            db.execute("UPDATE scans SET status=?, updated=? WHERE scan_id=?", (status, now(), scan_id))

    def run_dir(self, scan_id: str) -> Path:
        if not SCAN_ID.match(scan_id):
            raise ValueError("Invalid scan id")
        return self.root / "runs" / scan_id

    def delete_scan(self, scan_id: str) -> None:
        """Remove a scan's files and rows, leaving one audit entry that says so."""
        folder = self.run_dir(scan_id)
        if folder.is_symlink() or folder.is_junction():
            raise OSError(f"{folder} is a link, so it was left alone")
        if folder.exists():  # first: while the rows exist, a deletion that failed halfway can be repeated
            shutil.rmtree(folder)
        with self._db() as db:
            db.execute("PRAGMA secure_delete=ON")  # overwrite the old content instead of only unlinking it
            db.execute("BEGIN IMMEDIATE")
            for table in ("steps", "findings", "observations", "approvals", "audit", "llm_usage", "llm_reserved", "scans"):
                db.execute(f"DELETE FROM {table} WHERE scan_id=?", (scan_id,))
            db.execute("INSERT INTO audit (scan_id, at, agent, event, detail) VALUES (?,?,'user','scan.deleted','{}')",
                       (scan_id, now()))
        with self._db() as db:
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")  # the write-ahead log still holds older copies

    # steps
    def step_started(self, scan_id: str, name: str, agent: str, attempt: int = 1) -> None:
        with self._db() as db:
            db.execute("INSERT INTO steps VALUES (?,?,?,?,?,?,NULL,NULL) ON CONFLICT DO UPDATE SET "
                       "status='running', attempt=excluded.attempt, started=excluded.started, finished=NULL",
                       (scan_id, name, agent, "running", attempt, now()))

    def step_waiting(self, scan_id: str, name: str) -> None:
        with self._db() as db:
            db.execute("UPDATE steps SET status='waiting' WHERE scan_id=? AND name=?", (scan_id, name))

    def step_finished(self, scan_id: str, name: str, agent: str, result: StepResult) -> None:
        """Atomically save a result and replace this step's findings, so a retry never duplicates them."""
        body = _json(result, exclude={"findings"})
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO steps VALUES (?,?,?,?,1,?,?,?) ON CONFLICT DO UPDATE SET "
                       "status=excluded.status, finished=excluded.finished, result=excluded.result",
                       (scan_id, name, agent, result.status.value, now(), now(), body))
            self._observe(db, scan_id, name, result.findings)

    @staticmethod
    def _observe(db: sqlite3.Connection, scan_id: str, step: str, findings: list[Finding]) -> None:
        """Replace what this step saw, and only that. A problem that several steps saw is shown once, with the evidence
        of all of them, and stays until none of them reports it. Its id does not change when a step runs again."""
        mine = "scan_id=? AND step=?"
        touched = {row[0]: True for row in db.execute(
            f"SELECT fingerprint FROM observations WHERE {mine} UNION SELECT fingerprint FROM findings WHERE {mine}",
            (scan_id, step) * 2)}
        db.execute(f"DELETE FROM observations WHERE {mine}", (scan_id, step))
        for finding in findings:
            db.execute("INSERT INTO observations VALUES (?,?,?,?) ON CONFLICT DO NOTHING",
                       (scan_id, step, finding.fingerprint, _json(finding)))
            touched[finding.fingerprint] = True
        shown = {row["fingerprint"]: row["finding_id"] for row in
                 db.execute("SELECT fingerprint, finding_id FROM findings WHERE scan_id=?", (scan_id,))}
        top = max((int(number[7:]) for number in shown.values()), default=0)
        for fingerprint in touched:
            seen = [(row["step"], Finding.model_validate_json(row["body"])) for row in db.execute(
                "SELECT step, body FROM observations WHERE scan_id=? AND fingerprint=?", (scan_id, fingerprint))]
            # The most severe view leads, then the name. Who finished first must not decide what the report shows.
            seen.sort(key=lambda item: (-item[1].severity.rank, item[0]))
            if not seen:
                db.execute("DELETE FROM findings WHERE scan_id=? AND fingerprint=?", (scan_id, fingerprint))
                continue
            finding, *others = [item for _, item in seen]
            for other in others:
                finding.evidence += [item for item in other.evidence if item not in finding.evidence]
            if fingerprint not in shown:
                top += 1
            finding.finding_id = shown.get(fingerprint) or f"SHRIKE-{top:03d}"
            db.execute("INSERT INTO findings VALUES (?,?,?,?,?) ON CONFLICT DO UPDATE SET step=excluded.step, "
                       "body=excluded.body",
                       (scan_id, finding.finding_id, fingerprint, seen[0][0], _json(finding)))
        numbers = {row["fingerprint"]: row["finding_id"] for row in
                   db.execute("SELECT fingerprint, finding_id FROM findings WHERE scan_id=?", (scan_id,))}
        for finding in findings:
            finding.finding_id = numbers[finding.fingerprint]

    def steps(self, scan_id: str) -> list[dict[str, Any]]:
        """Rows with `result` parsed to a StepResult (without findings) or None."""
        rows = self._rows("SELECT * FROM steps WHERE scan_id=? ORDER BY rowid", scan_id)
        return [row | {"result": StepResult.model_validate_json(row["result"]) if row["result"] else None}
                for row in rows]

    def findings(self, scan_id: str) -> list[Finding]:
        rows = self._rows("SELECT body FROM findings WHERE scan_id=? ORDER BY rowid", scan_id)
        items = [Finding.model_validate_json(row["body"]) for row in rows]
        return sorted(items, key=lambda item: (-item.severity.rank, item.finding_id))

    def finding_steps(self, scan_id: str) -> dict[str, str]:
        """Fingerprint of each finding -> the step it is listed under."""
        rows = self._rows("SELECT fingerprint, step FROM findings WHERE scan_id=?", scan_id)
        return {row["fingerprint"]: row["step"] for row in rows}

    def finding_reporters(self, scan_id: str) -> dict[str, list[str]]:
        """Fingerprint of each finding -> every step that reported it. Scans of older versions kept only one."""
        found = {fingerprint: [step] for fingerprint, step in self.finding_steps(scan_id).items()}
        for row in self._rows("SELECT fingerprint, step FROM observations WHERE scan_id=? ORDER BY step", scan_id):
            if row["fingerprint"] in found and row["step"] not in found[row["fingerprint"]]:
                found[row["fingerprint"]].append(row["step"])
        return found

    def update_finding(self, scan_id: str, finding: Finding) -> None:
        self.update_findings(scan_id, [finding])

    def update_findings(self, scan_id: str, findings: Iterable[Finding]) -> None:
        rows = [(_json(finding), scan_id, finding.fingerprint) for finding in findings]
        with self._db() as db:
            db.executemany("UPDATE findings SET body=? WHERE scan_id=? AND fingerprint=?", rows)

    # approvals
    def request_approval(self, scan_id: str, digest: str, action: str, agent: str, summary: str) -> None:
        with self._db() as db:
            db.execute("INSERT INTO approvals VALUES (?,?,?,?,?,'pending',?,NULL,'') ON CONFLICT DO NOTHING",
                       (scan_id, digest, action, agent, _clean(summary), now()))

    def answer_approval(self, scan_id: str, digest: str, approved: bool, note: str = "") -> bool:
        with self._db() as db:
            cursor = db.execute(
                "UPDATE approvals SET status=?, answered=?, note=? WHERE scan_id=? AND digest=? AND status='pending'",
                ("approved" if approved else "denied", now(), note, scan_id, digest))
            return cursor.rowcount == 1

    def approval(self, scan_id: str, digest: str) -> str | None:
        rows = self._rows("SELECT status FROM approvals WHERE scan_id=? AND digest=?", scan_id, digest)
        return rows[0]["status"] if rows else None

    def approvals(self, scan_id: str, pending_only: bool = False) -> list[dict[str, Any]]:
        rows = self._rows("SELECT * FROM approvals WHERE scan_id=? ORDER BY rowid", scan_id)
        return [row for row in rows if row["status"] == "pending"] if pending_only else rows

    # audit and usage
    def audit(self, scan_id: str, agent: str, event: str, detail: dict[str, Any]) -> None:
        from shrike.redaction import redact

        with self._db() as db:
            db.execute("INSERT INTO audit (scan_id, at, agent, event, detail) VALUES (?,?,?,?,?)",
                       (scan_id, now(), agent, event, redact(json.dumps(detail, default=str))))

    def audit_log(self, scan_id: str) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM audit WHERE scan_id=? ORDER BY id", scan_id)

    def record_llm(self, scan_id: str, agent: str, model: str, input_tokens: int, output_tokens: int,
                   cost_usd: float | None, ok: bool, duration_s: float, reservation: int = 0) -> None:
        # Providers report these numbers. An absurd one must still count against the budget, not crash the accounting.
        input_tokens, output_tokens = (min(max(int(count), 0), 2**53) for count in (input_tokens, output_tokens))
        with self._db() as db:
            db.execute("INSERT INTO llm_usage (scan_id, at, agent, model, input_tokens, output_tokens, cost_usd, "
                       "ok, duration_s) VALUES (?,?,?,?,?,?,?,?,?)",
                       (scan_id, now(), agent, model, input_tokens, output_tokens, cost_usd, int(ok), duration_s))
            db.execute("DELETE FROM llm_reserved WHERE id=?", (reservation,))

    def reserve_llm(self, scan_id: str, tokens: int, cost_usd: float,
                    check: Callable[[list[dict[str, Any]], int, float], None]) -> int:
        """Hold tokens and cost for one request. `check` gets what is used and held, and raises to refuse. The database
        is locked meanwhile, so two processes cannot both take the last of a budget."""
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            used = [dict(row) for row in db.execute("SELECT * FROM llm_usage WHERE scan_id=?", (scan_id,))]
            held = db.execute("SELECT COALESCE(SUM(tokens),0), COALESCE(SUM(cost_usd),0.0) FROM llm_reserved "
                              "WHERE scan_id=?", (scan_id,)).fetchone()
            check(used, held[0], held[1])
            return db.execute("INSERT INTO llm_reserved (scan_id, at, tokens, cost_usd) VALUES (?,?,?,?)",
                              (scan_id, now(), tokens, cost_usd)).lastrowid or 0

    def release_llm(self, reservation: int) -> None:
        with self._db() as db:
            db.execute("DELETE FROM llm_reserved WHERE id=?", (reservation,))

    def llm_usage(self, scan_id: str) -> list[dict[str, Any]]:
        return self._rows("SELECT * FROM llm_usage WHERE scan_id=? ORDER BY id", scan_id)

    # artifacts
    def save_text(self, scan_id: str, relative: str, content: str) -> tuple[str, str]:
        """Write below the run directory. Returns (relative path, sha256)."""
        base = real(self.run_dir(scan_id))
        path = real(base / relative)
        if not path.is_relative_to(base):
            raise ValueError("Artifact path escapes the run directory")
        path.parent.mkdir(parents=True, exist_ok=True)
        data = content.encode("utf-8", "replace")
        temporary = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")
        temporary.write_bytes(data)
        temporary.replace(path)
        return path.relative_to(base).as_posix(), hashlib.sha256(data).hexdigest()

    def save_model(self, scan_id: str, name: str, model: BaseModel) -> str:
        return self.save_text(scan_id, f"state/{name}.json", _json(model, indent=2))[0]

    def load_model(self, scan_id: str, name: str, model: type[M]) -> M | None:
        path = self.run_dir(scan_id) / "state" / f"{name}.json"
        return model.model_validate_json(path.read_text(encoding="utf-8")) if path.is_file() else None
