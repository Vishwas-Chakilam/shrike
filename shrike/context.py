"""What a step receives, and the LLM interface it may use."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, TypeVar

from pydantic import BaseModel

from shrike.config import Config
from shrike.contracts import AppRuntime, Evidence, Manifest
from shrike.gateway import Gateway
from shrike.redaction import redact
from shrike.store import Store

M = TypeVar("M", bound=BaseModel)


class LLMError(Exception):
    """Provider failed or returned output that does not fit the schema after retries."""


class LLMUnavailable(LLMError):
    """No provider configured. Steps must fall back to deterministic work or report SKIPPED."""


class LLMBudgetExceeded(LLMError):
    """Cost or token cap reached. Nothing was sent."""


class LLM(Protocol):
    def complete(self, agent: str, purpose: str, instructions: str, untrusted: dict[str, str],
                 schema: type[M]) -> M:
        """Return validated structured output.

        `instructions` is trusted text written by Shrike. Everything from the repository, a document or a tool
        goes in `untrusted` (label -> text); the client redacts it and fences it off as data.
        """
        ...


@dataclass
class StepContext:
    scan_id: str
    target: Path
    config: Config
    gateway: Gateway
    store: Store
    llm: LLM
    options: dict[str, Any] = field(default_factory=dict)  # brd: str|None, target_url: str|None
    cancel: threading.Event = field(default_factory=threading.Event)

    @property
    def run_dir(self) -> Path:
        return self.store.run_dir(self.scan_id)

    def load(self, name: str, model: type[M]) -> M | None:
        return self.store.load_model(self.scan_id, name, model)

    def save(self, name: str, model: BaseModel) -> str:
        return self.store.save_model(self.scan_id, name, model)

    def manifest(self) -> Manifest:
        return self.load("manifest", Manifest) or Manifest(target=str(self.target))

    def app(self) -> AppRuntime | None:
        return self.load("app_runtime", AppRuntime)

    def evidence(self, kind: str, summary: str, filename: str, content: str) -> Evidence:
        """Redact and store text evidence under evidence/."""
        path, digest = self.store.save_text(self.scan_id, f"evidence/{filename}", redact(content))
        return Evidence(kind=kind, summary=redact(summary), artifact=path, sha256=digest)
