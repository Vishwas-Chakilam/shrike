"""Pytest fixtures for Shrike's own tests and for feature packages. Only tests import this."""

from pathlib import Path

import pytest

from shrike.config import Config
from shrike.context import LLMUnavailable, StepContext
from shrike.gateway import Gateway
from shrike.store import Store


class NoLLM:
    def complete(self, agent, purpose, instructions, untrusted, schema):
        raise LLMUnavailable("No LLM configured")


class FakeLLM:
    """Returns queued answers (models or dicts) in order and records what it was asked."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def complete(self, agent, purpose, instructions, untrusted, schema):
        self.calls.append((agent, purpose, instructions, untrusted))
        return schema.model_validate(self.answers.pop(0))


@pytest.fixture
def make_ctx(tmp_path, monkeypatch):
    """make_ctx(files={"app.py": "..."}, llm=..., config=Config(...), options={...}) -> StepContext"""
    monkeypatch.setenv("SHRIKE_HOME", str(tmp_path / "home"))

    def factory(files: dict[str, str] | None = None, llm=None, config: Config | None = None,
                target: Path | None = None, options: dict | None = None) -> StepContext:
        root = target or tmp_path / "project"
        root.mkdir(exist_ok=True)
        for name, content in (files or {}).items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        config = config or Config()
        store = Store()
        scan_id = store.create_scan(root, config.scan.mode, config.model_dump_json(), options or {})
        gateway = Gateway(scan_id, root, config, store)
        return StepContext(scan_id=scan_id, target=root.resolve(), config=config, gateway=gateway, store=store,
                           llm=llm or NoLLM(), options=options or {}, cancel=gateway.cancel)

    return factory


@pytest.fixture
def fake_llm():
    return FakeLLM
