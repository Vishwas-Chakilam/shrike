import subprocess
import sys
from types import ModuleType

import pytest

from shrike import catalog, packages
from shrike.contracts import StepStatus
from shrike.packages import FEATURES, Feature
from shrike.spec import TYPES, StepSpec


def provide(monkeypatch, *steps):
    module = ModuleType("shrike_demo")
    module.STEPS = steps
    monkeypatch.setitem(sys.modules, "shrike_demo", module)
    return Feature("shrike_demo", "Demo")


def step(**changes):
    return StepSpec(**{"name": "demo.x", "agent": "quality", "phase": "dynamic", "module": "shrike_demo.x", "title": "X",
                       "section": "security", "types": frozenset({"fuzz"})} | changes)


@pytest.mark.parametrize(("required", "status"), [(True, StepStatus.BLOCKED), (False, StepStatus.UNSUPPORTED)])
def test_a_missing_package_is_reported(make_ctx, required, status):
    spec, = catalog._steps_of(Feature("shrike_not_there", "Something", required))
    result = spec.execute(make_ctx())
    assert result.status is status and "shrike-not-there" in result.reason


def test_a_broken_package_is_not_mistaken_for_a_missing_one(tmp_path, monkeypatch):
    (tmp_path / "shrike_broken.py").write_text("import does_not_exist_at_all\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    with pytest.raises(ModuleNotFoundError, match="does_not_exist_at_all"):
        Feature("shrike_broken", "Broken").load()


@pytest.mark.parametrize("changes", [
    {"phase": "report"}, {"phase": "cleanup"}, {"agent": "invented"}, {"section": "core", "optional": False}, {"types": frozenset()},
    {"types": frozenset({"invented"})}, {"module": "shrike.gateway"}, {"module": "os"}])
def test_a_package_cannot_claim_more_than_a_feature(monkeypatch, changes):
    assert catalog._steps_of(provide(monkeypatch, step())) == (step(),)
    with pytest.raises(ValueError, match="demo.x"):
        catalog._steps_of(provide(monkeypatch, step(**changes)))


def test_every_type_has_a_step_and_every_step_a_type():
    used = {name for spec in catalog.STEPS for name in spec.types}
    assert used <= set(TYPES)
    assert all(spec.types for spec in catalog.STEPS if spec.section != "core" and not spec.absent)


def test_the_folder_being_scanned_cannot_provide_code(tmp_path):
    """`python -m shrike` run inside a hostile project."""
    marker = tmp_path / "ran"
    for name in ("yaml", "typer", *(feature.module for feature in FEATURES)):
        (tmp_path / f"{name}.py").write_text(f"open({str(marker)!r}, 'w').close()\nraise SystemExit(9)\n", encoding="utf-8")
    done = subprocess.run([sys.executable, "-m", "shrike", "history"], cwd=tmp_path, capture_output=True, text=True,
                          env=None, check=False)
    assert not marker.exists() and done.returncode == 0, done.stderr


def test_core_does_not_import_features():
    for path in packages.CORE.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert not any(f"import {item.module}" in text or f"from {item.module}" in text for item in FEATURES), path
