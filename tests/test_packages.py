import os
import subprocess
import sys
from types import ModuleType

import pytest

from shrike import catalog, packages
from shrike.config import ScanConfig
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


def in_scope(**scan):
    return {spec.name for spec in catalog.STEPS if not catalog.exclusion(spec, ScanConfig(**scan))}


ALWAYS_RUN = {"discover", "plan", "verify", "report"}


@pytest.mark.parametrize("mode", ["quick", "standard", "deep"])
@pytest.mark.parametrize("kind", sorted({name for spec in catalog.STEPS for name in spec.types}))
def test_a_type_runs_all_of_its_steps_in_every_mode_and_nothing_else(mode, kind):
    typed = {spec.name for spec in catalog.STEPS if kind in spec.types}
    extra = in_scope(mode=mode, types=[kind]) - typed
    absent = {spec.name for spec in catalog.STEPS if spec.absent}  # these always say that a package is missing
    assert typed <= in_scope(mode=mode, types=[kind])
    assert extra - absent - {"env.provision", "env.cleanup"} == ALWAYS_RUN
    assert ("env.provision" in extra) == any(catalog.BY_NAME[name].needs_app for name in typed)
    if any(catalog.BY_NAME[name].phase == "dynamic" for name in typed):
        assert "env.cleanup" in extra


def test_cleanup_follows_every_step_that_may_start_a_container():
    assert "env.cleanup" in in_scope(mode="quick", types=["secrets"])  # git history is read in a container
    assert "env.cleanup" in in_scope(only=["ext.mcp"])
    assert "env.cleanup" not in in_scope(types=["sca"]) | in_scope(only=["sast"])
    assert "env.provision" not in in_scope(only=["func.existing"]), "tests do not need the application"
    assert {"env.provision", "env.cleanup"} <= in_scope(mode="quick", only=["dast"])


def test_types_override_sections_and_combine_with_names():
    assert "sast.semgrep" in in_scope(types=["sast"], security=False)
    assert in_scope(types=["sast"], only=["sast.semgrep", "sca"]) == ALWAYS_RUN | {"sast.semgrep"}
    assert "brd.extract" not in in_scope(types=["sast"])


def test_a_last_phase_leaves_out_what_comes_between_it_and_cleanup():
    whole, short = in_scope(), in_scope(stop_after="static")
    assert whole - short == {spec.name for spec in catalog.STEPS
                             if spec.phase in {"plan", "provision", "dynamic"} and "standard" in spec.modes}
    assert short < whole and {"env.cleanup", "verify", "report"} <= short


def test_the_folder_being_scanned_cannot_provide_code(tmp_path):
    """`python -m shrike` run inside a hostile project."""
    marker = tmp_path / "ran"
    for name in ("yaml", "typer", *(feature.module for feature in FEATURES)):
        (tmp_path / f"{name}.py").write_text(f"open({str(marker)!r}, 'w').close()\nraise SystemExit(9)\n", encoding="utf-8")
    done = subprocess.run([sys.executable, "-m", "shrike", "history"], cwd=tmp_path, capture_output=True, text=True,
                          env=os.environ | {"SHRIKE_HOME": str(tmp_path / "home")}, check=False)
    assert not marker.exists() and done.returncode == 0, done.stderr


def test_core_does_not_import_features():
    for path in packages.CORE.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert not any(f"import {item.module}" in text or f"from {item.module}" in text for item in FEATURES), path
