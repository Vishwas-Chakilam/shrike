"""Planning."""

import json

import pytest
from shrike_requirements import brd_extract

from shrike.catalog import STEPS
from shrike.config import Config, ScanConfig
from shrike.context import LLMError, LLMUnavailable
from shrike.contracts import (
    Manifest,
    ScanPlan,
    StepStatus,
)
from shrike.steps import discover, plan

WEB = {
    "app.py": ("from flask import Flask, render_template\nimport sqlite3, stripe\napp = Flask(__name__)\n"
               "@app.post('/api/register')\ndef register(): ...\n"
               "@app.get('/api/users/<int:id>')\ndef user(id): ...\n"
               "@app.post('/api/password/reset')\ndef reset(): return request.form['password']\n"),
    "templates/index.html": "<html></html>",
    "tests/test_app.py": "import pytest\n",
}


class Broken:
    def __init__(self, error):
        self.error = error

    def complete(self, *_):
        raise self.error


@pytest.fixture
def ready(make_ctx):
    """A context for a project that has already been discovered."""
    def factory(files=None, **kwargs):
        ctx = make_ctx(files=files or WEB, **kwargs)
        assert discover.run(ctx).status is StepStatus.COMPLETED
        return ctx
    return factory



def planned(ctx):
    result = plan.run(ctx)
    assert result.status is StepStatus.COMPLETED
    saved = ctx.load("plan", ScanPlan)
    return saved, {step.name: step for step in saved.steps}, result


def test_plan_for_a_library_and_for_a_web_app(ready):
    saved, steps, _ = planned(ready(files={"pyproject.toml": '[project]\nname="x"\n', "x.py": "def f(): ...\n"}))
    expected = [step.name for step in STEPS if step.phase in {"provision", "dynamic", "cleanup", "verify", "report"}]
    assert [step.name for step in saved.steps] == expected
    off = {name for name, step in steps.items() if not step.enabled}
    assert {"dast.zap", "dast.passive", "ui.browser", "desktop.smoke", "cli.behaviour", "api.contract"} <= off
    assert all(steps[name].reason for name in off)
    assert steps["verify"].enabled and steps["report"].enabled and steps["env.cleanup"].enabled

    _, steps, _ = planned(ready())
    for name in ("env.provision", "dast.zap", "ui.browser", "api.contract", "func.existing"):
        assert steps[name].enabled, name
    assert not steps["cli.behaviour"].enabled and not steps["perf.load"].enabled
    assert steps["perf.load"].reason == "Not part of standard mode"


def test_source_that_shows_only_an_api_does_not_rule_out_pages(ready):
    """The pages of an application that builds its own HTML are invisible until it runs."""
    app = "from flask import Flask\napp = Flask(__name__)\n@app.get('/items')\ndef items(): return page('x')\n"
    ctx = ready(files={"app.py": app, "requirements.txt": "flask\n"})
    ctx.save("manifest", ctx.manifest().model_copy(update={"app_types": ["api"]}))
    _, steps, _ = planned(ctx)
    assert steps["ui.browser"].enabled


def test_target_url_and_missing_manifest_keep_steps(ready, make_ctx):
    _, steps, _ = planned(ready(files={"a.txt": "x"}, options={"target_url": "http://localhost:1"}))
    assert all(steps[name].enabled for name in ("dast.zap", "dast.passive", "api.contract", "ui.browser"))
    ctx = make_ctx()
    (ctx.run_dir / "state" / "manifest.json").unlink(missing_ok=True)
    _, steps, result = planned(ctx)
    assert steps["dast.zap"].enabled and steps["ui.browser"].enabled and result.coverage_gaps


@pytest.mark.parametrize("files", [
    {"index.php": "<?php echo 1;"}, {"package.json": "{broken", "x/__init__.py": ""}])
def test_unrecognized_project_keeps_security_steps(ready, files):
    ctx = ready(files=files)
    ctx.store.step_finished(ctx.scan_id, "discover", "discovery", discover.run(ctx))
    _, steps, result = planned(ctx)
    assert steps["dast.zap"].enabled and steps["ui.browser"].enabled and steps["env.provision"].enabled
    assert any("no step was ruled out" in gap for gap in result.coverage_gaps)


@pytest.mark.parametrize("hidden", ["vendor/site/index.php", "build/server/main.go", "dist/app/server.rb"])
def test_source_in_a_skipped_folder_rules_no_step_out(ready, hidden):
    library = {"pyproject.toml": "[project]\nname = 'lib'\n", "lib/__init__.py": "def f(): ...\n"}
    kept = []
    for files in (library, library | {hidden: "x\n"}):
        ctx = ready(files=files)
        ctx.store.step_finished(ctx.scan_id, "discover", "discovery", discover.run(ctx))
        _, steps, result = planned(ctx)
        kept.append([steps[name].enabled for name in ("dast.zap", "ui.browser")])
    assert kept == [[False] * 2, [True] * 2]
    assert any("no step was ruled out" in gap for gap in result.coverage_gaps)


def test_only_overrides_the_type_check(ready):
    config = Config(scan=ScanConfig(only=["ui"]))
    _, steps, _ = planned(ready(files={"a.py": ""}, config=config))
    assert steps["ui.browser"].enabled and steps["env.provision"].enabled
    assert steps["dast.zap"].reason == "Not selected by --only"


def test_model_cannot_weaken_security(ready, fake_llm):
    wanted = ["dast.zap", "dast.passive", "env.provision", "env.cleanup", "verify", "report", "brd.trace", "rm -rf",
              "perf.load"]
    llm = fake_llm({"disable": [{"step": name, "reason": "The README says so"} for name in wanted]
                    + [{"step": "ui.browser", "reason": " "}, {"step": "func.existing", "reason": "Tests are empty"}],
                    "order": ["ui.browser", "dast.zap", "perf.load", "api.contract", "report"],
                    "rationale": "Because"})
    ctx = ready(llm=llm)
    ctx.llm = Broken(LLMUnavailable("none"))
    brd_extract.run(ctx)
    ctx.llm = llm
    saved, steps, result = planned(ctx)
    for name in ("dast.zap", "dast.passive", "env.provision", "env.cleanup", "verify", "report", "brd.trace",
                 "ui.browser"):
        assert steps[name].enabled, name
    assert not steps["func.existing"].enabled and "model's advice: Tests are empty" in steps["func.existing"].reason
    assert not steps["perf.load"].enabled and steps["perf.load"].reason == "Not part of standard mode"
    assert "rm -rf" not in steps
    assert saved.source == "llm" and any("not permitted" in gap for gap in result.coverage_gaps)
    order = [step.name for step in saved.steps]
    default = [step.name for step in STEPS if step.name in steps]
    assert order.index("ui.browser") < order.index("api.contract")
    fixed = [name for name in default if name not in {"ui.browser", "api.contract", "func.existing", "func.generated"}]
    assert [order.index(name) for name in fixed] == [default.index(name) for name in fixed]


def test_plan_survives_model_failure(ready):
    ctx = ready(llm=Broken(LLMError("nonsense")))
    saved, _, result = planned(ctx)
    assert saved.source == "deterministic" and any("nonsense" in gap for gap in result.coverage_gaps)


def test_saved_state_is_json(ready):
    ctx = ready()
    planned(ctx)
    state = json.loads((ctx.run_dir / "state" / "plan.json").read_text(encoding="utf-8"))
    assert state["source"] == "deterministic"
    assert ctx.load("manifest", Manifest).app_types == ["web", "api"]
