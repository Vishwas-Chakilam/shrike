"""Tests of behaviour: existing and generated tests, CLI, desktop and performance."""

from shrike.contracts import Manifest
from shrike.spec import DEEP, FULL, StepSpec, served, without_server, without_type


def _no_tests(manifest: Manifest, _: bool) -> str | None:
    return None if manifest.test_suites else "No test suite was found"


def _nothing_to_exercise(manifest: Manifest, target_url: bool) -> str | None:
    found = served(manifest, target_url) or {"cli", "library"} & set(manifest.app_types)
    return None if found else "Nothing that generated tests could exercise was found"


STEPS: tuple[StepSpec, ...] = (
    StepSpec("func.existing", "functional", "dynamic", "shrike_tests.func_existing", "Existing test suites", modes=FULL,
             section="functional", timeout_s=3600,
             unsuitable=_no_tests,
             types=frozenset({"functional"})),
    StepSpec("func.generated", "functional", "dynamic", "shrike_tests.func_generated", "Generated functional tests", modes=FULL,
             section="functional", timeout_s=3600,
             needs_app=True, unsuitable=_nothing_to_exercise,
             types=frozenset({"functional", "api"})),
    StepSpec("cli.behaviour", "cli_testing", "dynamic", "shrike_tests.cli_behaviour", "CLI behaviour", modes=FULL,
             section="functional",
             unsuitable=without_type("cli", "No command-line interface was found"),
             types=frozenset({"cli", "functional"})),
    StepSpec("desktop.smoke", "desktop", "dynamic", "shrike_tests.desktop_smoke", "Desktop application", modes=FULL,
             section="ui",
             unsuitable=without_type("desktop", "No desktop application was found"),
             types=frozenset({"desktop", "functional"})),
    StepSpec("perf.load", "performance", "dynamic", "shrike_tests.perf_load", "Performance and load", modes=DEEP,
             section="nonfunctional",
             needs_app=True, unsuitable=without_server,
             types=frozenset({"performance"})),
)
