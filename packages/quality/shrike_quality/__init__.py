"""API fuzzing, and what changed since the last scan."""

from shrike.contracts import Manifest
from shrike.spec import DEEP, StepSpec


def _no_own_api(manifest: Manifest, target_url: bool) -> str | None:
    if target_url:
        return "Unusual input is sent only to Shrike's own copy of the application, never to --target-url"
    found = manifest.openapi_files or manifest.endpoints or {"api", "graphql"} & set(manifest.app_types)
    return None if found else "No API endpoint or API description was found"


STEPS: tuple[StepSpec, ...] = (
    StepSpec("quality.robustness", "quality", "dynamic", "shrike_quality.robustness", "API robustness", modes=DEEP,
             section="functional", needs_app=True, unsuitable=_no_own_api, alone=True, types=frozenset({"fuzz", "api"})),
    StepSpec("quality.regression", "quality", "verify", "shrike_quality.regression", "Changes since the last scan",
             section="functional", types=frozenset({"regression"})),
)
COMMANDS = {"compare": "shrike_quality.command:app"}
