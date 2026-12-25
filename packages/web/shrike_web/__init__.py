"""The running application: sandbox, API, HTTP security and browser."""

from shrike.contracts import Manifest
from shrike.spec import FULL, StepSpec, without_server


def _no_api(manifest: Manifest, target_url: bool) -> str | None:
    found = target_url or manifest.endpoints or manifest.openapi_files or {"api", "graphql"} & set(manifest.app_types)
    return None if found else "No API endpoint or API description was found"


STEPS: tuple[StepSpec, ...] = (
    StepSpec("env.provision", "environment", "provision", "shrike_web.env_provision", "Isolated environment", modes=FULL,
             timeout_s=3600),
    StepSpec("api.contract", "api", "dynamic", "shrike_web.api_contract", "API behaviour and contract", modes=FULL,
             section="functional",
             needs_app=True, unsuitable=_no_api,
             types=frozenset({"api", "functional"})),
    StepSpec("dast.passive", "security", "dynamic", "shrike_web.dast_passive", "HTTP security configuration", modes=FULL,
             section="security",
             needs_app=True, unsuitable=without_server,
             types=frozenset({"dast", "web"})),
    StepSpec("dast.zap", "security", "dynamic", "shrike_web.dast_zap", "OWASP ZAP baseline", modes=FULL, section="security",
             timeout_s=3600,
             needs_app=True, unsuitable=without_server,
             types=frozenset({"dast", "web"})),
    StepSpec("ui.browser", "browser", "dynamic", "shrike_web.ui_browser", "Browser and accessibility checks", modes=FULL,
             section="ui",
             needs_app=True, unsuitable=without_server,
             types=frozenset({"web", "accessibility", "functional"})),
    # Last, so that a defect that an earlier step has reported is not reported twice.
    StepSpec("access.control", "api", "dynamic", "shrike_web.access_control", "Access rules between accounts", modes=FULL,
             section="security",
             needs_app=True, unsuitable=without_server,
             types=frozenset({"api", "web", "functional"})),
)
