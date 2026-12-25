"""Static analysis: code, secrets, dependencies, infrastructure and AI code."""

from shrike.contracts import Manifest
from shrike.spec import FULL, StepSpec, without_server


def _no_image(manifest: Manifest, target_url: bool) -> str | None:
    if target_url:
        return "A URL was given, so the images behind it are not available to Shrike"
    return without_server(manifest, target_url)


STEPS: tuple[StepSpec, ...] = (
    StepSpec("sast.builtin", "security", "static", "shrike_static.sast_builtin", "Built-in Python checks", section="security",
             optional=False,
             types=frozenset({"sast"})),
    StepSpec("sast.semgrep", "security", "static", "shrike_static.sast_semgrep", "Semgrep static analysis", section="security",
             optional=False,
             types=frozenset({"sast"})),
    StepSpec("secrets.gitleaks", "security", "static", "shrike_static.secrets_gitleaks", "Secret scanning", section="security",
             optional=False,
             types=frozenset({"secrets"})),
    StepSpec("secrets.history", "security", "static", "shrike_static.secrets_history", "Secrets in git history", modes=FULL,
             section="security", optional=False,
             types=frozenset({"secrets"})),
    StepSpec("sca.osv", "security", "static", "shrike_static.sca_osv", "Dependency vulnerabilities (OSV)", section="security",
             optional=False,
             types=frozenset({"sca"})),
    StepSpec("sca.trivy", "security", "static", "shrike_static.sca_trivy", "Dependency vulnerabilities (Trivy)",
             section="security", optional=False,
             types=frozenset({"sca"})),
    StepSpec("infra.trivy", "security", "static", "shrike_static.infra_trivy", "Infrastructure and container configuration",
             section="security", optional=False,
             types=frozenset({"iac"})),
    StepSpec("ai.review", "security", "static", "shrike_static.ai_review", "AI and agent security", modes=FULL,
             section="security",
             types=frozenset({"ai", "sast"})),
    StepSpec("image.scan", "security", "dynamic", "shrike_static.image_scan", "Container image vulnerabilities", modes=FULL,
             section="security", needs_app=True, unsuitable=_no_image,
             types=frozenset({"container"})),  # not "sca": that would start the application for a dependency check
)
