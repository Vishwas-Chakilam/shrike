"""Exactly which programs may run on the host, with which flags. Anything not listed here is denied."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from shrike.contracts import Action


class Arg(Enum):
    NONE = "none"          # boolean flag
    TEXT = "text"          # free value (never a path into the host)
    READ = "read"          # path that must be inside the target, the run dir or Shrike's package
    WRITE = "write"        # path that must be inside the run dir
    IMAGE = "image"        # a saved container image, directly in <run dir>/images
    POLICY = "policy"      # a file Shrike wrote in <run dir>/scanners or ships; NEVER the project's. "" disables loading


@dataclass(frozen=True)
class ToolSpec:
    executable: str
    commands: tuple[tuple[str, ...], ...]  # permitted leading words; () means none
    flags: dict[str, Arg]
    required: tuple[str, ...] = ()         # flags that must be present
    env: tuple[str, ...] = ()              # variable names a request may set
    positional: Arg = Arg.READ
    action: Action = Action.RUN_STATIC_SCANNER


N, T, R, W, P = Arg.NONE, Arg.TEXT, Arg.READ, Arg.WRITE, Arg.POLICY

TOOLS: dict[str, ToolSpec] = {
    "semgrep": ToolSpec(
        "semgrep", (("scan",),),  # no version commands here: `shrike doctor` does that itself
        {"--config": P, "--json": N, "--output": W, "--metrics": T, "--disable-nosem": N, "--no-git-ignore": N,
         "--disable-version-check": N, "--timeout": T, "--jobs": T, "--max-target-bytes": T, "--exclude": T,
         "--quiet": N, "--x-ignore-semgrepignore-files": N, "--project-root": R},
        # Without this Semgrep calls git in the project, and .git/config can make git run any command.
        required=("--no-git-ignore", "--config", "--metrics", "--disable-nosem"),
        env=("PYTHONUTF8", "SEMGREP_ENABLE_VERSION_CHECK", "SEMGREP_SEND_METRICS")),
    "gitleaks": ToolSpec(
        # No "git" subcommand: it runs git inside the project, whose .git/config can name commands to execute.
        "gitleaks", (("dir",),),
        {"--config": P, "--report-format": T, "--report-path": W, "--redact": N, "--exit-code": T,
         "--ignore-gitleaks-allow": N, "--gitleaks-ignore-path": P, "--no-banner": N, "--no-color": N,
         "--max-target-megabytes": T, "--timeout": T, "--log-level": T},
        # Without these the project's own files decide what is reported.
        required=("--config", "--gitleaks-ignore-path", "--ignore-gitleaks-allow", "--redact")),
    "trivy": ToolSpec(
        "trivy", (("fs",),),
        {"--config": P, "--scanners": T, "--format": T, "--output": W, "--ignorefile": P, "--secret-config": P,
         "--skip-dirs": T, "--skip-version-check": N, "--disable-telemetry": N, "--quiet": N, "--timeout": T,
         "--offline-scan": N, "--skip-db-update": N, "--skip-java-db-update": N, "--skip-check-update": N,
         "--exit-code": T, "--show-suppressed": N, "--include-dev-deps": N,
         "--misconfig-scanners": T},
        required=("--config", "--ignorefile"),
        # Terraform modules name their own download URLs. These switch off git and proxy everything to nowhere.
        env=("GIT_ALLOW_PROTOCOL", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")),
    "osv-scanner": ToolSpec(
        "osv-scanner", (("scan", "source"),),
        {"--recursive": N, "--no-ignore": N, "--config": P, "--format": T, "--output-file": W, "--verbosity": T,
         "--offline": N, "--allow-no-lockfiles": N, "--all-packages": N, "--no-resolve": N, "--x-exclude": T,
         "--lockfile": R},
        required=("--config", "--no-ignore")),
}

# Subcommands that need other rules than the rest of their program. These replace the entry in TOOLS.
SUBCOMMANDS: dict[tuple[str, str], ToolSpec] = {
    # Reads one saved file. With an image name instead, Trivy would talk to Docker or a registry on its own, so names
    # are refused (`positional`). The cache is spelled out here because its other values are network addresses.
    ("trivy", "image"): ToolSpec(
        "trivy", (("image", "--cache-backend", "memory"),),
        {"--input": Arg.IMAGE, "--scanners": T, "--config": P, "--ignorefile": P, "--format": T, "--output": W,
         "--timeout": T, "--offline-scan": N, "--skip-db-update": N, "--skip-java-db-update": N,
         "--skip-version-check": N, "--disable-telemetry": N},
        required=("--input", "--config", "--ignorefile"), positional=Arg.NONE),
}

# Images Shrike itself uses. Pulling these needs no approval; anything else does.
# Pinned by content, so a scan always runs the image that was tested. `scripts/image_digests.py` finds newer ones.
GITLEAKS_IMAGE = ("ghcr.io/gitleaks/gitleaks:v8.30.1"
                  "@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f")
PYTHON_IMAGE = ("python:3.12-slim"
                "@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76")
NODE_IMAGE = ("node:22-slim"
              "@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e")
ZAP_IMAGE = ("ghcr.io/zaproxy/zaproxy:stable"
             "@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c")
# Has Playwright and Chromium. Microsoft's /python image has browsers but no Playwright package.
PLAYWRIGHT_IMAGE = ("mcr.microsoft.com/playwright/mcp:v0.0.88"
                    "@sha256:e2b408bd18452f9fcdbdda0d00c8377c430aaa6525cdc647e06557e4ec240fd3")
TOOL_IMAGES = {GITLEAKS_IMAGE, PYTHON_IMAGE, NODE_IMAGE, ZAP_IMAGE, PLAYWRIGHT_IMAGE}
