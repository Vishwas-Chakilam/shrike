"""Which licences deserve a finding. The user may change it in $SHRIKE_HOME/licenses.yaml; the scanned project never can."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import Field, field_validator

from shrike.contracts import Model, Severity
from shrike.discovery.files import read_regular
from shrike_supply.spdx import Class, simplify

FILE = "licenses.yaml"
MAX_BYTES = 256 * 1024
# For a proprietary product that is given to others. Medium, so that a licence alone does not fail a build by default.
DEFAULT: dict[Class, Severity | Literal["none"]] = {
    Class.STRONG: Severity.MEDIUM, Class.NETWORK: Severity.MEDIUM, Class.RESTRICTED: Severity.MEDIUM}


class PolicyError(ValueError):
    pass


class Policy(Model):
    findings: dict[Class, Severity | Literal["none"]] = Field({}, description="Severity per class, or none. "
                                                                            "Classes left out keep their default")
    dev_dependencies: bool = Field(False, description="Also report packages used only for development")
    classes: dict[str, Class] = Field({}, description="Your own class for a licence name")
    accepted: dict[str, str] = Field({}, description="Packages you have reviewed, as ecosystem/name, with the reason")

    @field_validator("classes")
    @classmethod
    def _names(cls, value: dict[str, Class]) -> dict[str, Class]:
        return {simplify(name): kind for name, kind in value.items()}

    @field_validator("accepted")
    @classmethod
    def _reasons(cls, value: dict[str, str]) -> dict[str, str]:
        if any(not reason.strip() or "/" not in name for name, reason in value.items()):
            raise ValueError("write each package as ecosystem/name, for example npm/left-pad, and give a reason")
        return {name.lower(): reason.strip() for name, reason in value.items()}

    def severity(self, kind: Class) -> Severity | None:
        chosen = (DEFAULT | self.findings).get(kind, "none")
        return chosen if isinstance(chosen, Severity) else None


def load_policy(home: Path) -> tuple[Policy, bool]:
    """The policy, and whether it is the user's own. A file that cannot be used is an error, never the default."""
    path = home / FILE
    if not path.exists() and not path.is_symlink():
        return Policy(), False
    try:
        return Policy.model_validate(yaml.safe_load(read_regular(path, MAX_BYTES).decode("utf-8-sig")) or {}), True
    except (OSError, ValueError, yaml.YAMLError, RecursionError) as error:
        raise PolicyError(f"{path} cannot be used: {' '.join(str(error).split())[:400]}") from error
