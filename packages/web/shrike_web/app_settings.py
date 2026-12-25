"""Settings the application needs and Shrike does not have.

Shrike makes up passwords and keys, and leaves out what it cannot guess. If the application cannot start that way, the
user is asked once, by name. The values come from the user's terminal, as SHRIKE_APP_<name>. They are read again
whenever they are needed, and go nowhere but into the environment of the running application.
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Iterable

from shrike.config import ConfigError, resolve
from shrike.context import StepContext
from shrike.contracts import Action, Model
from shrike.gateway import Denied
from shrike.redaction import MIN_SECRET, register_secret
from shrike_web import provisioning as p

PREFIX = "SHRIKE_APP_"
STATE = "app_settings"
SHOWN = 20
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,63}")
# Short words and numbers under a harmless name. Masking "production" everywhere would only spoil the report.
PLAIN = re.compile(r"[a-z]{1,16}|\d{1,6}")
UPPER = r"([A-Z][A-Z0-9_]{2,63})\b"
NAMED = (
    re.compile(rf"KeyError: '{UPPER}'"),
    re.compile(rf"\b{UPPER}[^\n]{{0,30}}\b(?:is required|is not set|not set|must be set|is missing|required)"),
    re.compile(rf"(?i:environment variables?|env vars?|missing|undefined)[ \t]*[:=\"'` ][ \t\"'`]*{UPPER}"),
)
PYDANTIC = re.compile(r"^(\w{2,64})\r?\n[ \t]+Field required", re.MULTILINE)


class AppSettings(Model):
    """Names only, never values."""

    asked: list[str] = []
    variables: list[str] = []  # the user's variables that were handed to the application


def load(ctx: StepContext) -> AppSettings:
    return ctx.load(STATE, AppSettings) or AppSettings()


def named_in(log: str, known: Iterable[str]) -> list[str]:
    """Settings that a log says are missing. The log is untrusted: this only decides which names the user is shown."""
    names = {name.upper(): name for name in known}
    found = [match[1] for pattern in NAMED for match in pattern.finditer(log)]
    kept = [name for name in found if name in names or "_" in name]  # not "ERROR ... is required"
    kept += [names[match[1].upper()] for match in PYDANTIC.finditer(log) if match[1].upper() in names]
    return list(dict.fromkeys(kept))[:SHOWN]


def ask(ctx: StepContext, missing: list[str], synthetic: p.Synthetic) -> None:
    """Pause the scan with one question. Without a person to answer, the caller reports the step as blocked."""
    state = load(ctx)
    if not missing or state.asked or not ctx.config.scan.interactive:
        return
    others = sorted((synthetic.made_up | synthetic.withheld) - set(missing))
    state.asked = [name for name in [*missing, *others] if NAME.fullmatch(name)][:SHOWN]
    ctx.save(STATE, state)
    _confirm(ctx, state.asked)


def _confirm(ctx: StepContext, asked: list[str]) -> None:
    ctx.gateway.confirm("environment", Action.PROVIDE_CREDENTIALS, (
        f"The application did not start without real values for some of these settings: {', '.join(asked)}. To supply "
        f"them, stop this scan with Ctrl+C, set {PREFIX}<name> in your terminal for each one you have (a test value, "
        f"never a production one, or an openbao: reference), run: shrike resume {ctx.scan_id}, and approve. "
        "Only the application's containers get them, and those have no internet access. Deny to go on without them"))


def supplied(ctx: StepContext, declared: Iterable[str], gaps: list[str]) -> dict[str, str]:
    """Values the user set for settings this project uses. Handing them over needs the user's permission."""
    state = load(ctx)
    names = sorted(name for name in {*declared, *state.asked} if NAME.fullmatch(name) and os.environ.get(PREFIX + name))
    if not names and not state.asked:
        return {}
    try:
        if state.asked:
            _confirm(ctx, state.asked)
        else:
            ctx.gateway.confirm("environment", Action.PROVIDE_CREDENTIALS, "Give the application, which has no internet "
                                f"access, these settings from your terminal: {', '.join(PREFIX + n for n in names)}")
    except Denied as error:
        gaps.append(f"Settings from your terminal were not used: {error}")
        return {}
    values = {}
    for name in names:
        try:
            value = resolve(os.environ[PREFIX + name]) or ""
        except ConfigError as error:
            gaps.append(f"{PREFIX}{name} could not be used: {error}")
            continue
        if len(value) < MIN_SECRET and p.Synthetic.is_secret(name):
            gaps.append(f"{PREFIX}{name} was not used: Shrike cannot mask values shorter than {MIN_SECRET} characters")
            continue
        remember(name, value)
        values[name] = value
    ctx.save(STATE, state.model_copy(update={"variables": [PREFIX + name for name in values]}))
    if values:
        gaps.append(f"The application ran with settings you supplied: {', '.join(values)}")
    return values


def remember(name: str, value: str) -> None:
    """Mask the value everywhere from now on, also as part of a command line and line by line."""
    if PLAIN.fullmatch(value) and not p.Synthetic.is_secret(name):
        return
    register_secret(value)
    register_secret(subprocess.list2cmdline([value + " "])[1:-2])  # the space forces the quotes that are cut off here
    for line in value.splitlines():
        register_secret(line)


HINT = f"To supply one, set {PREFIX}<name> to a test value or an openbao: reference before the scan"


def _listed(names: Iterable[str]) -> str:
    shown = sorted(names)
    return ", ".join(shown[:SHOWN]) + (f" and {len(shown) - SHOWN} more" if len(shown) > SHOWN else "")


def needs(missing: list[str]) -> str:
    return f"It needs these settings: {_listed(missing)}. {HINT}"


def guessed(synthetic: p.Synthetic) -> list[str]:
    """The coverage gap for an application that started without its real settings."""
    parts = [f"{label}: {_listed(names)}" for label, names in (
        ("left empty", synthetic.withheld), ("made up", synthetic.made_up - synthetic.withheld)) if names]
    text = (f"Settings of the application that Shrike does not have were {'; '.join(parts)}. What depends on the real "
            f"values, such as an outside service, was not tested. {HINT}")
    return [text] if parts else []
