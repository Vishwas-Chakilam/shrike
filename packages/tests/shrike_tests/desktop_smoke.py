"""Desktop applications: opens Python programs on a virtual screen, and checks Electron's security settings.

Electron is only read, never run. Other frameworks are reported as unsupported.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from shrike.context import StepContext
from shrike.contracts import (
    CaseStatus,
    Confidence,
    Evidence,
    Finding,
    FindingKind,
    FindingStatus,
    Severity,
    StepResult,
    StepStatus,
    TestCase,
    fingerprint_of,
)
from shrike.paths import real
from shrike.sandbox import Sandbox, tail
from shrike_tests import runners
from shrike_tests.runners import ReportError, join, parent, read_json, read_text, table

AGENT = "desktop"
MAX_SCREENSHOT = 20 * 1024 * 1024
PYTHON_GUI = {
    "Tkinter": re.compile(r"^\s*(?:import|from)\s+(?:tkinter|customtkinter|ttkbootstrap)\b", re.MULTILINE),
    "Qt": re.compile(r"^\s*(?:import|from)\s+(?:PySide6|PyQt6|PySide2|PyQt5)\b", re.MULTILINE),
    "wxPython": re.compile(r"^\s*(?:import|from)\s+wx\b", re.MULTILINE),
    "Kivy": re.compile(r"^\s*(?:import|from)\s+kivy\b", re.MULTILINE),
}
RUNNABLE = {"Tkinter", "Qt"}
MAIN_LOOP = re.compile(r"\.mainloop\(|\.exec_?\(")
TESTS = re.compile(r"(?:^|/)(?:tests?|__tests__|docs|examples)/|(?:^|/)test_|\.(?:test|spec)\.")
QT_LIBRARIES = ("libdbus-1-3 libegl1 libfontconfig1 libgl1 libglib2.0-0 libxcb-cursor0 libxcb-icccm4 libxcb-image0 "
                "libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 libxcb-shape0 libxcb-xinerama0 libxcb-xkb1 "
                "libxkbcommon-x11-0")
DOCKERFILE = """FROM {image}
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core scrot tk x11-utils xvfb {extra} \\
  && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --prefer-binary -r /tmp/requirements.txt
"""
# Starts a virtual screen and the program, waits for a visible window, and takes a screenshot.
DRIVER = '''\
import json, os, re, subprocess, sys, time

WAIT, STAY = 20, 4
screen = subprocess.Popen(["Xvfb", ":99", "-screen", "0", "1280x800x24", "-nolisten", "tcp"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
os.environ["DISPLAY"] = ":99"


def xwininfo(*arguments):
    return subprocess.run(["xwininfo", *arguments], capture_output=True, text=True, errors="replace").stdout


def windows():
    found = []
    for line in xwininfo("-root", "-tree").splitlines():
        match = re.match(r'\\s+(0x[0-9a-f]+) (".*"|\\(has no name\\)): .*?\\s(\\d+)x(\\d+)\\+', line)
        if match and int(match[3]) >= 20 and int(match[4]) >= 20 and "IsViewable" in xwininfo("-id", match[1]):
            found.append({"title": match[2].strip('"')[:200], "size": match[3] + "x" + match[4]})
    return found


for _ in range(50):
    if "Root window id" in xwininfo("-root", "-tree"):
        break
    time.sleep(0.2)
else:
    sys.exit("The virtual screen did not start")
with open("/tmp/app.log", "wb") as log:
    program = subprocess.Popen(sys.argv[1:], stdin=subprocess.DEVNULL, stdout=log, stderr=log)
    seen, deadline = [], time.time() + WAIT
    while not seen and program.poll() is None and time.time() < deadline:
        time.sleep(0.5)
        seen = windows()
    if seen:
        time.sleep(STAY)
        seen = windows() or seen
        subprocess.run(["scrot", "--overwrite", "/out/screen.png"], check=False)
    code = program.poll()
    if code is None:
        program.kill()
screen.kill()
with open("/tmp/app.log", encoding="utf-8", errors="replace") as log:
    text = log.read(2_000_000)[-20_000:]
with open("/out/result.json", "w", encoding="utf-8") as file:
    json.dump({"windows": seen, "exit_code": code, "log": text}, file)
'''


@dataclass
class Partial:
    status: StepStatus
    summary: str
    reason: str = ""
    findings: list[Finding] = field(default_factory=list)
    cases: list[TestCase] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)


def run(ctx: StepContext) -> StepResult:
    files = [path for path in runners.walk(ctx.target)[0] if not TESTS.search(path)]
    parts = [*_electron(ctx, files), *_python(ctx, files), *_unsupported(ctx, files)]
    if not parts:
        return StepResult(status=StepStatus.SKIPPED, summary="Not a desktop application",
                          reason="No desktop framework was found")
    order = [StepStatus.ERROR, StepStatus.FAILED, StepStatus.BLOCKED, StepStatus.COMPLETED,
             StepStatus.PASSED, StepStatus.UNSUPPORTED]
    worst = min(parts, key=lambda part: order.index(part.status))
    return StepResult(status=worst.status, summary="; ".join(part.summary for part in parts),
                      reason="; ".join(part.reason for part in parts if part.reason),
                      findings=[finding for part in parts for finding in part.findings],
                      cases=[case for part in parts for case in part.cases],
                      coverage_gaps=[gap for part in parts for gap in part.gaps])


# --- frameworks that are only recognised -----------------------------------------------------------


def _unsupported(ctx: StepContext, files: list[str]) -> list[Partial]:
    names = set()
    for path in files:
        name = PurePosixPath(path).name
        if name in {"tauri.conf.json", "Tauri.toml", "tauri.conf.json5"}:
            names.add("Tauri")
        elif name.endswith((".csproj", ".vbproj", ".fsproj")):
            text = read_text(ctx.target, path)
            names |= {label for tag, label in (("UseWPF", "WPF"), ("UseWindowsForms", "Windows Forms"))
                      if re.search(rf"<{tag}>\s*true", text, re.IGNORECASE)}
    names |= {name for name in PYTHON_GUI if name not in RUNNABLE and _gui_files(ctx, files, name)}
    return [Partial(StepStatus.UNSUPPORTED, f"{name} application found",
                    f"{name} applications cannot be started in a Linux container by this version",
                    gaps=[f"The {name} user interface was not tested"]) for name in sorted(names)]


# --- Electron --------------------------------------------------------------------------------------

COMMENT_OR_STRING = re.compile(r"""("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|//[^\n]*|/\*.*?\*/""",
                               re.DOTALL)
ON, OFF = r"\s*:\s*(?:true|!0)\b", r"\s*:\s*(?:false|!1)\b"
# rule, pattern, severity, CWE, what it allows, what to do
Rule = tuple[str, re.Pattern[str], Severity, list[str], str, str]
ELECTRON_RULES: list[Rule] = [
    ("node-integration", re.compile(rf"\bnodeIntegration{ON}"), Severity.HIGH, [],
     "Any script that runs in the window can use Node.js, so one cross-site scripting bug gives access to the computer.",
     "Remove nodeIntegration and expose the few functions the page needs through a preload script."),
    ("node-integration-extra", re.compile(rf"\bnodeIntegrationIn(?:Worker|SubFrames){ON}"), Severity.MEDIUM, [],
     "Scripts in workers or embedded frames can use Node.js.", "Remove this option."),
    ("context-isolation", re.compile(rf"\bcontextIsolation{OFF}"), Severity.HIGH, [],
     "Page scripts share objects with the preload script and can reach its privileges.",
     "Remove contextIsolation: false and use contextBridge."),
    ("sandbox", re.compile(rf"\bsandbox{OFF}"), Severity.MEDIUM, [],
     "A compromised page process is not confined by the operating system.", "Remove sandbox: false."),
    ("web-security", re.compile(rf"\bwebSecurity{OFF}"), Severity.HIGH, ["CWE-346"],
     "The same-origin policy is off, so any page in the window can read data from other sites.",
     "Remove webSecurity: false and fix cross-origin requests on the server."),
    ("insecure-content", re.compile(rf"\ballowRunningInsecureContent{ON}"), Severity.MEDIUM, ["CWE-319"],
     "Secure pages may load scripts over plain HTTP, which others on the network can change.", "Remove this option."),
    ("remote-module", re.compile(rf"\benableRemoteModule{ON}"), Severity.MEDIUM, [],
     "Page scripts can call the main process directly.", "Replace the remote module with specific IPC handlers."),
    ("webview-tag", re.compile(rf"\bwebviewTag{ON}"), Severity.LOW, [],
     "Pages can embed other pages with their own settings.", "Remove it, or check settings in will-attach-webview."),
    ("disabled-protection", re.compile(r"appendSwitch\(\s*[\"'](?:disable-web-security|no-sandbox|"
                                       r"disable-site-isolation-trials)[\"']"), Severity.MEDIUM, [],
     "A browser protection is switched off for the whole application.", "Remove the switch."),
    ("plain-http", re.compile(r"\bloadURL\(\s*[\"'`]http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])"), Severity.HIGH,
     ["CWE-319"], "The window loads its page over plain HTTP, so others on the network can replace it.",
     "Load the page over HTTPS, or ship it with the application."),
    ("remote-page", re.compile(r"\bloadURL\(\s*[\"'`]https://"), Severity.LOW, [],
     "The window shows remote content, so the web site's security becomes part of the application's.",
     "Keep all Electron protections on for this window and limit navigation to known sites."),
]
# Setting, first major version where its default is safe, and the rule that explains it.
DEFAULTS = (("contextIsolation", 12, "context-isolation"), ("nodeIntegration", 5, "node-integration"),
            ("sandbox", 20, "sandbox"))


def _without_comments(text: str) -> str:
    """Blank comments out but keep line numbers. Strings stay, because `//` is common in URLs."""
    def blank(match: re.Match[str]) -> str:
        return match.group(1) or re.sub(r"[^\n]", " ", match.group(0))

    return COMMENT_OR_STRING.sub(blank, text)


def _electron(ctx: StepContext, files: list[str]) -> list[Partial]:
    spec = ""
    for path in files:
        if PurePosixPath(path).name == "package.json":
            data = read_json(ctx.target, path)
            spec = spec or str({**table(data.get("dependencies")), **table(data.get("devDependencies"))
                                }.get("electron", ""))
    if not spec:
        return []
    part = Partial(StepStatus.COMPLETED, "Electron security settings were read",
                   gaps=["The Electron application was not started; only its settings were checked"])
    number = re.search(r"\d+", spec)
    version = int(number.group()) if number else None
    if version is None:
        part.gaps.append(f"The Electron version ({spec[:40]}) is unknown, so insecure defaults were not checked")
    rules = {rule[0]: rule for rule in ELECTRON_RULES}
    windows = 0
    for path in files:
        if not re.search(r"\.[cm]?[jt]sx?$", path) or path.endswith(".min.js"):
            continue
        text = _without_comments(read_text(ctx.target, path))
        if "ELECTRON_DISABLE_SECURITY_WARNINGS" in text:
            part.gaps.append(f"{path} hides Electron's own security warnings")
        if not re.search(r"\bBrowserWindow\b|\bBrowserView\b|\bwebPreferences\b|\bappendSwitch\b", text):
            continue
        for rule in ELECTRON_RULES:
            for match in rule[1].finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                part.findings.append(_setting(ctx, rule, path, line, text, f"Electron: {rule[0]} is insecure"))
        for window in re.finditer(r"\bnew\s+BrowserWindow\s*\(", text):
            windows += 1
            for setting, safe_since, name in DEFAULTS:
                if version is not None and version < safe_since and not re.search(rf"\b{setting}\b", text):
                    line = text.count("\n", 0, window.start()) + 1
                    part.findings.append(_setting(ctx, rules[name], path, line, text, f"Electron: {setting} is not set, "
                                                  f"and version {version} is insecure by default"))
    if not windows:
        part.gaps.append("No window is created in a file Shrike could read, so its settings are unknown")
    if part.findings:
        part.status = StepStatus.FAILED
    part.summary += f": {len(part.findings)} insecure"
    return [part]


def _setting(ctx: StepContext, rule: Rule, path: str, line: int, text: str, title: str) -> Finding:
    name, _, severity, cwe, impact, advice = rule
    code = text.splitlines()[line - 1].strip()[:300]
    identity = fingerprint_of("desktop.electron", name, path, title, code)
    return Finding(fingerprint=identity, kind=FindingKind.SECURITY, category="DESKTOP", title=title, severity=severity,
                   confidence=Confidence.HIGH, scanner="shrike-electron", rule_id=f"electron-{name}", file=path,
                   line=line, cwe=cwe, impact=impact, recommendation=advice,
                   evidence=[ctx.evidence("source", f"{path}:{line}", f"desktop_smoke/{identity[:12]}.txt",
                                          f"{path}:{line}\n{code}\n")])


# --- Python programs -------------------------------------------------------------------------------


def _gui_files(ctx: StepContext, files: list[str], framework: str) -> list[str]:
    return [path for path in files if path.endswith(".py")
            and PYTHON_GUI[framework].search(read_text(ctx.target, path))]


def _python(ctx: StepContext, files: list[str]) -> list[Partial]:
    parts = []
    for framework in sorted(RUNNABLE):
        candidates = [path for path in _gui_files(ctx, files, framework)
                      if MAIN_LOOP.search(read_text(ctx.target, path))]
        if candidates:
            # The program's own start file is usually named so; otherwise the one nearest the top.
            candidates.sort(key=lambda path: (PurePosixPath(path).stem not in {"__main__", "main", "app"},
                                              path.count("/"), path))
            part = _open(ctx, files, framework, candidates[0])
            if len(candidates) > 1:
                part.gaps.append(f"{len(candidates) - 1} other {framework} program(s) were not started")
            parts.append(part)
        elif _gui_files(ctx, files, framework):
            parts.append(Partial(StepStatus.UNSUPPORTED, f"{framework} code found",
                                 f"No file starts a {framework} event loop, so there is nothing to open",
                                 gaps=[f"The {framework} user interface was not tested"]))
    return parts


def _open(ctx: StepContext, files: list[str], framework: str, path: str) -> Partial:
    roots = {parent(item) for item in files if PurePosixPath(item).name in runners.PYTHON_ROOTS} | {"."}
    root = parent(path)
    while root not in roots:
        root = parent(root)
    deps = runners.python_dependencies(ctx.target, root, files)
    try:
        image = build_image(ctx, AGENT, framework, deps)
    except runners.InstallError as error:
        return Partial(StepStatus.BLOCKED if error.blocked else StepStatus.ERROR, f"{path} was not opened",
                       runners.clean(str(error)), gaps=[*deps.gaps, f"The user interface of {path} was not tested"])
    output = runners.fresh_dir(ctx, f"output/{AGENT}")
    ctx.store.save_text(ctx.scan_id, "support/shrike_desktop.py", DRIVER)
    inner = path if root == "." else path.removeprefix(f"{root}/")
    command = ["python", inner]
    if runners.has_file(ctx.target, join(parent(path), "__init__.py")):
        module = inner.removesuffix(".py").removesuffix("/__main__").removeprefix("src/").replace("/", ".")
        command = ["python", "-m", module]
    sandbox = Sandbox(ctx.gateway, AGENT)
    try:
        ran = sandbox.run(
            f"{AGENT}-smoke", image,
            ["sh", "-c", runners.RUN, "shrike", root, "no", "python", "/shrike/shrike_desktop.py", *command],
            f"Open {path} on a virtual screen, without network access", user=runners.container_user(),
            env=runners.environment({"PYTHONPATH": runners.python_path(root)}), timeout_s=120,
            mounts=[(real(ctx.target), "/src", True), (real(ctx.run_dir) / "support", "/shrike", True),
                    (output, "/out", False)])
    finally:
        sandbox.docker(["image", "rm", "--force", image], "Remove the image that was built for this check")
    not_tested = [*deps.gaps, f"The user interface of {path} was not tested"]
    try:
        if ran.timed_out or ran.exit_code:
            raise ReportError("the virtual screen or the program did not finish: "
                              + (tail(ran.stderr_path, 300).strip() or f"exit code {ran.exit_code}"))
        result = json.loads(runners.read_output(output, "result.json"))
        windows, code, log = result["windows"], result["exit_code"], str(result["log"])
    except (ReportError, json.JSONDecodeError, KeyError, TypeError) as error:
        return Partial(StepStatus.ERROR, f"{path} could not be checked", runners.clean(str(error)), gaps=not_tested)
    evidence = [ctx.evidence("container_log", f"Output of {path}", "desktop_smoke/output.txt", runners.clean(log))]
    if picture := _screenshot(ctx, output):
        evidence.append(picture)
    last = runners.clean(next((line for line in reversed(log.splitlines()) if line.strip()), "no message"))[:300]
    if code and re.search(r"ModuleNotFoundError|ImportError", last):
        return Partial(StepStatus.ERROR, f"{path} could not start", last, gaps=not_tested)
    return _judge(path, windows, code, last, evidence, deps.gaps)


def _judge(path: str, windows: list[dict[str, str]], code: int | None, last: str, evidence: list[Evidence],
           gaps: list[str]) -> Partial:
    titles = runners.clean(", ".join(f"{str(w.get('title'))!r} ({w.get('size')})" for w in windows))[:300]
    checks: list[tuple[str, str, bool, str]] = [
        ("window", "A window appears", bool(windows), titles or f"No visible window; the last output was: {last}"),
        ("alive", "The program keeps running", code is None,
         "Still running when the check ended" if code is None else f"Ended with exit code {code}: {last}")]
    part = Partial(StepStatus.PASSED, f"{path} was opened on a virtual screen",
                   gaps=[*gaps, "Only start-up was checked: no button, menu or form was used"])
    for name, title, good, detail in checks:
        identity = fingerprint_of("desktop.smoke", path, name)
        part.cases.append(TestCase(case_id=f"DESK-{identity[:10]}", title=f"{path}: {title}", category="ui",
                                   status=CaseStatus.PASSED if good else CaseStatus.FAILED, detail=detail,
                                   evidence=evidence))
    failed = [check for check in checks if not check[2]]
    if failed:
        # One cause, one finding: a crash also explains a missing window.
        crashed = code is not None
        part.status = StepStatus.FAILED
        part.findings.append(Finding(
            fingerprint=fingerprint_of("desktop.smoke", path), kind=FindingKind.FUNCTIONAL, category="UI",
            title=f"{path} {'stops during start-up' if crashed else 'opens no window'}", evidence=evidence,
            severity=Severity.HIGH if code else Severity.MEDIUM, file=path, scanner="shrike-desktop",
            confidence=Confidence.HIGH if code else Confidence.MEDIUM, status=FindingStatus.VERIFIED,
            status_reason="Observed on a virtual screen in an isolated container without network access",
            rule_id="desktop-start", impact=failed[-1][3],
            recommendation="Start the program on a clean computer and handle whatever is missing there."))
    return part


def build_image(ctx: StepContext, agent: str, framework: str, deps: runners.Dependencies) -> str:
    """Build the image with a virtual screen, unless this exact one exists. Lets ApprovalRequired propagate.

    The build context holds only a generated Dockerfile and package list, never the source code.
    """
    files = {"Dockerfile": DOCKERFILE.format(image=runners.PYTHON_IMAGE, extra=QT_LIBRARIES if framework == "Qt" else ""),
             "requirements.txt": deps.files.get("requirements.txt", "")}
    key = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    sandbox = Sandbox(ctx.gateway, agent)
    image = f"{sandbox.name('desktop')}:{key[:12]}"
    if sandbox.docker(["image", "inspect", "--format", "{{.Id}}", image], "Look for the desktop image").exit_code == 0:
        return image
    if ctx.config.scan.offline:
        raise runners.InstallError("The desktop image must be downloaded but scan.offline is set", blocked=True)
    folder = runners.fresh_dir(ctx, f"build/desktop-{key[:12]}")
    for name, content in files.items():
        (folder / name).write_text(content, encoding="utf-8", newline="")
    packages = ", ".join(deps.names) or "none"
    built = sandbox.build(image, folder,
                          f"Build an image with a virtual screen for {framework}. Downloads Debian packages, and these "
                          f"Python packages: {packages}", timeout_s=1500)
    if built.exit_code:
        raise runners.InstallError(f"The desktop image could not be built: {tail(built.stderr_path, 300).strip()}")
    return image


def _screenshot(ctx: StepContext, folder: Path) -> Evidence | None:
    """Copy the picture the container wrote, after checking that it is one."""
    try:
        data = runners.read_output_bytes(folder, "screen.png", MAX_SCREENSHOT)
    except ReportError:
        return None
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    target = ctx.run_dir / "evidence" / "desktop_smoke" / "screen.png"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return Evidence(kind="screenshot", summary="The virtual screen after start-up",
                    artifact="evidence/desktop_smoke/screen.png", sha256=hashlib.sha256(data).hexdigest())
