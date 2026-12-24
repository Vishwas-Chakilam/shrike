"""Dockerfiles, Kubernetes, Terraform and similar through Trivy, plus Shrike's own checks for Compose files,
which Trivy does not cover."""

from __future__ import annotations

import re
import shutil
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from shrike.context import StepContext
from shrike.contracts import Confidence, Evidence, Finding, Severity, StepResult, StepStatus
from shrike.paths import real
from shrike_static.scanning import (
    INSTALLED,
    MAX_FILE_BYTES,
    Fingerprints,
    ToolFailure,
    Tree,
    crashed,
    failure,
    finished,
    line_text,
    listed,
    mask,
    neutral,
    output_evidence,
    read_text,
    relative_path,
    run_tool,
    severity_of,
    source_evidence,
    walk,
)

STEP = "infra.trivy"
TITLE = "Infrastructure configuration"
DOCKERFILE = re.compile(r"(?i)(?:^|/)(?:(?:docker|container)file(?:\.[^/]+)?|[^/]+\.(?:docker|container)file)$")
COMPOSE = re.compile(r"(?i)(?:^|/)(?:docker-)?compose(?:[.-][^/]*)?\.ya?ml$")
TERRAFORM = re.compile(r"(?i)\.(?:tf|tofu)(?:\.json)?$")
SUPPORTING = re.compile(r"(?i)\.(?:tf|tofu|tfvars|ya?ml|json|tpl|toml)$")
KUBERNETES = re.compile(r"(?m)^\s*[\"']?apiVersion[\"']?\s*:")
CLOUDFORMATION = re.compile(r"AWSTemplateFormatVersion|[\"']?Type[\"']?\s*:\s*[\"']?AWS::")
INLINE_IGNORE = re.compile(r"(?i)\b(trivy|tfsec):ignore")
MAX_COMPOSE_BYTES = 1024 * 1024
# Terraform names its own module sources, and Trivy downloads them (with the host's git) even when told to stay
# offline. Checks need no network at all here, so cut it off.
NO_NETWORK = {"GIT_ALLOW_PROTOCOL": "none", "HTTP_PROXY": "http://127.0.0.1:9",
              "HTTPS_PROXY": "http://127.0.0.1:9", "NO_PROXY": ""}


def configuration_files(ctx: StepContext, tree: Tree) -> list[str]:
    """Files Trivy should have an opinion about."""
    found = []
    for name in tree.files:
        if DOCKERFILE.search(name) or TERRAFORM.search(name):
            found.append(name)
        elif re.search(r"(?i)\.(?:ya?ml|json)$", name) and not COMPOSE.search(name):
            text = read_text(ctx, name)
            if (KUBERNETES.search(text) and "kind" in text) or CLOUDFORMATION.search(text):
                found.append(name)
    return found


# --- Trivy -----------------------------------------------------------------------------------------


def _trivy(ctx: StepContext, name: str, target: Path) -> tuple[list[dict[str, Any]], str]:
    report = run_tool(ctx, "trivy", [
        "fs", "--scanners", "misconfig", "--config", "", "--ignorefile", neutral(ctx, "trivyignore-infra"),
        "--format", "json", "--disable-telemetry", "--skip-version-check", "--skip-check-update", "--offline-scan",
        "--timeout", "20m", *(f"--skip-dirs=**/{name}" for name in INSTALLED),
    ], "--output", name, "Check infrastructure configuration", {0}, target=target, env=NO_NETWORK)
    if report.data is None:
        raise crashed("trivy", report)
    results = [item for item in report.data.get("Results") or [] if item.get("Class") == "config"]
    return results, report.stderr


def _without_ignores(ctx: StepContext, tree: Tree) -> tuple[Path, list[str]]:
    """Copy the configuration files with inline ignore comments disarmed. Trivy has no switch for them.

    The text keeps its length, so reported lines still match the original. The caller deletes the copy.
    """
    copy, failed = real(ctx.run_dir / "scanners" / "iac"), []
    shutil.rmtree(copy, ignore_errors=True)
    copy.mkdir(parents=True)
    for name in tree.files:
        if not (SUPPORTING.search(name) or DOCKERFILE.search(name)):
            continue
        source = ctx.target / name
        try:
            if source.stat().st_size > MAX_FILE_BYTES:
                continue  # already listed as a gap
            data = re.sub(rb"(?i)\b(trivy|tfsec):ignore", rb"\1_ignore", source.read_bytes())
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            (copy / name).write_bytes(data)
        except OSError:
            failed.append(name)
    return copy, failed


def _trivy_findings(ctx: StepContext, results: list[dict[str, Any]], output: Evidence) -> dict[str, Finding]:
    found, fingerprints = {}, Fingerprints()
    for result in results:
        for item in result.get("Misconfigurations") or []:
            name = relative_path(ctx, result["Target"])
            if item.get("Status") != "FAIL" or name is None:
                continue
            line = (item.get("CauseMetadata") or {}).get("StartLine") or None
            fingerprint = fingerprints("iac", item["ID"], name, line_text(ctx, name, line))
            found[fingerprint] = Finding(
                fingerprint=fingerprint, category="IAC", title=item["Title"], severity=severity_of(item["Severity"]),
                confidence=Confidence.HIGH, scanner="trivy", rule_id=item["ID"], file=name, line=line,
                owasp=["A05:2021 - Security Misconfiguration"], impact=item.get("Description") or item["Message"],
                recommendation=item.get("Resolution") or "",
                evidence=[*source_evidence(ctx, STEP, fingerprint, name, line), output])
    return found


# --- Compose ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    title: str
    severity: Severity
    cwe: str
    impact: str
    fix: str


RULES = {
    "SHC001": Rule("Compose service runs privileged", Severity.HIGH, "CWE-250",
                   "A privileged container has nearly full control of the host.",
                   "Remove privileged: true and add only the capabilities the service needs."),
    "SHC002": Rule("Compose service mounts the container engine socket", Severity.HIGH, "CWE-250",
                   "Whoever controls this container can start others and take over the host.",
                   "Remove the socket mount, or put a proxy that allows only the needed calls in front of it."),
    "SHC003": Rule("Compose service shares a host namespace", Severity.MEDIUM, "CWE-668",
                   "Sharing the host's network, process or IPC namespace removes isolation from the host.",
                   "Use the default namespaces and publish only the ports that are needed."),
    "SHC004": Rule("Compose service adds a powerful capability", Severity.HIGH, "CWE-250",
                   "This capability can be used to escape the container or tamper with the host.",
                   "Drop all capabilities and add back only harmless ones that are required."),
    "SHC005": Rule("Compose service disables a security profile", Severity.MEDIUM, "CWE-693",
                   "Without seccomp, AppArmor or SELinux a kernel or container bug is easier to exploit.",
                   "Remove the unconfined or disabled setting and use the default profile."),
    "SHC006": Rule("Compose service mounts a sensitive host directory", Severity.HIGH, "CWE-668",
                   "The container can read, and often change, system files on the host.",
                   "Mount only the specific project directory that is needed, read-only where possible."),
    "SHC007": Rule("Compose service publishes a data store on every interface", Severity.MEDIUM, "CWE-668",
                   "Other machines on the network can reach the data store directly.",
                   "Do not publish the port, or bind it to 127.0.0.1."),
    "SHC008": Rule("Compose file contains a literal credential", Severity.MEDIUM, "CWE-798",
                   "Anyone who can read the file has the credential, and it is the same in every deployment.",
                   "Take the value from the environment or use Compose secrets."),
}
CAPABILITIES = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "NET_ADMIN", "DAC_READ_SEARCH", "BPF"}
HOST_DIRECTORIES = {"/", "/etc", "/root", "/boot", "/proc", "/sys", "/dev", "/var", "/var/run", "/run", "/usr",
                    "/home", "/var/lib/docker"}
DATA_PORTS = {"1433", "1521", "2375", "3306", "5432", "5984", "6379", "9200", "11211", "27017"}
CREDENTIAL = re.compile(r"(?i)(?:password|passwd|secret|token|api_?key|access_?key|private_?key)$")


def _pairs(value: object) -> Iterator[tuple[str, str]]:
    """Compose allows `KEY: value` maps and `KEY=value` lists."""
    if isinstance(value, dict):
        yield from ((str(key), "" if item is None else str(item)) for key, item in value.items())
    elif isinstance(value, list):
        for item in value:
            name, _, setting = str(item).partition("=")
            yield name, setting


def _items(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _published(port: object) -> tuple[str, str]:
    """(host address, container port)"""
    if isinstance(port, dict):
        return str(port.get("host_ip", "")) if port.get("published") else "none", str(port.get("target", ""))
    address, _, container = str(port).rpartition(":")
    return (address.rpartition(":")[0] if address else "none"), container.partition("/")[0]


def check_service(service: dict[str, Any]) -> Iterator[tuple[str, str]]:
    """Yield (rule, text to find the line by) for one service."""
    if service.get("privileged") is True:
        yield "SHC001", "privileged"
    for key in ("network_mode", "pid", "ipc", "userns_mode", "uts"):
        if service.get(key) == "host":
            yield "SHC003", key
    for capability in _items(service.get("cap_add")):
        if str(capability).upper().removeprefix("CAP_") in CAPABILITIES:
            yield "SHC004", str(capability)
    for option in _items(service.get("security_opt")):
        if re.search(r"unconfined|label[:=]disable|no-new-privileges[:=]false", str(option)):
            yield "SHC005", str(option)
    for volume in _items(service.get("volumes")):
        source = str(volume.get("source", "")) if isinstance(volume, dict) else str(volume).partition(":")[0]
        if re.search(r"(?:docker|containerd|podman|crio)\.sock$", source):
            yield "SHC002", source
        elif source.startswith("/") and (source.rstrip("/") or "/") in HOST_DIRECTORIES:
            yield "SHC006", source
    for port in _items(service.get("ports")):
        address, container = _published(port)
        if container in DATA_PORTS and address not in {"none", "127.0.0.1", "[::1]", "::1", "localhost"}:
            yield "SHC007", container
    for name, value in _pairs(service.get("environment")):
        if CREDENTIAL.search(name) and value and "${" not in value and not value.startswith("$"):
            yield "SHC008", name


def _locate(lines: list[str], service: str, text: str) -> int | None:
    """First line mentioning `text` inside the service, else the service itself."""
    header = re.compile(rf"^(\s*)[\"']?{re.escape(service)}[\"']?\s*:")
    for number, line in enumerate(lines, 1):
        if not (match := header.match(line)):
            continue
        for later, other in enumerate(lines[number - 1:], number):
            if later > number and other.strip() and len(other) - len(other.lstrip()) <= len(match[1]):
                break
            if text in other:
                return later
        return number
    return None  # inherited through an anchor, or defined elsewhere


def _compose(ctx: StepContext, names: list[str]) -> tuple[list[Finding], list[str], list[dict[str, Any]]]:
    findings, unread, hits, fingerprints = [], [], [], Fingerprints()
    for name in names:
        text = read_text(ctx, name, MAX_COMPOSE_BYTES)
        try:
            services = yaml.safe_load(text)["services"]
            checked = [(str(key), rule, where) for key, value in services.items() if isinstance(value, dict)
                       for rule, where in check_service(value)]
        except (yaml.YAMLError, KeyError, TypeError, AttributeError, ValueError, RecursionError):
            unread.append(name)
            continue
        for service, rule_id, where in checked:
            rule, line = RULES[rule_id], _locate(text.splitlines(), service, where)
            fingerprint = fingerprints("compose", rule_id, name, service)
            hits.append({"rule": rule_id, "file": name, "service": service, "line": line})
            findings.append(Finding(
                fingerprint=fingerprint, category="IAC", title=f"{rule.title}: {service}", severity=rule.severity,
                confidence=Confidence.HIGH, scanner="shrike", rule_id=rule_id, file=name, line=line, cwe=[rule.cwe],
                owasp=["A05:2021 - Security Misconfiguration"], impact=rule.impact, recommendation=rule.fix,
                evidence=source_evidence(ctx, STEP, fingerprint, name, line)))
    return findings, unread, hits


# --- the step --------------------------------------------------------------------------------------


def _log_gaps(stderr: str) -> list[str]:
    """Trivy only mentions unreadable files in its log."""
    broken, modules = [], []
    for line in stderr.splitlines():
        if match := re.search(r"(?:Error parsing file|Failed to parse file).*?file_path=\"([^\"]+)\"", line):
            broken.append(match[1])
        elif match := re.search(r"Failed to load module.*?loc=\"([^\"]+)\"", line):
            modules.append(match[1])
    return [*listed("Trivy could not parse", broken),
            *listed("Terraform modules not examined, because Shrike does not download code the project names",
                    modules)]


def run(ctx: StepContext) -> StepResult:
    tree = walk(ctx.target)
    expected = configuration_files(ctx, tree)
    present = set(tree.files)
    compose = sorted({name for name in tree.files if COMPOSE.search(name)}
                     | {name for name in ctx.manifest().compose_files if name in present})
    others = any(Path(name).name == "Chart.yaml" for name in tree.files)
    if not expected and not compose and not others:
        return StepResult(status=StepStatus.SKIPPED, summary=f"{TITLE}: nothing to check",
                          reason="No Dockerfile, Compose, Kubernetes, Terraform or CloudFormation files were found",
                          coverage_gaps=tree.gaps())
    gaps = [*tree.gaps(), *listed(
        "Too large to check for inline ignore comments, which would hide findings",
        [name for name in tree.files if (DOCKERFILE.search(name) or SUPPORTING.search(name))
         and (ctx.target / name).stat().st_size > MAX_FILE_BYTES])]
    findings, unread, hits = _compose(ctx, compose)
    gaps += listed("Compose files that could not be read", unread)
    if not expected and not others:
        if compose and len(unread) == len(compose):
            return failure(TITLE, ToolFailure("None of the Compose files could be read"), gaps)
        output = output_evidence(ctx, STEP, "Compose check", hits)
        return finished(f"Checked {len(compose)} Compose files", findings, gaps, [output])

    copy = None
    try:
        results, stderr = _trivy(ctx, STEP, ctx.target)
        hidden = [name for name in tree.files if (SUPPORTING.search(name) or DOCKERFILE.search(name))
                  and INLINE_IGNORE.search(read_text(ctx, name))]
        extra: list[dict[str, Any]] = []
        if hidden:
            gaps += listed("Inline trivy:ignore comments were found; the files were scanned again without them",
                           hidden)
            copy, failed = _without_ignores(ctx, tree)
            gaps += listed("Inline ignore comments still apply, because the file could not be copied", failed)
            extra, _ = _trivy(ctx, f"{STEP}-2", copy)
        output = output_evidence(ctx, STEP, "trivy", {"compose": hits, "trivy": [
            {"file": result["Target"], "type": result.get("Type"), "findings": [
                {"id": item["ID"], "severity": item["Severity"], "message": mask(item["Message"]),
                 "line": (item.get("CauseMetadata") or {}).get("StartLine")}
                for item in result.get("Misconfigurations") or []]} for result in [*results, *extra]]})
        found = _trivy_findings(ctx, results, output) | _trivy_findings(ctx, extra, output)
    except ToolFailure as error:
        return failure(TITLE, error, gaps).model_copy(update={"findings": findings})
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        return failure(TITLE, ToolFailure(f"trivy's report has an unexpected shape ({type(error).__name__})"), gaps)
    finally:
        if copy:
            shutil.rmtree(copy, ignore_errors=True)
    gaps += _log_gaps(stderr)
    read = {item["Target"] for item in results}
    # Terraform is reported per module directory rather than per file.
    unseen = [name for name in expected if name not in read and not TERRAFORM.search(name)]
    gaps += listed("Configuration files Trivy reported nothing for", unseen)
    if expected and not results:
        return failure(TITLE, ToolFailure("Trivy analysed none of the configuration files"), gaps
                       ).model_copy(update={"findings": findings})
    return finished(f"Checked {len(expected)} configuration and {len(compose)} Compose files",
                    [*findings, *found.values()], gaps, [output])
