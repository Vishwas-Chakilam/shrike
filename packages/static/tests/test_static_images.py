"""image.scan: what is examined, how flaws are grouped, and that no copy of an image stays behind."""

import json
import shutil
from pathlib import Path

import pytest
from shrike_static import image_scan
from shrike_static.scanning import Vulnerability, dependency_findings

from shrike.contracts import Evidence, Severity, StepResult, StepStatus, ToolOutcome
from shrike.sandbox import Sandbox
from shrike.toolspecs import PYTHON_IMAGE

BASE = "sha256:base"
DEB = "1:1.0-2"


def flaw(name, number, severity="LOW", fixed="", version="1.0", purl="", layer=BASE):
    return {"VulnerabilityID": f"CVE-2024-{number}", "PkgName": name, "PkgID": f"{name}@{version}", "InstalledVersion": version, "Severity": severity,
            "FixedVersion": fixed, "Title": f"Flaw {number}", "Layer": {"DiffID": layer},
            "PkgIdentifier": {"PURL": purl}}


def report(*libraries, os=("debian", "13")):
    # As in a real report: the installed version has an epoch and a release, and `Version` has neither.
    system = [{"ID": f"{name}@{DEB}", "Name": name, "Version": "1.0", "Release": "2", "Epoch": 1, "SrcName": "openssl",
               "SrcVersion": "1.0", "SrcRelease": "2"} for name in ("libssl3", "openssl")]
    return {"Metadata": {"OS": {"Family": os[0], "Name": os[1]}} if os else {}, "Results": [
        {"Class": "os-pkgs", "Type": "debian", "Packages": system, "Vulnerabilities": [
            flaw("libssl3", 1001, version=DEB), flaw("openssl", 1001, version=DEB),
            flaw("openssl", 1002, "HIGH", "1.1", version=DEB)]},
        {"Class": "lang-pkgs", "Type": "python-pkg", "Packages": [{"Name": "jinja2", "Version": "2.0"}],
         "Vulnerabilities": list(libraries)}]}


@pytest.fixture
def scan(make_ctx, monkeypatch):
    """Run the step on recorded images with invented answers from Docker and Trivy."""
    def start(used, data, size="1000", options=None, findings=()):
        ctx = make_ctx(options=options)
        ctx.store.save_text(ctx.scan_id, "provision/used.json", json.dumps(used))
        ctx.store.step_finished(ctx.scan_id, "sca.trivy", "security", StepResult(
            status=StepStatus.FAILED, summary="", findings=list(findings)))
        ran = []

        def run(request):
            out = ctx.run_dir / "out.txt"
            code, text = 0, ""
            ran.append([request.tool, *request.args])
            if request.args[:2] == ["image", "save"]:
                Path(request.args[3]).write_bytes(b"layers")
            elif "{{.Size}}" in request.args:
                text = size
            elif "{{json .RootFS.Layers}}" in request.args:
                text = json.dumps([BASE])
            elif request.tool == "trivy":
                assert Path(request.args[request.args.index("--input") + 1]).read_bytes() == b"layers"
                if data is None:
                    code = 1
                else:
                    Path(request.args[request.args.index("--output") + 1]).write_text(json.dumps(data), encoding="utf-8")
            out.write_text(text, encoding="utf-8")
            return ToolOutcome(exit_code=code, stdout_path=str(out), stderr_path=str(out), duration_s=0)

        monkeypatch.setattr(ctx.gateway, "run", run)
        result = image_scan.run(ctx)
        assert not (ctx.run_dir / "images").exists()
        return result, ran, ctx
    return start


WEB = {"service": "web", "image": "shrike-x-web", "built": True, "bases": ["debian:13"]}


def test_flaws_are_grouped_by_source_package(scan):
    result, _, _ = scan([WEB, {"service": "db", "image": "postgres:17"}], report())
    assert result.status is StepStatus.FAILED and len(result.findings) == 1
    found = result.findings[0]
    assert found.package == "openssl" and found.package_version == "1.0-2" and found.severity is Severity.HIGH and found.advisory == "CVE-2024-1002"
    assert "2 known flaws" in found.title and "Image of db, web. 1 high, 1 low" in found.impact
    assert "libssl3" in found.impact and "base image debian:13" in found.impact
    assert found.fixed_version is None and "Fixes exist for 1 of 2" in found.recommendation
    assert "shrike-" not in found.title + found.impact


def test_system_packages_without_an_update_share_one_low_finding(scan):
    data = report(flaw("Jinja2", 2001, "MEDIUM", purl="pkg:pypi/jinja2@2.0"))
    system = data["Results"][0]
    system["Packages"] += [{"ID": f"{name}@1.0", "Name": name, "SrcName": name, "SrcVersion": "1.0"} for name in ("tar", "perl")]
    system["Vulnerabilities"] += [flaw("tar", 3001), flaw("perl", 3002, "HIGH")]
    result, _, _ = scan([WEB], data)
    found = {item.rule_id: item for item in result.findings}
    assert set(found) == {"image-system-package", "image-library", "image-no-update"} and len(result.findings) == 3
    shared = found["image-no-update"]
    assert shared.severity is Severity.LOW and shared.title.startswith("2 system packages")
    assert "1 high, 1 low" in shared.impact and "perl 1.0 (high); tar 1.0 (low)" in shared.impact


def test_the_identity_does_not_depend_on_the_scan(scan):
    first, _, _ = scan([WEB], report())
    second, _, _ = scan([WEB | {"image": "shrike-y-web"}], report())
    assert first.findings[0].fingerprint == second.findings[0].fingerprint


def test_flaws_the_dependency_check_reports_are_not_repeated(scan):
    purl = "pkg:pypi/jinja2@2.0"
    known = dependency_findings([Vulnerability("trivy", "Jinja2", "2.0", "pip", purl, "requirements.txt",
                                               ["CVE-2024-2001"], "", "HIGH")],
                                Evidence(kind="scanner_output", summary=""))
    data = report(flaw("Jinja2", 2001, version="2.0", purl=purl), flaw("Jinja2", 2002, version="2.0", purl=purl))
    result, _, _ = scan([WEB], data, findings=known)
    library = [item for item in result.findings if item.package == "Jinja2"]
    assert len(library) == 1 and "CVE-2024-2001" not in library[0].impact and library[0].advisory == "CVE-2024-2002"
    assert result.metrics["already_reported"] == 1


def test_images_shrike_chose_do_not_count_against_the_project(scan):
    own = WEB | {"by_shrike": True}
    data = report(flaw("mine", 3001, layer="sha256:app"), flaw("pip", 3002))
    result, ran, _ = scan([own, {"service": "postgres", "image": "postgres:17-alpine", "by_shrike": True}], data)
    assert [item.package for item in result.findings] == ["mine"]
    gaps = "\n".join(result.coverage_gaps)
    assert "postgres:17-alpine" in gaps and "Shrike chose that image" in gaps
    assert not any(command[:3] == ["docker", "image", "save"] and command[-1].startswith("postgres") for command in ran)


def test_what_could_not_be_examined_never_looks_clean(scan):
    result, ran, _ = scan([WEB], report(), size=str(image_scan.MAX_IMAGE + 1))
    assert result.status is StepStatus.UNSUPPORTED and not any("save" in command for command in ran)
    assert scan([WEB], None)[0].status is StepStatus.ERROR
    assert scan([WEB], report(), size="")[0].status is StepStatus.ERROR
    assert scan([], report())[0].status is StepStatus.SKIPPED
    assert scan([WEB], report(), options={"target_url": "http://x"})[0].status is StepStatus.SKIPPED
    result, _, _ = scan([WEB], {"Results": []})
    assert result.status is StepStatus.PASSED and "no list of system packages" in result.coverage_gaps[0]


@pytest.mark.docker
@pytest.mark.skipif(shutil.which("trivy") is None, reason="trivy is not installed")
def test_a_real_image(make_ctx):
    ctx = make_ctx()
    Sandbox(ctx.gateway, "environment").ensure_image(PYTHON_IMAGE)
    ctx.store.save_text(ctx.scan_id, "provision/used.json", json.dumps([{"service": "web", "image": PYTHON_IMAGE}]))
    result = image_scan.run(ctx)
    assert result.status is StepStatus.FAILED, result.reason
    assert result.metrics["packages"] > 50 and 0 < len(result.findings) < result.metrics["flaws"]
    assert not (ctx.run_dir / "images").exists()
