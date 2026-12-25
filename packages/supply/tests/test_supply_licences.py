import json
import shutil

import pytest
import yaml
from shrike_supply import licenses, policy
from shrike_supply.spdx import Class, classify

from shrike.contracts import FindingKind, ReportSection, Severity, StepStatus

trivy = pytest.mark.skipif(shutil.which("trivy") is None, reason="trivy is not installed")


def npm(**packages):
    """A package-lock.json. Each value is a licence, or a dict of lockfile fields."""
    items = {f"node_modules/{name}": {"version": "1.0.0"} | (value if isinstance(value, dict) else {"license": value})
             for name, value in packages.items()}
    return json.dumps({"name": "demo", "version": "1.0.0", "lockfileVersion": 3, "packages": {
        "": {"name": "demo", "version": "1.0.0", "dependencies": dict.fromkeys(packages, "1.0.0")}, **items}})


def gaps(result):
    return "\n".join(result.coverage_gaps)


@pytest.mark.parametrize(("text", "kind"), [
    ("MIT", Class.PERMISSIVE), ("Apache License, Version 2.0", Class.PERMISSIVE), ("BSD License", Class.PERMISSIVE),
    ("The Unlicense", Class.PERMISSIVE), ("Apache-2.0 WITH LLVM-exception", Class.PERMISSIVE),
    ("LGPL-2.1-or-later", Class.WEAK), ("MPL-2.0", Class.WEAK), ("GNU Lesser General Public License v3 (LGPLv3)", Class.WEAK),
    ("GPL-2.0-only WITH Classpath-exception-2.0", Class.WEAK), ("GPL-2.0-with-classpath-exception", Class.WEAK),
    ("GPL-3.0-only", Class.STRONG), ("GPLv2+", Class.STRONG), ("GPL", Class.STRONG),
    ("GNU General Public License v2 or later (GPLv2+)", Class.STRONG), ("GPL-3.0 WITH some-exception", Class.STRONG),
    ("AGPL-3.0-or-later", Class.NETWORK), ("SSPL-1.0", Class.NETWORK), ("GNU Affero General Public License v3", Class.NETWORK),
    ("CC-BY-NC-SA-4.0", Class.RESTRICTED), ("BUSL-1.1", Class.RESTRICTED), ("PolyForm-Noncommercial-1.0.0", Class.RESTRICTED),
    ("Apache-2.0 WITH Commons-Clause", Class.RESTRICTED),
    ("(MIT OR AGPL-3.0-only)", Class.PERMISSIVE), ("MIT or GPL-3.0", Class.PERMISSIVE), ("MIT AND GPL-3.0", Class.STRONG),
    ("MIT AND (GPL-3.0 OR LGPL-3.0)", Class.WEAK), ("MIT OR GPL-3.0 AND AGPL-3.0", Class.PERMISSIVE),
    ("MIT AND LicenseRef-x", Class.UNKNOWN), ("GPL-3.0 OR LicenseRef-x", Class.UNKNOWN),
    ("", Class.UNKNOWN), ("UNLICENSED", Class.UNKNOWN), ("SEE LICENSE IN LICENSE.md", Class.UNKNOWN), ("BSL", Class.UNKNOWN),
    ("MIT, GPL compatible", Class.UNKNOWN), ("MIT OR", Class.UNKNOWN), ("(MIT OR GPL-3.0", Class.UNKNOWN),
    ("(MIT OR ISC))", Class.UNKNOWN), ("OR", Class.UNKNOWN), ("(" * 5000 + "MIT", Class.UNKNOWN),
    ("(" * 900 + " OR MIT", Class.UNKNOWN), ("MIT OR " * 5000 + "MIT", Class.UNKNOWN)])
def test_classes(text, kind):
    assert classify(text) is kind


def test_own_classes_win():
    assert classify("Acme Shared License 1.0 OR GPL-3.0", {"acme-shared-1.0": Class.PERMISSIVE}) is Class.PERMISSIVE
    assert classify("MIT", {"mit": Class.RESTRICTED}) is Class.RESTRICTED


@trivy
def test_only_what_the_policy_names_is_a_finding(make_ctx):
    ctx = make_ctx({"package-lock.json": npm(
        good="MIT", weak="MPL-2.0", choice="(MIT OR AGPL-3.0)", strong="GPL-3.0-only", net="AGPL-3.0-only", nc="CC-BY-NC-4.0",
        silent={}, odd="Beerware-ish", tool={"license": "GPL-2.0-only", "dev": True})})
    result = licenses.run(ctx)
    assert result.status is StepStatus.FAILED, result
    assert {item.package: item.rule_id for item in result.findings} == {
        "strong": "licence-strong-copyleft", "net": "licence-network-copyleft", "nc": "licence-restricted-use"}
    for item in result.findings:
        # These fields decide how the rest of Shrike treats it: never as a vulnerable component.
        assert (item.kind, item.category, item.severity) == (FindingKind.NONFUNCTIONAL, "LICENSE", Severity.MEDIUM)
        assert item.advisory is None and item.file == "package-lock.json" and "not legal advice" in item.recommendation
    assert "No licence is stated for these packages, so nobody checked them (1): silent 1.0.0" in gaps(result)
    assert "odd 1.0.0: Beerware-ish" in gaps(result)
    assert "7 of 9" in result.summary and result.metrics["development_only"] == 1
    table = ctx.load("sections/supply.licenses/02-packages", ReportSection)
    rows = {row[0]: row for row in table.rows}
    assert rows["silent 1.0.0"][-1] == "Not known. Look it up" and "only for development" in rows["tool 1.0.0"][-1]
    assert "not legal advice" in table.note and rows[table.rows[0][0]][-1].startswith("Reported")


@trivy
def test_unknown_licences_are_never_a_pass(make_ctx):
    assert licenses.run(make_ctx({"package-lock.json": npm(a="MIT", b="ISC")})).status is StepStatus.PASSED
    some = licenses.run(make_ctx({"package-lock.json": npm(a="MIT", b={})}))
    assert some.status is StepStatus.COMPLETED and "1 of 2" in some.summary and "b 1.0.0" in gaps(some)
    none = licenses.run(make_ctx({"package-lock.json": npm(a={}, b="UNLICENSED")}))
    assert none.status is StepStatus.UNSUPPORTED and none.reason and "b 1.0.0: UNLICENSED" in gaps(none)


@trivy
def test_a_package_the_product_needs_somewhere_is_not_for_development_only(make_ctx):
    result = licenses.run(make_ctx({"a/package-lock.json": npm(x={"license": "GPL-3.0-only", "dev": True}),
                                    "b/package-lock.json": npm(x="GPL-3.0-only")}))
    finding, = result.findings
    assert finding.file == "a/package-lock.json" and "b/package-lock.json" in finding.impact


@trivy
def test_several_versions_give_one_finding(make_ctx):
    lock = json.loads(npm(x="GPL-3.0-only", y="MIT"))
    lock["packages"]["node_modules/y/node_modules/x"] = {"version": "2.0.0", "license": "GPL-3.0-only"}
    finding, = licenses.run(make_ctx({"package-lock.json": json.dumps(lock)})).findings
    assert finding.package_version == "1.0.0, 2.0.0"


@trivy
def test_licences_of_installed_packages(make_ctx):
    wheel = ".venv/Lib/site-packages/{}.dist-info/METADATA"
    yarn = '# yarn lockfile v1\n\n\nleft@^1.0.0:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/left/-/left-1.0.0.tgz#0"\n'
    ctx = make_ctx({
        "requirements.txt": "Some_Tool==1.0\nplain==2.0\nboth==3.0\nold==1.0\n",
        wheel.format("some_tool-1.0"): "Name: some-tool\nLicense-Expression: GPL-3.0-or-later\nLicense: MIT\n\nText\n",
        wheel.format("plain-2.0"): "Name: plain\nLicense: UNKNOWN\nClassifier: License :: OSI Approved :: MIT License\n\n",
        wheel.format("both-3.0"): "Name: both\nClassifier: License :: OSI Approved :: MIT License\n"
                                  "Classifier: License :: OSI Approved :: GNU General Public License v2 (GPLv2)\n\n",
        wheel.format("old-9.9"): "Name: old\nLicense: MIT\n\n",
        "web/package.json": '{"name": "web", "version": "1.0.0", "dependencies": {"left": "^1.0.0"}}', "web/yarn.lock": yarn,
        "web/node_modules/left/package.json": '{"name": "left", "version": "1.0.0", "license": "WTFPL"}'})
    result = licenses.run(ctx)
    assert {item.package: item.confidence.value for item in result.findings} == {"Some_Tool": "high", "both": "medium"}, result
    assert "4 of 5" in result.summary and "old 1.0 in requirements.txt" in gaps(result)
    assert "web" not in {row[0].split()[0] for row in ctx.load("sections/supply.licenses/02-packages", ReportSection).rows}


@trivy
def test_your_own_policy(make_ctx):
    ctx = make_ctx({"package-lock.json": npm(
        strong="GPL-3.0-only", weak="MPL-2.0", bought="AGPL-3.0", ours="Acme Shared License", quiet={},
        tool={"license": "GPL-2.0-only", "dev": True}),
        "licenses.yaml": "findings: {strong_copyleft: none}\n"})  # the project cannot set the policy
    (ctx.store.root / policy.FILE).write_text(yaml.safe_dump({
        "findings": {"weak_copyleft": "low", "strong_copyleft": "high", "unknown": "info"}, "dev_dependencies": True,
        "classes": {"Acme Shared License": "permissive"}, "accepted": {"npm/bought": "Commercial licence of May"}}),
        encoding="utf-8")
    result = licenses.run(ctx)
    assert {item.package: item.severity.value for item in result.findings} == {
        "strong": "high", "tool": "high", "weak": "low", "quiet": "info"}
    rows = {row[0]: row[-1] for row in ctx.load("sections/supply.licenses/02-packages", ReportSection).rows}
    assert rows["bought 1.0.0"] == "Accepted by you: Commercial licence of May"
    assert "quiet 1.0.0" in gaps(result), "a finding does not replace the gap"


@pytest.mark.parametrize("text", [
    "findings: {strong: high}", "findings: {unknown: fatal}", "accepted: {left-pad: fine}", "accepted: {npm/x: ' '}",
    "strange: 1", "- a list", "{", "a: &a [*a]"])
def test_a_policy_that_cannot_be_used_blocks(make_ctx, text):
    ctx = make_ctx({"package-lock.json": npm(a="GPL-3.0")})
    (ctx.store.root / policy.FILE).write_text(text, encoding="utf-8")
    result = licenses.run(ctx)
    assert result.status is StepStatus.BLOCKED and policy.FILE in result.reason
