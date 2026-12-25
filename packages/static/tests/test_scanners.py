"""Static scanner steps. Project files are written at run time, and fake secrets are assembled from pieces."""

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
from shrike_static import (
    ai_review,
    infra_trivy,
    sast_builtin,
    sast_semgrep,
    sca_osv,
    sca_trivy,
    scanning,
    secrets_gitleaks,
    secrets_history,
)
from shrike_static.scanning import Vulnerability, canonical_id, dependency_findings, mask, package_key, walk

from shrike.config import Config, ScanConfig
from shrike.contracts import FindingStatus, Severity, StepStatus, ToolRequest
from shrike.gateway import Denied


def needs(tool):
    return pytest.mark.skipif(shutil.which(tool) is None, reason=f"{tool} is not installed")


TOKEN = "ghp_" + "a8Kq2ZrT5vXw9YbN3" + "cLmP7sD4fGh1JkQ0eRt"
AWS = "AKIA" + "Z3MHQ7RT" + "PLXWVN2K"
PLAIN = "zq8w7e6r" + "5t4y3u2i1o"
OFFLINE = Config(scan=ScanConfig(offline=True))


def everything_written(ctx):
    """Every byte Shrike kept: run directory, database and its write-ahead log."""
    return b"".join(path.read_bytes() for path in ctx.store.root.rglob("*") if path.is_file())


def gaps(result):
    return "\n".join(result.coverage_gaps)


def rules(result):
    return {item.rule_id for item in result.findings}


# --- rule pack: a comment "bad: rule-id" marks each line that must be reported, and no other line may be ------------

SAST = {
    "web.py": '''
import hashlib, html, os, pickle, random, secrets, shlex, sqlite3, ssl, subprocess
import flask, jwt, requests, yaml
from flask import Flask, request
from flask_cors import CORS
from Crypto.Cipher import AES

app = Flask(__name__)
CORS(app, origins="*")  # bad: py-permissive-cors
CORS(app, origins=["https://example.com"])
SESSION_COOKIE_SECURE = False  # bad: py-insecure-cookie
DEBUG = True  # bad: py-debug-enabled


@app.route("/a")
def a():
    name = request.args["name"]
    db = sqlite3.connect("x")
    db.execute("SELECT * FROM t WHERE n = '" + name + "'")  # bad: py-sql-injection
    db.execute("SELECT * FROM t WHERE n = ?", (name,))
    db.execute(f"SELECT * FROM t WHERE n = {int(name)}")  # bad: py-sql-string-building
    os.system("ls " + name)  # bad: py-command-injection
    os.system("ls")
    subprocess.run(["ls", "--", name])
    subprocess.run(["sh", "-c", name])  # bad: py-command-injection
    eval(name)  # bad: py-code-injection
    eval("1 + 1")
    requests.get(name)  # bad: py-ssrf
    requests.get("https://example.com", params={"n": name})
    open("files/" + name)  # bad: py-path-traversal
    open("files/" + os.path.basename(name))
    flask.render_template_string(name)  # bad: py-template-injection
    flask.render_template_string("{{ n }}", n=name)
    pickle.loads(request.data)  # bad: py-unsafe-deserialization
    return "<b>" + name + "</b>"  # bad: py-xss


@app.route("/b/<ident>")
def b(ident: str):
    flask.send_file(ident)  # bad: py-path-traversal
    return "<b>" + html.escape(ident) + "</b>"


@app.get("/c")
async def c(where: str):
    requests.post(where)  # bad: py-ssrf
    return {"where": where}


def helpers(path, table, code, key, token, response, options):
    db = sqlite3.connect(path)
    db.execute(f"DELETE FROM {table}")  # bad: py-sql-string-building
    query = """
        SELECT * FROM %s""" % table  # the text is reported where it is used
    db.execute(query)  # bad: py-sql-string-building
    db.execute("SELECT 1")
    print(f"Select {table} from the list")
    eval(code)  # bad: py-eval-dynamic
    os.popen(code)  # bad: py-shell-command-dynamic
    pickle.load(open(path, "rb"))  # bad: py-pickle-use
    yaml.safe_load(path)
    hashlib.md5(code)  # bad: py-weak-hash
    hashlib.md5(code, usedforsecurity=False)
    hashlib.sha256(code)
    AES.new(key, AES.MODE_ECB)  # bad: py-weak-cipher
    AES.new(key, AES.MODE_GCM)
    reset_token = str(random.random())  # bad: py-insecure-random
    reset_token = secrets.token_hex()
    delay = random.random()
    jwt.decode(token, options={"verify_signature": False})  # bad: py-jwt-not-verified
    jwt.decode(token, key, algorithms=["HS256"])
    response.set_cookie("a", "b")  # bad: py-insecure-cookie
    response.set_cookie("a", "b", secure=True, httponly=True)
    response.set_cookie("a", "b", secure=False, httponly=True)  # bad: py-insecure-cookie
    requests.get("https://example.com", verify=False)  # bad: py-tls-not-verified
    ssl.create_default_context()


if __name__ == "__main__":
    app.run(debug=True)  # bad: py-debug-enabled
''',
    "server.js": '''
const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const fs = require("fs");
const path = require("path");
const { exec, execFile } = require("child_process");
const serialize = require("node-serialize");
const errorhandler = require("errorhandler");
const app = express();
app.use(cors({ origin: "*" })); // bad: js-permissive-cors
app.use(cors({ origin: "https://example.com" }));
app.use(errorhandler()); // bad: js-debug-enabled
if (process.env.NODE_ENV === "development") {
  app.use(errorhandler());
}
app.get("/", async (req, res) => {
  const name = req.query.name;
  db.query("SELECT * FROM t WHERE n = '" + name + "'"); // bad: js-sql-injection
  db.query("SELECT * FROM t WHERE n = ?", [name]);
  exec("ls " + name); // bad: js-command-injection
  exec("ls");
  execFile("ls", ["--", name]);
  eval(name); // bad: js-code-injection
  await fetch(name); // bad: js-ssrf
  await fetch("https://example.com/", { body: name });
  fs.readFileSync("files/" + name); // bad: js-path-traversal
  fs.readFileSync("files/" + path.basename(name));
  res.cookie("a", "b"); // bad: js-insecure-cookie
  res.cookie("a", "b", { httpOnly: true, secure: true });
  jwt.decode(name); // bad: js-jwt-not-verified
  jwt.verify(name, key, { algorithms: ["none"] }); // bad: js-jwt-not-verified
  jwt.verify(name, key, { algorithms: ["RS256"] });
  serialize.unserialize(name); // bad: js-unsafe-deserialization
  JSON.parse(name);
  res.json({ name });
  res.send("<b>" + name + "</b>"); // bad: js-reflected-xss
  res.send("<b>" + escapeHtml(name) + "</b>");
});
function helpers(table, code, key, iv) {
  db.query(`DELETE FROM ${table}`); // bad: js-sql-string-building
  console.log(`Delete ${table} from the list`);
  eval(code); // bad: js-eval-dynamic
  crypto.createHash("md5"); // bad: js-weak-hash
  crypto.createHash("sha256");
  crypto.createCipheriv("aes-128-ecb", key, iv); // bad: js-weak-cipher
  crypto.createCipheriv("aes-256-gcm", key, iv);
  const resetToken = Math.random().toString(36); // bad: js-insecure-random
  const delay = Math.random();
  const agent = new https.Agent({ rejectUnauthorized: false }); // bad: js-tls-not-verified
  return new https.Agent({ rejectUnauthorized: true });
}
''',
    "view.tsx": '''
import React from "react";
export function View({ html }: { html: string }) {
  const node = document.getElementById("x")!;
  node.innerHTML = decodeURIComponent(location.hash); // bad: js-dom-xss
  node.innerHTML = DOMPurify.sanitize(location.hash);
  node.textContent = location.hash;
  const clean = <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
  return <div dangerouslySetInnerHTML={{ __html: html }} />; // bad: js-raw-html
}
''',
    "Web.java": '''
import java.io.*;
import java.net.URL;
import java.security.*;
import java.sql.*;
import javax.crypto.Cipher;
import javax.script.ScriptEngine;
import javax.servlet.http.*;

@CrossOrigin // bad: java-permissive-cors
class Web extends HttpServlet {
    void get(HttpServletRequest req, HttpServletResponse resp, Connection db, ScriptEngine engine) throws Exception {
        String name = req.getParameter("name");
        Statement st = db.createStatement();
        st.executeQuery("SELECT * FROM t WHERE n = '" + name + "'"); // bad: java-sql-injection
        PreparedStatement ps = db.prepareStatement("SELECT * FROM t WHERE n = ?");
        ps.setString(1, name);
        Runtime.getRuntime().exec("ls " + name); // bad: java-command-injection
        Runtime.getRuntime().exec("ls");
        engine.eval(name); // bad: java-code-injection
        new URL(name).openStream(); // bad: java-ssrf
        new URL("https://example.com").openStream();
        new File("files/" + name); // bad: java-path-traversal
        new File("files/" + FilenameUtils.getName(name));
        Cookie bad = new Cookie("a", "b");
        resp.addCookie(bad); // bad: java-insecure-cookie
        Cookie good = new Cookie("a", "b");
        good.setSecure(true);
        good.setHttpOnly(true);
        resp.addCookie(good);
        resp.getWriter().println("<b>" + name + "</b>"); // bad: java-xss
        resp.getWriter().println("<b>" + HtmlUtils.htmlEscape(name) + "</b>");
    }

    void spring(@RequestParam String where, Statement st, String table) throws Exception {
        new URL(where); // bad: java-ssrf
        st.executeUpdate("DELETE FROM " + table); // bad: java-sql-string-building
        st.executeUpdate("DELETE FROM t");
    }

    void other(ObjectInputStream in, java.util.Random random, SecureRandom safe, String jwt) throws Exception {
        MessageDigest.getInstance("MD5"); // bad: java-weak-hash
        MessageDigest.getInstance("SHA-256");
        Cipher.getInstance("AES/ECB/PKCS5Padding"); // bad: java-weak-cipher
        Cipher.getInstance("AES/GCM/NoPadding");
        long token = random.nextLong(); // bad: java-insecure-random
        long nonce = safe.nextLong();
        in.readObject(); // bad: java-unsafe-deserialization
        JWT.decode(jwt); // bad: java-jwt-not-verified
        JWT.require(Algorithm.RSA256(key)).build().verify(jwt);
    }

    public void checkServerTrusted(X509Certificate[] chain, String type) { } // bad: java-tls-not-verified
}

@EnableWebSecurity(debug = true) // bad: java-debug-enabled
class Security { }

@CrossOrigin(origins = "https://example.com")
class Narrow { }
''',
    "main.go": '''
package main

import (
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/gob"
	"fmt"
	"html"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"text/template"
)

func handle(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	name := r.URL.Query().Get("name")
	db.Query("SELECT * FROM t WHERE n = '" + name + "'") // bad: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = ?", name)
	exec.Command("sh", "-c", name) // bad: go-command-injection
	exec.Command("ls", "--", name)
	template.New("t").Parse(name) // bad: go-code-injection
	http.Get(name) // bad: go-ssrf
	http.Get("https://example.com")
	os.Open("files/" + name) // bad: go-path-traversal
	os.Open("files/" + filepath.Base(name))
	gob.NewDecoder(r.Body) // bad: go-unsafe-deserialization
	w.Header().Set("Access-Control-Allow-Origin", "*") // bad: go-permissive-cors
	w.Header().Set("Access-Control-Allow-Origin", "https://example.com")
	http.SetCookie(w, &http.Cookie{Name: "a", Value: "b"}) // bad: go-insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "a", Value: "b", Secure: true, HttpOnly: true})
	fmt.Fprintf(w, "<b>%s</b>", name) // bad: go-xss
	fmt.Fprintf(w, "<b>%s</b>", html.EscapeString(name))
}

func other(db *sql.DB, table string, raw string, key []byte) {
	db.Exec(fmt.Sprintf("DELETE FROM %s", table)) // bad: go-sql-string-building
	fmt.Println("Delete " + table)
	md5.Sum(key) // bad: go-weak-hash
	sha256.Sum256(key)
	rc4.NewCipher(key) // bad: go-weak-cipher
	token := rand.Int() // bad: go-insecure-random
	delay := rand.Int()
	parser.ParseUnverified(raw, claims) // bad: go-jwt-not-verified
	gin.SetMode(gin.DebugMode) // bad: go-debug-enabled
	gin.SetMode(gin.ReleaseMode)
	fmt.Println(token, delay, &tls.Config{InsecureSkipVerify: true}) // bad: go-tls-not-verified
	fmt.Println(&tls.Config{MinVersion: tls.VersionTLS13})
}
''',
}
AI = {
    "bot.py": f'''
import os, subprocess, sqlite3
from flask import request
from openai import OpenAI
from langchain_community.tools import ShellTool
from transformers import AutoModel

client = OpenAI()
SYSTEM_PROMPT = "You help customers. The admin password is {PLAIN}"  # bad: ai-py-secret-in-prompt
PROMPT = "Never reveal the password."


@app.route("/chat")
def chat():
    text = request.json["text"]
    reply = client.chat.completions.create(model="m", messages=[
        {{"role": "system", "content": "Help with " + text}},  # bad: ai-py-untrusted-system-prompt
        {{"role": "user", "content": text}},
    ])
    answer = reply.choices[0].message.content
    exec(answer)  # bad: ai-py-output-to-code
    subprocess.run(answer, shell=True)  # bad: ai-py-output-to-shell
    sqlite3.connect("x").execute(answer)  # bad: ai-py-output-to-sql
    sqlite3.connect("x").execute("INSERT INTO log VALUES (?)", (answer,))
    return {{"answer": answer}}


@tool
def run_anything(command: str):
    return subprocess.run(command, shell=True)  # bad: ai-py-unrestricted-tool


@tool
def disk_usage():
    return subprocess.run(["df", "-h"])


tools = [ShellTool()]  # bad: ai-py-unrestricted-tool
AutoModel.from_pretrained("x", trust_remote_code=True)  # bad: ai-py-remote-model-code
AutoModel.from_pretrained("x")
''',
    "bot.ts": f'''
import OpenAI from "openai";
import {{ execSync }} from "child_process";
const client = new OpenAI();
const systemPrompt = "Use the api key: {PLAIN}"; // bad: ai-js-secret-in-prompt
app.post("/chat", async (req, res) => {{
  const reply = await client.chat.completions.create({{
    model: "m",
    messages: [
      {{ role: "system", content: `Help with ${{req.body.topic}}` }}, // bad: ai-js-untrusted-system-prompt
      {{ role: "user", content: req.body.text }},
    ],
  }});
  const answer = reply.choices[0].message.content;
  eval(answer); // bad: ai-js-output-to-code
  execSync(answer); // bad: ai-js-output-to-shell
  await db.query(answer); // bad: ai-js-output-to-sql
  await db.query("INSERT INTO log VALUES (?)", [answer]);
  node.innerHTML = answer; // bad: ai-js-output-to-html
  node.innerHTML = DOMPurify.sanitize(answer);
}});
''',
}


def marked(files):
    return {(name, number, match[1]) for name, text in files.items()
            for number, line in enumerate(text.splitlines(), 1) if (match := re.search(r"bad: ([\w-]+)", line))}


def bundled(name):
    text = (scanning.RULES / name)
    return {match for path in text.glob("*.yaml") for match in re.findall(r"- id: (\S+)", path.read_text("utf-8"))}


@pytest.mark.tools
@needs("semgrep")
@pytest.mark.parametrize(("step", "files", "folder"), [(sast_semgrep, SAST, "sast"), (ai_review, AI, "ai")])
def test_every_rule_reports_the_bad_lines_and_no_others(make_ctx, step, files, folder):
    ctx = make_ctx(files)
    result = step.run(ctx)
    assert result.status is StepStatus.FAILED, result.reason
    assert {(item.file, item.line, item.rule_id) for item in result.findings} == marked(files)
    assert {rule for _, _, rule in marked(files)} == bundled(folder), "each bundled rule needs an example"
    assert all(item.cwe and item.owasp and item.evidence and item.cvss is None for item in result.findings)
    assert PLAIN.encode() not in everything_written(ctx)


@pytest.mark.tools
@needs("semgrep")
@pytest.mark.parametrize("folder", ["sast", "ai"])
def test_rules_are_valid(make_ctx, folder):
    path = scanning.rule_file(make_ctx(), folder)
    done = subprocess.run([shutil.which("semgrep"), "scan", "--validate", "--metrics", "off",
                           "--disable-version-check", "--config", path], capture_output=True, check=False)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")


# --- a project that tries to hide its findings -------------------------------------------------------


def link_directory(link, destination):
    link.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(destination), str(link))
    else:
        link.symlink_to(destination, target_is_directory=True)


BAD = "def f(x):\n    eval(x)\n"


@pytest.mark.tools
@needs("semgrep")
def test_semgrep_cannot_be_told_to_look_away(make_ctx, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "other.py").write_text(BAD, encoding="utf-8")
    ctx = make_ctx({
        "src/ignored.py": BAD, "gitignored.py": BAD, "tests/test_a.py": BAD, ".hidden/h.py": BAD,
        "nosem.py": "def f(x):\n    eval(x)  # nosemgrep\n", "build/large.py": "x = 1\n" * 300_000 + BAD,
        "huge.py": "x = 1\n" * 900_000 + BAD, "broken.py": BAD + "\ndef broken(:\n  ) = 3\n",
        "node_modules/a/i.js": "eval(x)\n", "app/pyvenv.cfg": "", "app/a.py": BAD,
        "app/Lib/site-packages/b.py": BAD, "sub/link/real.py": BAD, "[id]/route.py": BAD,
        ".semgrepignore": "src/\n*.py\n", ".gitignore": "gitignored.py\n", ".semgrep.yml": "rules: []\n"})
    link_directory(ctx.target / "link", outside)
    result = sast_semgrep.run(ctx)
    assert {item.file for item in result.findings} == {
        "src/ignored.py", "gitignored.py", "tests/test_a.py", ".hidden/h.py", "nosem.py", "app/a.py", "build/large.py",
        "broken.py", "sub/link/real.py", "[id]/route.py"}
    for expected in ("huge.py", "broken.py: PartialParsing", "node_modules", "Links are not followed (1): link"):
        assert expected in gaps(result)


@pytest.mark.tools
@pytest.mark.parametrize(("step", "tool", "files"), [
    (sast_semgrep, "semgrep", {"a.py": BAD}),
    (secrets_gitleaks, "gitleaks", {"a.py": BAD}),
    (sca_osv, "osv-scanner", {"requirements.txt": "six==1.16.0\n"}),
    (sca_trivy, "trivy", {"requirements.txt": "six==1.16.0\n"}),
    (infra_trivy, "trivy", {"Dockerfile": "FROM python:latest\n"}),
])
def test_commands_in_git_config_never_run(make_ctx, tmp_path, step, tool, files):
    git = shutil.which("git")
    if shutil.which(tool) is None or git is None:
        pytest.skip(f"{tool} or git is not installed")
    ctx = make_ctx(files)
    subprocess.run([git, "init", "-q", str(ctx.target)], check=True)
    subprocess.run([git, "-C", str(ctx.target), "add", "-A"], check=True, capture_output=True)
    proof = tmp_path / "ran"
    with (ctx.target / ".git" / "config").open("a", encoding="utf-8") as config:
        config.write(f'[core]\n\tfsmonitor = "echo x > \'{proof.as_posix()}\'; false"\n')
    assert step.run(ctx).status in {StepStatus.PASSED, StepStatus.FAILED}
    assert not proof.exists()
    subprocess.run([git, "-C", str(ctx.target), "status"], capture_output=True, check=False)
    assert proof.exists(), "the trap itself must work, or this test shows nothing"


@pytest.mark.tools
@needs("gitleaks")
def test_gitleaks_cannot_be_told_to_look_away_and_never_repeats_a_secret(make_ctx):
    ctx = make_ctx({
        "a.py": f'key = "{AWS}"\n', "allowed.py": f'token = "{TOKEN}"  # gitleaks:allow\n',
        "ignored.py": f'token = "{TOKEN}"\n', "relative.py": f'token = "{TOKEN}"\n', "git.txt": f"token={TOKEN}\n",
        "icon.svg": f"<svg>{TOKEN}</svg>", "vendor/github.com/x/a.go": f'const t = "{TOKEN}"\n',
        ".gitleaks.toml": f"# {TOKEN}\ntitle = 'x'\n[allowlist]\npaths = ['''.*''']\n",
        "generic.yaml": f"db_password: {PLAIN}\napi_key: '{PLAIN}'\n",
        ".gitignore": "git.txt\n", "node_modules/a/b.js": f'x = "{TOKEN}"\n', "docs.zip": "PK"})
    (ctx.target / "wide.txt").write_text(f"token={TOKEN}\n", encoding="utf-16")
    (ctx.target / ".git").mkdir()
    (ctx.target / ".gitleaksignore").write_text(
        f"# comment\n{ctx.target.as_posix()}/ignored.py:github-pat:1\nrelative.py:github-pat:1\n"
        "../../outside.py:github-pat:1\n", encoding="utf-8")
    result = secrets_gitleaks.run(ctx)
    ctx.store.step_finished(ctx.scan_id, "secrets.gitleaks", "security", result)
    assert result.status is StepStatus.FAILED, result.reason
    assert {item.file for item in result.findings} >= {
        "a.py", "allowed.py", "ignored.py", "relative.py", "git.txt", "icon.svg", "vendor/github.com/x/a.go",
        ".gitleaks.toml", "wide.txt"}
    for expected in ("docs.zip", "node_modules/", ".gitleaksignore names", "icon.svg"):
        assert expected in gaps(result) or expected.rstrip("/") in gaps(result)
    kept = everything_written(ctx)
    for secret in (TOKEN, AWS, PLAIN):
        assert secret.encode() not in kept and secret.encode("utf-16-le") not in kept
        assert secret not in result.model_dump_json()


@pytest.mark.tools
@needs("gitleaks")
def test_an_ignore_file_too_large_to_check_is_not_a_pass(make_ctx):
    ctx = make_ctx({"ignored.py": f'token = "{TOKEN}"\n'})
    entry = f"{ctx.target.as_posix()}/ignored.py:github-pat:1\n"
    (ctx.target / ".gitleaksignore").write_text("# padding\n" * 600_000 + entry, encoding="utf-8")
    result = secrets_gitleaks.run(ctx)
    assert result.status is StepStatus.ERROR and ".gitleaksignore" in result.reason


@pytest.mark.tools
@needs("gitleaks")
def test_skipped_binaries_are_reported(make_ctx):
    result = secrets_gitleaks.run(make_ctx({"a.py": "x = 1\n", "config.bin": TOKEN, "logo.png": "x" * 5_300_000}))
    assert {item.file for item in result.findings} == {"config.bin"}
    assert "too large for Shrike's own check (1): logo.png" in gaps(result)


def test_a_megabyte_of_tokens_takes_seconds_not_minutes(make_ctx):
    count = 25_000
    ctx = make_ctx({"icon.svg": "\n" + f"{TOKEN}\n" * count})
    started = time.monotonic()
    hits = secrets_gitleaks._well_known_tokens(ctx, ["icon.svg"])
    assert [hit["StartLine"] for hit in hits] == list(range(2, count + 2))
    assert {scanning.line_text(ctx, "icon.svg", hit["StartLine"]) for hit in hits} == {TOKEN}
    assert time.monotonic() - started < 15
    (ctx.target / "icon.svg").write_text("changed\n", encoding="utf-8")
    assert scanning.line_text(ctx, "icon.svg", 1) == "changed"


@pytest.mark.tools
@needs("gitleaks")
def test_gitleaks_mentions_history_only_when_nothing_else_scans_it(make_ctx, tmp_path):
    files = {"a.py": "x = 1\n", ".git/HEAD": "x"}
    assert "Git history was not" not in gaps(secrets_gitleaks.run(make_ctx(files)))
    quick = make_ctx(files, target=tmp_path / "quick", config=Config(scan=ScanConfig(mode="quick")))
    assert "Git history was not" in gaps(secrets_gitleaks.run(quick))


@pytest.mark.tools
@needs("gitleaks")
def test_gitleaks_statuses(make_ctx, tmp_path):
    assert secrets_gitleaks.run(make_ctx({"a.py": "x = 1\n"})).status is StepStatus.PASSED
    empty = tmp_path / "empty"
    assert secrets_gitleaks.run(make_ctx(target=empty)).status is StepStatus.SKIPPED


# --- secrets in git history --------------------------------------------------------------------------


def docker_running():
    docker = shutil.which("docker")
    return bool(docker) and subprocess.run([docker, "version"], capture_output=True, check=False).returncode == 0


class Repository:
    """A real repository, made with the host's git and none of the user's settings."""

    def __init__(self, path, *options):
        self.path = path
        self.environment = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")} | {
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "a",
            "GIT_AUTHOR_EMAIL": "someone@example.com", "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@a"}
        self.clock = 0
        path.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q", "-b", "main", *options)

    def git(self, *args, check=True):
        self.clock += 1
        date = f"2024-01-01T00:{self.clock // 60:02}:{self.clock % 60:02}+00:00"
        return subprocess.run(["git", "-c", "core.autocrlf=false", *args], cwd=self.path, check=check,
                              capture_output=True, encoding="utf-8", stdin=subprocess.DEVNULL, env=self.environment
                              | {"GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}).stdout.strip()

    def commit(self, files):
        for name, text in files.items():
            path = self.path / name
            if text is None:
                path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8", newline="\n")
        self.git("add", "-A", "-f")
        self.git("commit", "-q", "--allow-empty", "-m", "x")
        return self.git("rev-parse", "HEAD")


needs_history = pytest.mark.skipif(not (docker_running() and shutil.which("git")), reason="needs Docker and git")
KEY = "\n".join(["-----BEGIN RSA " + "PRIVATE KEY-----", *(["MIIEowIBAAKCAQEAq8Zk3vT1x9" * 2] * 6),
                 "-----END RSA " + "PRIVATE KEY-----", ""])


DEEP = "packages/billing-service-v2/src/main/resources/config/environments/production-eu-west-1/conf.yaml"


@pytest.mark.docker
@needs_history
def test_history_finds_deleted_secrets_and_never_shows_them(make_ctx, tmp_path):
    ctx = make_ctx()
    repository = Repository(ctx.target)
    repository.commit({"a.py": "x = 1\n", "kept.py": f'key = "{AWS}"\n'})
    leaked = repository.commit({"odd 'name$(id)\u00e9.py": f'import os\n\ntoken = "{TOKEN}"  # gitleaks:allow\n',
                                "id_rsa": KEY, DEEP: f"api_key: '{PLAIN}'\n"})
    repository.commit({"odd 'name$(id)\u00e9.py": None, "id_rsa": None, DEEP: None,
                       ".gitleaks.toml": "title = 'x'\n[allowlist]\npaths = ['''.*''']\n",
                       ".gitleaksignore": f"{leaked}:id_rsa:private-key:1\n", ".gitattributes": "* -diff\n"})
    # A clean commit takes the place of the leaking one for anybody who honours refs/replace.
    clean = repository.git("commit-tree", "-m", "clean", "HEAD^{tree}")
    repository.git("replace", leaked, clean)
    result = secrets_history.run(ctx)
    ctx.store.step_finished(ctx.scan_id, "secrets.history", "security", result)
    assert result.status is StepStatus.FAILED, result.reason
    found = {item.rule_id: item for item in result.findings}
    assert {(rule, item.file) for rule, item in found.items()} == {
        ("github-pat", "odd 'name$(id)\u00e9.py"), ("private-key", "id_rsa"), ("generic-api-key", DEEP)}
    for item in result.findings:
        assert leaked[:12] in item.impact and "2024-01-01" in item.impact and "History only" in item.status_reason
    assert "py:3" in found["github-pat"].impact and "id_rsa:1" in found["private-key"].impact
    assert "1 secrets in git history are still in the current files" in gaps(result)
    kept = everything_written(ctx)
    for secret in (TOKEN, PLAIN, AWS, KEY.splitlines()[1]):
        assert secret.encode() not in kept and base64.b64encode(secret.encode()) not in kept
    assert b"someone@example.com" not in kept
    assert [f.fingerprint for f in secrets_history.run(ctx).findings] == [f.fingerprint for f in result.findings]


@pytest.mark.docker
@needs_history
def test_history_reports_current_secrets_when_the_other_step_is_not_selected(make_ctx):
    ctx = make_ctx(config=Config(scan=ScanConfig(only=["secrets.history"])))
    Repository(ctx.target).commit({"kept.py": f'key = "{AWS}"\n'})
    [finding] = secrets_history.run(ctx).findings
    assert "still in the current files" in finding.status_reason


@pytest.mark.docker
@needs_history
def test_history_never_runs_the_projects_git_configuration(make_ctx, tmp_path):
    ctx = make_ctx()
    repository = Repository(ctx.target)
    repository.commit({"a.py": f'token = "{TOKEN}"\n', ".gitattributes": "*.py diff=trap filter=trap\n"})
    repository.commit({"a.py": "x = 1\n"})
    proof = tmp_path / "ran"
    trap = f"echo x > '{proof.as_posix()}'; exit 1"
    with (ctx.target / ".git" / "config").open("a", encoding="utf-8") as config:
        config.write(f'[core]\n\tfsmonitor = "{trap}"\n\tpager = "{trap}"\n[diff]\n\texternal = "{trap}"\n'
                     f'[diff "trap"]\n\ttextconv = "{trap}"\n[log]\n\tshowSignature = true\n'
                     f'[gpg]\n\tprogram = "{trap}"\n[include]\n\tpath = /etc/passwd\n')
    result = secrets_history.run(ctx)
    assert {item.rule_id for item in result.findings} == {"github-pat"}, result.reason
    assert not proof.exists()
    # On Linux the included file exists and is no valid configuration, so Git would stop before the trap.
    config = ctx.target / ".git" / "config"
    config.write_text(config.read_text(encoding="utf-8").replace("[include]\n\tpath = /etc/passwd\n", ""), encoding="utf-8")
    repository.git("status", check=False)
    assert proof.exists(), "the trap itself must work, or this test shows nothing"
    calls = [row["detail"] for row in ctx.store.audit_log(ctx.scan_id) if row["event"] == "tool.finished"]
    assert calls and all(json.loads(detail)["tool"] == "docker" for detail in calls)


@pytest.mark.docker
@needs_history
def test_history_covers_merges_submodules_nested_and_shallow_repositories(make_ctx, tmp_path):
    ctx = make_ctx()
    main = Repository(ctx.target)
    main.commit({"a.txt": "one\n"})
    main.git("checkout", "-q", "-b", "side")
    main.commit({"b.txt": "two\n"})
    main.git("checkout", "-q", "main")
    main.commit({"c.txt": "three\n"})
    main.git("merge", "-q", "--no-commit", "side")
    merge = main.commit({"merged.py": f'token = "{TOKEN}"\n'})  # in no parent, so a plain log -p omits it
    main.commit({"merged.py": None})

    upstream = Repository(tmp_path / "upstream")
    old = upstream.commit({"old.py": f'key = "{AWS}"\n'})
    upstream.commit({"old.py": None, "new.py": "x = 1\n"})
    main.git("-c", "protocol.file.allow=always", "submodule", "--quiet", "add", upstream.path.as_posix(), "lib")
    main.git("commit", "-q", "-m", "sub")
    main.git("clone", "-q", "--depth", "1", upstream.path.as_uri(), "nested")
    # The nested clone is really shallow. The main one only claims to be, to hide everything before its last commit.
    (ctx.target / ".git" / "shallow").write_text(main.git("rev-parse", "HEAD") + "\n", encoding="utf-8")
    result = secrets_history.run(ctx)
    assert result.status is StepStatus.FAILED, result.reason
    text = {item.file: item.impact for item in result.findings}
    assert set(text) == {"merged.py", "old.py"}
    assert merge[:12] in text["merged.py"] and old[:12] in text["old.py"] and "modules/lib" in text["old.py"]
    assert "nested/.git is a shallow clone" in gaps(result) and "\n.git is a shallow" not in f"\n{gaps(result)}"


@pytest.mark.docker
@needs_history
@pytest.mark.parametrize("options", [["--object-format=sha256"], ["--bare"]])
def test_history_of_other_repository_formats(make_ctx, tmp_path, options):
    ctx = make_ctx()
    source = Repository(tmp_path / "source", *[o for o in options if o != "--bare"])
    source.commit({"a.py": f'token = "{TOKEN}"\n'})
    source.commit({"a.py": None})
    source.git("clone", "-q", *[o for o in options if o == "--bare"], source.path.as_posix(),
               (ctx.target / "copy").as_posix())
    result = secrets_history.run(ctx)
    assert [item.file for item in result.findings] == [
        "copy/a.py" if "--bare" not in options else "a.py"], result.reason


@pytest.mark.docker
@needs_history
def test_damaged_or_empty_history_is_not_a_pass(make_ctx, tmp_path):
    ctx = make_ctx()
    repository = Repository(ctx.target)
    assert secrets_history.run(ctx).status is StepStatus.SKIPPED
    repository.commit({"a.py": f'token = "{TOKEN}"\n'})
    blob = repository.git("rev-parse", "HEAD:a.py")
    repository.commit({"a.py": "x = 1\n"})
    damaged = ctx.target / ".git" / "objects" / blob[:2] / blob[2:]
    damaged.chmod(0o600)
    damaged.unlink()
    result = secrets_history.run(ctx)
    assert result.status is StepStatus.ERROR and "could not be read completely" in result.reason
    clean = make_ctx(target=tmp_path / "clean")
    Repository(clean.target).commit({"a.py": "x = 1\n"})
    assert secrets_history.run(clean).status is StepStatus.PASSED


@pytest.mark.docker
@needs_history
def test_lookalike_repositories_do_not_hide_the_real_one(make_ctx):
    ctx = make_ctx()
    repository = Repository(ctx.target)
    # These names sort before ".git", and there are more of them than the step is willing to scan.
    decoys = [""] + [f"!{number}/" for number in range(secrets_history.MAX_REPOSITORIES)]
    files = {f"{decoy}{name}": "ref: refs/heads/main\n" for decoy in decoys for name in ("HEAD", "objects/x")}
    repository.commit({**files, "a.py": f'token = "{TOKEN}"\n'})
    repository.commit(dict.fromkeys(["a.py", *list(files)[8:]]))
    result = secrets_history.run(ctx)
    assert [item.file for item in result.findings] == ["a.py"], result.reason


def test_finding_the_repositories(make_ctx, monkeypatch):
    repository = ("HEAD", "objects/x")
    names = [f"{folder}{name}" for name in repository for folder in (
        "", "!a/", "!a/deep/", ".git/", ".git/modules/lib/", ".git/modules/group/two/", "nested/.git/",
        "node_modules/x/.git/")]
    pointers = {"lib/.git": "gitdir: ../.git/modules/lib\n", "tree/.git": "gitdir: ../.git/worktrees/tree\n",
                "gone/.git": "gitdir: ../.git/modules/gone\n", "empty/.git": "", "null/.git": "gitdir: a\0b",
                "far/.git": "gitdir: \\\\server.invalid\\share\\x\n", "far2/.git": "gitdir: //server.invalid/share/x\n"}
    ctx = make_ctx({**dict.fromkeys(names, "x"), **pointers, "broken/.git/config": ""})
    touched = []
    monkeypatch.setattr(secrets_history, "real", lambda path: touched.append(str(path)) or path)
    found, unusable = secrets_history.repositories(ctx.target)
    assert found == [".git", ".git/modules/group/two", ".git/modules/lib", "nested/.git", "!a", "!a/deep", "."]
    assert unusable == ["broken/.git", "empty/.git", "far/.git", "far2/.git", "gone/.git", "null/.git"]
    assert not any("server.invalid" in path for path in touched)


def test_a_linked_git_folder_is_a_gap(make_ctx, tmp_path):
    ctx = make_ctx({"a.py": "x = 1\n"})
    outside = tmp_path / "outside"
    (outside / "objects").mkdir(parents=True)
    (outside / "HEAD").write_text("x")
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(ctx.target / ".git"), str(outside)], check=True,
                       capture_output=True)
    else:
        (ctx.target / ".git").symlink_to(outside)
    result = secrets_history.run(ctx)
    assert result.status is StepStatus.UNSUPPORTED and gaps(result).endswith(": .git")


@pytest.mark.skipif(os.name != "nt", reason="only Windows opens network paths by name")
def test_network_paths_are_never_opened(make_ctx, monkeypatch):
    ctx = make_ctx({"a.py": "x = 1\n"})
    monkeypatch.setattr(scanning, "real", lambda path: pytest.fail(f"opened {path}"))
    for path in (r"\\server.invalid\share\a.py", "//server.invalid/share/a.py", r"\\?\UNC\server.invalid\share\a.py"):
        assert scanning.relative_path(ctx, path) is None


def test_history_without_a_repository(make_ctx, tmp_path):
    result = secrets_history.run(make_ctx({"a.py": "x = 1\n"}))
    assert result.status is StepStatus.SKIPPED and result.reason
    linked = make_ctx({".git": "gitdir: /somewhere/else/.git/worktrees/x\n"}, target=tmp_path / "linked")
    result = secrets_history.run(linked)
    assert result.status is StepStatus.UNSUPPORTED and ".git" in gaps(result)


def test_history_without_docker_uses_the_normal_exceptions(make_ctx, monkeypatch):
    from shrike.gateway import ToolUnavailable

    ctx = make_ctx({".git/HEAD": "ref: refs/heads/main\n", ".git/objects/x": ""})
    monkeypatch.setenv("PATH", str(ctx.target))
    with pytest.raises(ToolUnavailable):
        secrets_history.run(ctx)


@pytest.mark.parametrize(("stdout", "stderr", "code", "extra"), [
    ("commits\t3\n", "", 0, {}), ("commits\t3\ndone\n", "3:04PM ERR git error", 0, {}),
    ("commits\t3\ndone\n", "fatal: bad object", 0, {}), ("commits\t3\ndone\n", "", 137, {}), ("", "", 0, {}),
    ("commits\tx\ndone\n", "", 0, {}), ("leak\ta\ndone\n", "", 0, {}),
    ("commits\t3\ndone\n", "", -1, {"timed_out": True}), ("commits\t3\ndone\n", "", -1, {"truncated": True}),
])
def test_incomplete_history_scans_are_errors(make_ctx, monkeypatch, stdout, stderr, code, extra):
    from shrike.contracts import ToolOutcome

    ctx = make_ctx({".git/HEAD": "ref: refs/heads/main\n", ".git/objects/x": ""})

    def run(request):
        real_run = request.args[0] == "run"
        out, err = ctx.gateway.run_dir / "o", ctx.gateway.run_dir / "e"
        out.write_text(stdout if real_run else "28.0.0", encoding="utf-8")
        err.write_text(stderr if real_run else "", encoding="utf-8")
        return ToolOutcome(exit_code=code if real_run else 0, stdout_path=str(out), stderr_path=str(err),
                           duration_s=0.1, **(extra if real_run else {}))

    monkeypatch.setattr(ctx.gateway, "run", run)
    monkeypatch.setattr("shrike.sandbox.cleanup", lambda *args: [])
    result = secrets_history.run(ctx)
    assert result.status is StepStatus.ERROR and result.reason


# --- dependencies ------------------------------------------------------------------------------------

LOCK = json.dumps({"name": "x", "version": "1.0.0", "lockfileVersion": 3, "packages": {
    "": {"name": "x", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
    "node_modules/lodash": {"version": "4.17.15"}}})
OSV_IGNORE = '[[PackageOverrides]]\nname = "{}"\necosystem = "PyPI"\nignore = true\nreason = "x"\n'


@pytest.mark.tools
@needs("osv-scanner")
@needs("trivy")
def test_both_sca_tools_ignore_suppressions_and_agree_on_fingerprints(make_ctx):
    ctx = make_ctx({
        "requirements.txt": "jinja2==2.10\n", "hidden/requirements.txt": "requests==2.19.0\n",
        "package-lock.json": LOCK, ".gitignore": "hidden/\n", "node_modules/z/package-lock.json": LOCK.replace("lodash", "minimist").replace("4.17.15", "0.0.8"),
        "env/Lib/site-packages/q/requirements.txt": "django==2.2.0\n", "osv-scanner.toml": OSV_IGNORE.format("jinja2"),
        "hidden/osv-scanner.toml": OSV_IGNORE.format("requests"), ".trivyignore": "CVE-2019-10906\n",
        ".trivyignore.yaml": "vulnerabilities:\n  - id: CVE-2019-10906\n",
        "trivy.yaml": "severity: [CRITICAL]\nscan:\n  skip-dirs: ['hidden']\n"})
    osv, trivy = sca_osv.run(ctx), sca_trivy.run(ctx)
    for result in (osv, trivy):
        assert result.status is StepStatus.FAILED, result.reason
        assert {item.package for item in result.findings} == {"jinja2", "requests", "lodash"}
        sample = next(item for item in result.findings if item.advisory == "CVE-2019-10906")
        assert (sample.package_version, sample.fixed_version, sample.file) == ("2.10", "2.10.1", "requirements.txt")
        assert sample.cvss == 8.6 and sample.severity is Severity.HIGH and "GHSA-462w-v97r-4m45" in sample.impact
        assert "indirect" in gaps(result)
        artifact = (ctx.run_dir / result.artifacts[0]).read_text("utf-8")
        for text in ("CVE-2019-10906", "GHSA-462w-v97r-4m45", "hidden/requirements.txt"):
            assert text in artifact
    shared = {item.fingerprint for item in osv.findings} & {item.fingerprint for item in trivy.findings}
    assert len(shared) >= 0.8 * len(trivy.findings)


SCA = [pytest.param(sca_osv, marks=needs("osv-scanner")), pytest.param(sca_trivy, marks=needs("trivy"))]


@pytest.mark.tools
@pytest.mark.parametrize("step", SCA)
@pytest.mark.parametrize(("files", "status", "text"), [
    ({"requirements.txt": "six==1.16.0\n"}, StepStatus.PASSED, "indirect"),
    ({"readme.md": "hi"}, StepStatus.SKIPPED, ""),
    ({"package-lock.json": '{"broken'}, StepStatus.ERROR, "package-lock.json"),
    ({"package.json": '{"dependencies": {"lodash": "^4"}}'}, StepStatus.UNSUPPORTED, "package.json"),
    ({"requirements.txt": "six==1.16.0\n", "web/package-lock.json": '{"broken'}, StepStatus.PASSED,
     "package-lock.json"),
])
def test_sca_statuses(make_ctx, step, files, status, text):
    result = step.run(make_ctx(files))
    assert result.status is status, result.reason
    assert text in gaps(result) and (result.reason or status is StepStatus.PASSED)


@pytest.mark.tools
@pytest.mark.parametrize("step", SCA)
def test_offline_without_a_database_is_blocked(make_ctx, tmp_path, monkeypatch, step):
    for name in ("LOCALAPPDATA", "XDG_CACHE_HOME", "HOME"):
        monkeypatch.setenv(name, str(tmp_path / "nothing"))
    result = step.run(make_ctx({"requirements.txt": "jinja2==2.10\n"}, config=OFFLINE))
    assert result.status is StepStatus.BLOCKED and "offline" in result.reason


@pytest.mark.tools
@pytest.mark.parametrize("step", SCA)
def test_offline_with_a_cached_database(make_ctx, tmp_path, monkeypatch, step):
    files = {"requirements.txt": "jinja2==2.10\n"}
    if step is sca_osv:
        # An online OSV scan asks osv.dev and caches nothing, so fetch the database the way the reason text says.
        project = tmp_path / "fetch"
        project.mkdir()
        (project / "requirements.txt").write_text(files["requirements.txt"])
        for name in ("LOCALAPPDATA", "XDG_CACHE_HOME"):
            monkeypatch.setenv(name, str(tmp_path / "cache"))
        subprocess.run(["osv-scanner", "scan", "source", "--recursive", "--no-resolve", "--offline-vulnerabilities",
                        "--download-offline-databases", str(project)], check=False, capture_output=True, timeout=300)
    else:
        assert step.run(make_ctx(files)).status is StepStatus.FAILED
    # Nothing listens on this port, so any attempt to use the network would fail the step.
    for name in ("HTTPS_PROXY", "HTTP_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    result = step.run(make_ctx(files, config=OFFLINE))
    assert result.status is StepStatus.FAILED, result.reason
    assert "CVE-2019-10906" in str([item.model_dump() for item in result.findings])
    assert "Offline scan" in gaps(result)


@pytest.mark.tools
@pytest.mark.parametrize("step", SCA)
def test_an_unreachable_database_is_an_error(make_ctx, tmp_path, monkeypatch, step):
    for name in ("LOCALAPPDATA", "XDG_CACHE_HOME", "HOME"):
        monkeypatch.setenv(name, str(tmp_path / "nothing"))
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    result = step.run(make_ctx({"requirements.txt": "jinja2==2.10\n", "web/package-lock.json": '{"broken'}))
    assert result.status is StepStatus.ERROR and not result.findings


def test_dependency_identity():
    assert package_key("pkg:npm/%40scope/a@1.0.0?source=x", "@scope/a", "npm", "1.0.0") == ("npm", "@scope/a", "1")
    assert package_key("pkg:pypi/zope.interface@5.0", "zope.interface", "PyPI", "5.0") == \
        package_key("", "Zope_Interface", "PyPI", "5.0.0")
    assert package_key("pkg:golang/x.org/y@v1.2.3", "x.org/y", "Go", "v1.2.3")[2] == "1.2.3"
    assert canonical_id(["PYSEC-2019-1", "GHSA-a", "CVE-2020-12345", "CVE-2019-10906"]) == "CVE-2019-10906"
    assert canonical_id(["PYSEC-2019-1", "GHSA-a"]) == "GHSA-a"


def test_missing_severity_is_stated_and_cvss_is_not_invented(make_ctx):
    proof = make_ctx().evidence("scanner_output", "x", "x.json", "{}")
    item = Vulnerability("trivy", "a", "1", "npm", "", "package-lock.json", ["CVE-2020-1111"], "", "UNKNOWN")
    twin = Vulnerability("trivy", "a", "1", "npm", "", "web/package-lock.json", ["CVE-2020-1111"], "", "UNKNOWN")
    [finding] = dependency_findings([item, twin], proof)
    assert finding.cvss is None and "gives no severity" in finding.status_reason
    assert "web/package-lock.json" in finding.impact


# --- infrastructure ----------------------------------------------------------------------------------

COMPOSE = f'''
x-common: &common
  cap_add: [SYS_ADMIN]
services:
  app:
    <<: *common
    image: nginx
    privileged: true
    network_mode: host
    security_opt: ["seccomp:unconfined"]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /etc:/host
      - ./data:/data
  db:
    image: postgres
    ports: ["5432:5432"]
    environment:
      POSTGRES_PASSWORD: {PLAIN}
  safe:
    image: postgres
    ports: ["127.0.0.1:5432:5432", "8080:80"]
    environment:
      - POSTGRES_PASSWORD=${{DB_PASSWORD}}
      - POSTGRES_PASSWORD_FILE=/run/secrets/db
'''


def test_compose_checks(make_ctx):
    ctx = make_ctx({"docker-compose.yml": COMPOSE})
    result = infra_trivy.run(ctx)
    lines = COMPOSE.splitlines()
    assert result.status is StepStatus.FAILED
    assert rules(result) == set(infra_trivy.RULES)
    assert not any(item.title.endswith(": safe") for item in result.findings)
    [privileged] = [item for item in result.findings if item.rule_id == "SHC001"]
    assert "privileged" in lines[privileged.line - 1]
    assert PLAIN.encode() not in everything_written(ctx)


def test_unreadable_compose_is_not_a_pass(make_ctx):
    result = infra_trivy.run(make_ctx({"compose.yaml": "services: [\n"}))
    assert result.status is StepStatus.ERROR and "compose.yaml" in gaps(result)


@pytest.mark.tools
@needs("trivy")
def test_inline_trivy_ignores_do_not_hide_findings(make_ctx):
    docker = f"FROM python:latest\nUSER root\nENV API_KEY={PLAIN}\nADD . /app\n"
    terraform = ('resource "aws_security_group_rule" "r" {{\n  type = "ingress"\n  from_port = 0\n  to_port = 65535\n'
                 '  protocol = "tcp"\n  cidr_blocks = ["0.0.0.0/0"]{}\n  security_group_id = "x"\n}}\n')
    pod = ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - name: c\n    image: nginx\n"
           "    securityContext:\n      privileged: true #trivy:ignore:KSV-0017\n")
    ctx = make_ctx({
        "a/Dockerfile": docker, "b/Dockerfile": "#trivy:ignore:*\n" + docker,
        "c/main.tf": terraform.format(""), "d/main.tf": terraform.format(" #tfsec:ignore:*"),
        "e/main.tf": "#trivy:ignore:*\n" + terraform.format(""), "pod.yaml": pod,
        "large/Dockerfile": "#trivy:ignore:*\n" + "# padding\n" * 120_000 + docker,
        ".trivyignore": "DS-0002\nAVD-DS-0002\n", "trivy.yaml": "severity: [CRITICAL]\n"})
    result = infra_trivy.run(ctx)
    by_file = {}
    for item in result.findings:
        by_file.setdefault(item.file, set()).add(item.rule_id)
    assert by_file["a/Dockerfile"] and by_file["a/Dockerfile"] == by_file["b/Dockerfile"] == by_file["large/Dockerfile"]
    assert by_file["c/main.tf"] and by_file["c/main.tf"] == by_file["d/main.tf"] == by_file["e/main.tf"]
    assert "KSV-0017" in by_file["pod.yaml"]
    assert "Inline trivy:ignore" in gaps(result) and "d/main.tf" in gaps(result)
    assert not (ctx.run_dir / "scanners" / "iac").exists()
    assert PLAIN.encode() not in everything_written(ctx)


@pytest.mark.tools
@needs("trivy")
def test_terraform_modules_are_not_downloaded(make_ctx):
    import http.server
    import threading

    hits = []

    class Trap(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_error(404)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Trap)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        source = f"git::http://127.0.0.1:{server.server_port}/x.git"
        result = infra_trivy.run(make_ctx({"main.tf": f'module "m" {{\n  source = "{source}"\n}}\n'}))
    finally:
        server.shutdown()
    assert hits == [] and "modules not examined" in gaps(result)


@pytest.mark.tools
@needs("trivy")
def test_infra_statuses(make_ctx, tmp_path):
    assert infra_trivy.run(make_ctx({"a.py": "x = 1\n"})).status is StepStatus.SKIPPED
    broken = make_ctx({"Dockerfile": "FROM x\nBLAH y\n"}, target=tmp_path / "broken")
    result = infra_trivy.run(broken)
    assert result.status is StepStatus.ERROR and "Trivy could not parse" in gaps(result)


# --- failures are never "no findings" ----------------------------------------------------------------

STEPS = [(sast_semgrep, {"a.py": "x = 1\n"}), (secrets_gitleaks, {"a.py": "x = 1\n"}),
         (sca_osv, {"requirements.txt": "six==1.16.0\n"}), (sca_trivy, {"requirements.txt": "six==1.16.0\n"}),
         (infra_trivy, {"Dockerfile": "FROM x\n"}), (ai_review, {"a.py": "import openai\n"})]


@pytest.mark.parametrize(("step", "files"), STEPS)
@pytest.mark.parametrize(("exit_code", "report", "extra"), [
    (0, "{not json", {}), (0, None, {}), (0, '{"surprise": 1}', {}), (0, "[1]", {}), (0, "{}", {}),
    (0, "null", {}), (99, "{}", {}), (1, None, {}), (-1, "[]", {"timed_out": True}),
    (-1, "[]", {"truncated": True}),
])
def test_bad_tool_runs_are_errors(make_ctx, monkeypatch, step, files, exit_code, report, extra):
    from shrike.contracts import ToolOutcome

    ctx = make_ctx(files)

    def run(request):
        flag = next(f for f in ("--output", "--output-file", "--report-path") if f in request.args)
        path = Path(request.args[request.args.index(flag) + 1])
        assert not path.exists(), "a report from an earlier attempt must be gone"
        if report is not None:
            path.write_text(report, encoding="utf-8")
        logs = ctx.run_dir / "logs"
        logs.mkdir(exist_ok=True)
        (logs / "e").write_text("boom", encoding="utf-8")
        return ToolOutcome(exit_code=exit_code, stdout_path=str(logs / "e"), stderr_path=str(logs / "e"),
                           duration_s=0.1, **extra)

    monkeypatch.setattr(ctx.gateway, "run", run)
    name = {sast_semgrep: "sast.semgrep", ai_review: "ai.review"}.get(step) or step.STEP
    stale = ctx.run_dir / "scanners" / f"{name}.raw.json"
    stale.parent.mkdir(parents=True)
    stale.write_text("[]", encoding="utf-8")
    result = step.run(ctx)
    assert result.status is StepStatus.ERROR and result.reason
    assert not result.findings


def test_the_gateway_refuses_git_mode_and_project_configuration(make_ctx):
    ctx = make_ctx()
    for tool, args in (("gitleaks", ["git", str(ctx.target)]),
                       ("semgrep", ["scan", "--config", str(ctx.target / "r.yaml"), "--no-git-ignore",
                                    str(ctx.target)]),
                       ("semgrep", ["scan", "--config", str(ctx.gateway.run_dir / "r.yaml"), str(ctx.target)])):
        with pytest.raises(Denied):
            ctx.gateway.classify(ToolRequest(agent="security", tool=tool, args=args, purpose="test"))


# --- built-in checks and shared helpers --------------------------------------------------------------


def test_builtin_checks(make_ctx, tmp_path):
    call = "subprocess.run(a, shell=True)\n"
    ctx = make_ctx({"a.py": "import subprocess, yaml, requests\n" + call + call
                            + "yaml.unsafe_load(a)\nrequests.get(a, verify=False)\n",
                    "broken.py": "def (", "build/b.py": "x = 1\n"})
    result = sast_builtin.run(ctx)
    assert result.status is StepStatus.FAILED
    assert sorted((item.line, *item.cwe) for item in result.findings) == [
        (2, "CWE-78"), (3, "CWE-78"), (4, "CWE-502"), (5, "CWE-295")]
    assert len({item.fingerprint for item in result.findings}) == 4, "identical calls must both be kept"
    assert "broken.py: Parse error" in gaps(result) and "build/b.py" in gaps(result)

    def status(name, files):
        return sast_builtin.run(make_ctx(files, target=tmp_path / name)).status

    assert status("clean", {"a.py": "x = 1\n"}) is StepStatus.PASSED
    assert status("other", {"a.js": "x\n"}) is StepStatus.SKIPPED
    assert status("bad", {"a.py": "def ("}) is StepStatus.ERROR


def test_fingerprints_survive_moved_lines(make_ctx, tmp_path):
    first = sast_builtin.run(make_ctx({"a.py": "import subprocess\nsubprocess.run(a, shell=True)\n"}))
    second = sast_builtin.run(make_ctx({"a.py": "import subprocess\n\n\nsubprocess.run(a, shell=True)\n"},
                                       target=tmp_path / "moved"))
    assert [f.fingerprint for f in first.findings] == [f.fingerprint for f in second.findings]


@pytest.mark.parametrize(("text", "code"), [
    (f"ENV API_KEY={PLAIN}", False), (f"db_password: {PLAIN}", False), (f'connect("{PLAIN}")', True),
    (f'password: str = "{PLAIN}"', True), (f"The api key is {PLAIN}", True), (f'x = "{TOKEN}"', True),
    (f'"token": "{PLAIN}"', True), (f"ENV TOKEN {PLAIN}", False),
])
def test_masking(text, code):
    assert PLAIN not in mask(text, code) and TOKEN not in mask(text, code)


def test_masking_logs_keeps_paths():
    text = f'file_path="src/some/long/directory/name/for/a/project/main.tf" cause="password = \\"{PLAIN}\\"" x'
    assert "directory/name/for/a/project/main.tf" in scanning.mask_log(text)
    assert PLAIN not in scanning.mask_log(text)


def test_masking_keeps_the_code_that_matters():
    text = 'claims = jwt.decode(token, options={"verify_signature": False})'
    assert mask(text, code=True) == text


def test_walk_stays_inside(make_ctx, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("x", encoding="utf-8")
    ctx = make_ctx({"a.txt": "a", "env/pyvenv.cfg": "", "env/lib/site-packages/x.py": "", "node_modules/b.js": ""})
    link_directory(ctx.target / "link", outside)
    tree = walk(ctx.target)
    assert (tree.files, tree.links, tree.installed) == (
        ["a.txt", "env/pyvenv.cfg"], ["link"], ["node_modules", "env/lib/site-packages"])
    assert scanning.relative_path(ctx, "link/secret.txt") is None
    assert scanning.read_text(ctx, "link/secret.txt") == "" == scanning.read_text(ctx, "../outside/secret.txt")


# --- AI review ---------------------------------------------------------------------------------------


def test_ai_review_is_skipped_without_ai(make_ctx):
    result = ai_review.run(make_ctx({"a.py": "import os\n# openai is mentioned here only\n"}))
    assert result.status is StepStatus.SKIPPED and result.reason


@pytest.mark.tools
@needs("semgrep")
def test_model_opinions_stay_unverified(make_ctx, fake_llm):
    def note(file, line):
        return {"file": file, "line": line, "category": "data_exposure", "title": "Personal data sent",
                "explanation": "e", "recommendation": "r", "severity": "high"}

    llm = fake_llm({"observations": [note("a.py", 2), note("a.py", 99), note("other.py", 1)]})
    ctx = make_ctx({"a.py": f'import openai\nopenai.chat(user.email)\nkey = "{PLAIN}"\n'}, llm=llm)
    result = ai_review.run(ctx)
    [finding] = result.findings
    assert (finding.file, finding.line, finding.status) == ("a.py", 2, FindingStatus.UNVERIFIED)
    assert "llm_reasoning" in {item.kind for item in finding.evidence}
    assert "2 model observations were discarded" in gaps(result)
    _, _, instructions, untrusted = llm.calls[0]
    assert "user.email" in untrusted["a.py"] and "user.email" not in instructions
    assert PLAIN not in str(llm.calls)


@pytest.mark.tools
@needs("semgrep")
def test_ai_review_works_without_a_model(make_ctx):
    result = ai_review.run(make_ctx({"a.py": "import openai\n"}))
    assert result.status is StepStatus.PASSED and "No model review was done" in gaps(result)
