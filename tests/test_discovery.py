"""Discovery over small projects written at test time."""

import json
import os
import re
import sys
import time
from pathlib import Path

import pytest

from shrike.contracts import Manifest, StepStatus
from shrike.discovery.files import scan_tree, strip_comments
from shrike.discovery.locks import is_transitive
from shrike.discovery.structured import Malformed, load_xml, load_yaml
from shrike.gateway import Cancelled
from shrike.steps import discover

ROOT = Path(__file__).resolve().parents[1]


def scan(ctx):
    result = discover.run(ctx)
    assert result.status is StepStatus.COMPLETED, result.reason
    return ctx.load("manifest", Manifest), result


def names(items):
    return {item.name for item in items}


def routes(manifest):
    return {f"{item.method} {item.path}": item.auth_hint for item in manifest.endpoints}


FLASK = {
    "requirements.txt": "Flask==3.0.0\nflask-login>=0.6  # sessions\npsycopg2-binary\n-r other.txt\n",
    "requirements-dev.txt": "pytest==8.0\n",
    "shop/__init__.py": (
        "from flask import Flask\n"
        "def create_app():\n"
        "    app = Flask(__name__)\n"
        "    from . import users\n"
        "    from .admin import bp as admin_bp\n"
        "    app.register_blueprint(users.bp, url_prefix='/api/users')\n"
        "    app.register_blueprint(admin_bp)\n"
        "    @app.route('/health')\n"
        "    def health(): return 'ok'\n"
        "    return app\n"),
    "shop/users.py": (
        "import os\nfrom flask import Blueprint, request\n"
        "bp = Blueprint('users', __name__, url_prefix='/ignored')\n"
        "KEY = os.environ['PAYMENT_KEY']\nMODE = os.getenv('SHOP_MODE', 'dev')\n"
        "@bp.route('/<int:user_id>', methods=['GET', 'DELETE'])\ndef user(user_id): ...\n"
        "@bp.post('/login')\ndef login(): return request.form['password']\n"),
    "shop/admin.py": (
        "from flask import Blueprint\nfrom flask_login import login_required\n"
        "bp = Blueprint('admin', __name__, url_prefix='/admin')\n"
        "@bp.route('/stats')\n@login_required\ndef stats(): ...\n"),
    "shop/templates/index.html": "<form><input type='email' name='email'></form>",
    "tests/test_users.py": "from flask import Flask\napp = Flask('t')\n@app.route('/only-in-tests')\ndef x(): ...\n",
}


def test_flask_project(make_ctx):
    manifest, _ = scan(make_ctx(files=FLASK))
    assert "Flask" in names(manifest.frameworks)
    assert manifest.app_types == ["web", "api"]
    assert routes(manifest) == {
        "GET /health": None, "GET /api/users/{user_id}": None, "DELETE /api/users/{user_id}": None,
        "POST /api/users/login": None, "GET /admin/stats": "login_required"}
    versions = {item.name: (item.version, item.dev) for item in manifest.dependencies}
    assert versions == {"Flask": ("3.0.0", False), "flask-login": (">=0.6", False),
                        "psycopg2-binary": (None, False), "pytest": ("8.0", True)}
    assert "PostgreSQL" in names(manifest.data_stores)
    assert {"PAYMENT_KEY", "SHOP_MODE"} == names(manifest.env_vars)
    assert any("PAYMENT_KEY" in item for item in manifest.blockers)
    assert not any("SHOP_MODE" in item for item in manifest.blockers)
    assert {"password", "email"} <= names(manifest.sensitive_data)
    assert [(item.name, item.file) for item in manifest.test_suites] == [("pytest", "tests")]
    assert "shop:create_app()" in names(manifest.entry_points)
    assert manifest.package_managers == ["pip"]


def test_fastapi_project(make_ctx):
    manifest, _ = scan(make_ctx(files={
        "pyproject.toml": ('[project]\nname="api"\ndependencies=["fastapi>=0.110", "stripe @ git+https://tok@host/x"]\n'
                           '[dependency-groups]\ndev=["ruff==0.5.0"]\n'),
        "uv.lock": 'version = 1\n\n[[package]]\nname = "fastapi"\nversion = "0.111.0"\n',
        "app/main.py": (
            "from fastapi import FastAPI, Depends\nfrom app.routers import items\nfrom app.deps import get_session\n"
            "app = FastAPI()\napp.include_router(items.router, prefix='/v1')\n"
            "@app.get('/ping')\nasync def ping(db=Depends(get_session)): ...\n"),
        "app/deps.py": "def get_session(): ...\ndef get_current_user(): ...\n",
        "app/routers/__init__.py": "",
        "app/routers/items.py": (
            "from typing import Annotated\nfrom fastapi import APIRouter, Depends\n"
            "from fastapi.security import OAuth2PasswordBearer\nfrom pydantic import BaseModel\n"
            "from app.deps import get_current_user\n"
            "scheme = OAuth2PasswordBearer(tokenUrl='token')\n"
            "router = APIRouter(prefix='/items')\n"
            "class Card(BaseModel):\n    card_number: str\n"
            "@router.get('/{item_id:path}')\ndef read(user: Annotated[dict, Depends(get_current_user)]): ...\n"
            "@router.post('')\ndef create(card: Card): ...\n"),
        "app/settings.py": (
            "from pydantic_settings import BaseSettings, SettingsConfigDict\n"
            "class Settings(BaseSettings):\n    model_config = SettingsConfigDict(env_prefix='SHOP_')\n"
            "    secret_key: str\n    debug: bool = False\n"),
    }))
    assert routes(manifest) == {"GET /ping": None, "GET /v1/items/{item_id}": "get_current_user",
                                "POST /v1/items": None}
    assert manifest.app_types == ["api"]
    assert "FastAPI OAuth2PasswordBearer" in names(manifest.auth)
    assert {"SHOP_SECRET_KEY", "SHOP_DEBUG"} == names(manifest.env_vars)
    assert "card_number" in names(manifest.sensitive_data)
    versions = {item.name: item.version for item in manifest.dependencies}
    assert versions == {"fastapi": "0.111.0", "stripe": None, "ruff": "0.5.0"}
    assert {"uv"} == set(manifest.package_managers)
    assert "Stripe" in names(manifest.integrations)


def test_express_project(make_ctx):
    manifest, _ = scan(make_ctx(files={
        "package.json": json.dumps({
            "name": "shop", "scripts": {"start": "API_KEY=abcdef node server.js", "test": "jest"},
            "dependencies": {"express": "^4.18.0", "mongoose": "^8.0.0", "jsonwebtoken": "latest"},
            "devDependencies": {"jest": "^29.0.0"}}),
        "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
            "": {}, "node_modules/express": {"version": "4.19.2"}}}),
        "server.js": (
            "const express = require('express');\nconst users = require('./routes/users');\n"
            "const app = express();\napp.use(express.json());\n"
            "// app.get('/commented', x)\n"
            "app.get('setting');\n"
            "app.use('/api/users', users);\n"
            "app.get('/health', (req, res) => res.send('ok'));\napp.listen(process.env.PORT);\n"),
        "routes/users.js": (
            "const router = require('express').Router();\nconst { requireAuth } = require('../auth');\n"
            "const r2 = express.Router();\n"
            "r2.get('/:id', requireAuth, async (req, res) => res.json(req.body.password));\n"
            "r2.route('/').get(list).post(requireAuth, create);\n"
            "module.exports = r2;\n"),
        "auth.js": "module.exports = { requireAuth };\n",
        "client.js": "axios.get('/not-a-route'); fetch('https://api.partner.com/v1');\n",
        "node_modules/evil/index.js": "const app = express(); app.get('/vendored', x);\n",
    }))
    assert routes(manifest) == {
        "GET /health": None, "GET /api/users/{id}": "requireAuth", "GET /api/users/": None,
        "POST /api/users/": "requireAuth"}
    versions = {item.name: item.version for item in manifest.dependencies}
    assert versions == {"express": "4.19.2", "mongoose": "^8.0.0", "jsonwebtoken": None, "jest": "^29.0.0"}
    assert {"MongoDB"} == names(manifest.data_stores)
    assert "api.partner.com" in names(manifest.integrations)
    assert "PORT" in names(manifest.env_vars)
    start = next(item for item in manifest.entry_points if item.name == "npm start")
    assert start.detail == "node server.js"
    assert {"jest", "npm test"} == names(manifest.test_suites)
    assert "api" in manifest.app_types


def test_dotnet_and_ruby_suites_are_recognised(make_ctx):
    manifest, _ = scan(make_ctx(files={
        "Shop.Tests/Shop.Tests.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>",
        "Shop.Tests/CartTests.cs": "class CartTests {}\n", "Shop/Cart.cs": "class Cart {}\n",
        "test/cart_test.rb": "require 'minitest'\n", "test/test_helper.rb": "require 'minitest'\n",
    }))
    assert {(item.name, item.file, item.detail) for item in manifest.test_suites} == {
        ("dotnet test", "Shop.Tests", "1 test file"), ("minitest", "test", "1 test file")}


def test_cli_project(make_ctx):
    manifest, _ = scan(make_ctx(files={
        "pyproject.toml": '[project]\nname="tool"\ndependencies=["click"]\n[project.scripts]\ntool="tool.main:cli"\n',
        "tool/main.py": "import click\n@click.command()\ndef cli(): ...\n",
        "tests/test_main.py": "import unittest\nclass T(unittest.TestCase): ...\n",
    }))
    assert manifest.app_types == ["cli"]
    entry = next(item for item in manifest.entry_points if item.name == "tool")
    assert entry.detail == "console script tool.main:cli"
    assert not manifest.endpoints
    assert names(manifest.test_suites) == {"unittest"}


def test_django_project(make_ctx):
    manifest, _ = scan(make_ctx(files={
        "requirements.txt": "Django==5.0\ndjangorestframework\n",
        "manage.py": "if __name__ == '__main__':\n    pass\n",
        "site1/settings.py": ("ROOT_URLCONF = 'site1.urls'\n"
                              "DATABASES = {'default': {'ENGINE': 'django.db.backends.postgresql', 'PASSWORD': 'x'}}\n"),
        "site1/urls.py": (
            "from django.contrib import admin\nfrom django.urls import include, path\n"
            "urlpatterns = [path('admin/', admin.site.urls), path('blog/', include('blog.urls'))]\n"),
        "blog/urls.py": (
            "from django.urls import path, re_path, include\nfrom rest_framework.routers import DefaultRouter\n"
            "from . import views\nrouter = DefaultRouter()\nrouter.register('posts', views.PostViewSet)\n"
            "urlpatterns = [\n path('<int:pk>/', views.detail),\n"
            " re_path(r'^archive/(?P<year>[0-9]{4})/$', views.Archive.as_view()),\n"
            " path('api/', include(router.urls)),\n]\n"),
        "blog/views.py": (
            "from django.contrib.auth.decorators import login_required\n"
            "from django.contrib.auth.mixins import LoginRequiredMixin\n"
            "from django.views.decorators.http import require_http_methods\n"
            "from rest_framework import viewsets\nfrom rest_framework.permissions import IsAuthenticated\n"
            "@login_required\n@require_http_methods(['GET', 'POST'])\ndef detail(request, pk): ...\n"
            "class Archive(LoginRequiredMixin, View):\n    def get(self, request, year): ...\n"
            "class PostViewSet(viewsets.ReadOnlyModelViewSet):\n    permission_classes = [IsAuthenticated]\n"),
    }))
    assert routes(manifest) == {
        "ANY /admin/": "Django admin login", "GET /blog/{pk}/": "login_required",
        "POST /blog/{pk}/": "login_required", "GET /blog/archive/{year}/": "LoginRequiredMixin",
        "GET /blog/api/posts/": "IsAuthenticated", "GET /blog/api/posts/{id}/": "IsAuthenticated"}
    assert "web" in manifest.app_types and "api" in manifest.app_types
    assert "PostgreSQL" in names(manifest.data_stores)
    assert "manage.py" in names(manifest.entry_points)


def test_spring_nest_and_go_routes(make_ctx):
    manifest, _ = scan(make_ctx(files={
        "java/pom.xml": (
            '<project xmlns="http://maven.apache.org/POM/4.0.0"><properties><b>3.2.0</b></properties><dependencies>'
            "<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId>"
            "<version>${b}</version></dependency></dependencies></project>"),
        "java/src/main/resources/application.yml": "server:\n  servlet:\n    context-path: /app\n",
        "java/src/main/java/C.java": (
            '@RestController\n@RequestMapping("/orders")\npublic class C {\n'
            '  @GetMapping(value = "/{id}", produces = "application/json")\n  @PreAuthorize("hasRole(\'X\')")\n'
            "  public O get() {}\n  @PostMapping\n  public O create() {}\n}\n"),
        "nest/package.json": '{"dependencies": {"@nestjs/core": "10.0.0"}}',
        "nest/cats.controller.ts": (
            "import { Controller, Get } from '@nestjs/common';\n@Controller('cats')\n@UseGuards(JwtAuthGuard)\n"
            "export class CatsController {\n  @Get(':id')\n  one() {}\n  @Public()\n  @Get()\n  all() {}\n}\n"),
        "go/go.mod": "module example.com/x\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n\tgolang.org/x/net v0.1.0 // indirect\n)\n",
        "go/main.go": (
            'package main\nimport (\n\t"net/http"\n\t"os"\n\t"github.com/gin-gonic/gin"\n)\nfunc main() {\n'
            '\tr := gin.Default()\n\tv1 := r.Group("/v1")\n\tv1.GET("/things/:id", AuthRequired(), getThing)\n'
            '\thttp.HandleFunc("POST /hook", hook)\n\tos.Getenv("GO_TOKEN")\n}\n'),
    }))
    assert routes(manifest) == {
        "GET /app/orders/{id}": "PreAuthorize", "POST /app/orders": None, "GET /cats/{id}": "JwtAuthGuard",
        "GET /cats": None, "GET /v1/things/{id}": "AuthRequired", "POST /hook": None}
    versions = {item.name: item.version for item in manifest.dependencies}
    assert versions["org.springframework.boot:spring-boot-starter-web"] == "3.2.0"
    assert versions["github.com/gin-gonic/gin"] == "v1.9.1"
    assert "golang.org/x/net" not in versions
    assert "GO_TOKEN" in names(manifest.env_vars)


def test_openapi_and_graphql(make_ctx):
    manifest, _ = scan(make_ctx(files={
        "docs/api.yaml": (
            "openapi: 3.0.0\nservers: [{url: https://x.example.com/v2}]\n"
            "paths:\n  /pets/{petId}:\n    get: {security: [{key: []}]}\n    parameters: []\n"
            "components:\n  securitySchemes:\n    key: {type: apiKey}\n"
            "  schemas:\n    Pet: {properties: {ssn: {type: string}}}\n"),
        "schema.graphql": "type Query {\n  user(id: ID!): User\n}\n",
    }))
    assert routes(manifest) == {"GET /v2/pets/{petId}": "key"}
    assert manifest.openapi_files == ["docs/api.yaml"]
    assert manifest.app_types == ["api", "graphql"]
    assert "Query.user" in names(manifest.entry_points)
    assert "ssn" in names(manifest.sensitive_data)
    assert names(manifest.auth) == {"key (apiKey)"}


def test_compose_services_and_missing_files(make_ctx):
    manifest, _ = scan(make_ctx(files={
        "docker-compose.yml": (
            "services:\n  web:\n    build: ./web\n    depends_on: [db]\n    env_file: missing.env\n"
            "    environment:\n      - TOKEN_X=${TOKEN_X:?needed}\n"
            "  worker:\n    build: ./worker\n    depends_on: [db]\n  db:\n    image: postgres:16\n"),
        "web/Dockerfile": 'FROM python:3.12\nENV A=1 B="two C=3"\nCMD ["gunicorn", "app:app"]\n',
    }))
    assert "microservices" in manifest.app_types
    assert manifest.dockerfiles == ["web/Dockerfile"]
    assert {"TOKEN_X", "A", "B"} == names(manifest.env_vars)
    assert any("worker/Dockerfile" in item for item in manifest.blockers)
    assert any("missing.env" in item for item in manifest.blockers)
    diagram = manifest.architecture_mermaid
    assert diagram.startswith("flowchart LR") and "PostgreSQL" in diagram and '"worker"' in diagram


def test_values_never_reach_the_manifest(make_ctx):
    hidden = "hunter2" + "value9"
    ctx = make_ctx(files={
        ".env": f"REAL={hidden}\n",
        ".env.example": f"DB_PASSWORD={hidden}\nDATABASE_URL=postgres://u:{hidden}@db/x\n",
        "compose.yaml": f"services:\n  a:\n    image: x\n    environment:\n      K1: {hidden}\n      K2: 5\n",
        "requirements.txt": f"private @ https://{hidden}@example.com/x.whl\ngit+https://{hidden}@h/x.git#egg=eggy\n"
                            f"--index-url https://u:{hidden}@pypi.internal/simple\n",
        "package.json": json.dumps({"dependencies": {"x": f"git+https://{hidden}@h/x.git"},
                                    "scripts": {"start": f"node a.js --token {hidden}"}}),
        "Dockerfile": f"FROM x\nENV PW {hidden}\nARG Q={hidden}\nCMD run --password={hidden}\n",
        "app.py": f"import os\nos.environ['A']\nos.getenv('B', '{hidden}')\n",
    })
    manifest, result = scan(ctx)
    saved = (ctx.run_dir / "state" / "manifest.json").read_text(encoding="utf-8")
    assert hidden not in saved and hidden not in result.model_dump_json()
    assert {"DB_PASSWORD", "DATABASE_URL", "K1", "K2", "PW", "Q", "A", "B"} == names(manifest.env_vars)
    assert "PostgreSQL" in names(manifest.data_stores)
    assert {"private", "eggy", "x"} == {item.name for item in manifest.dependencies}
    assert any("custom package index" in item for item in manifest.blockers)


def test_malformed_and_hostile_files_are_reported_not_fatal(make_ctx):
    ctx = make_ctx(files={
        "ok.py": "from flask import Flask\napp = Flask('x')\n@app.route('/\\ud800\"]; evil[\"')\ndef a(): ...\n",
        "broken.py": "def (:\n",
        "deep.py": "x = " + "(" * 5000 + ")" * 5000,
        "nested.py": "x = " + "-" * 200_000 + "1",
        "package.json": '["not", "an", "object"]',
        "sub/package.json": '{"name": "\\ud800", "dependencies": ["a"], "scripts": 5, "bin": {"\\ud800x": 1}}',
        "pyproject.toml": "[project\n",
        "b/pyproject.toml": 'project = 1\ntool = []\n',
        "docker-compose.yml": "services: &a [*a]\n",
        "c/compose.yml": "services:\n  1: {image: 5, environment: {1: 2}}\n  x: null\n  y: {build: {context: 7}}\n",
        "openapi.json": "[" * 100_000,
        "d/openapi.yaml": "openapi: 3\npaths: {1: 2, /a: {get: null, 3: 4}}\ncomponents: []\n",
        "pom.xml": '<!DOCTYPE x [<!ENTITY a "aaaa">]><project>&a;</project>',
        "e/requirements.txt": "===\n@@@\n[x]\n" + "a" * 5000 + "\n",
        "Cargo.toml": "[dependencies]\na = {git = 5}\n",
        "f/server.js": "/*" * 100_000 + "\"\\" * 1000,
        "setup.cfg": "no section\n",
    })
    manifest, result = scan(ctx)
    gaps = "\n".join(result.coverage_gaps)
    for name in ("broken.py", "deep.py", "pyproject.toml", "openapi.json", "pom.xml", "setup.cfg"):
        assert name in gaps
    assert result.metrics["malformed_files"] >= 7
    assert any("package.json" in item for item in manifest.blockers)
    assert manifest.endpoints  # the healthy file was still analyzed


def test_alias_bombs_and_include_loops_finish(make_ctx):
    levels = "x-a0: &a0 [y, y]\n" + "".join(
        f"x-a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 10)}]\n" for i in range(1, 12))
    includes = ", ".join(f"path('{i}/', include('m{i}.urls'))" for i in range(10)) + ", "
    urls = "from django.urls import include, path\nurlpatterns = [" + includes * 3 + "]\n"
    manifest, result = scan(make_ctx(files={
        "compose.yml": levels + ("services:\n  a: {build: {context: *a11, args: *a11}}\n  b: {build: *a11, image: *a11}\n"
                                 "  c: {build: {context: ., args: *a11}, environment: *a11}\n"),
        "application.yml": levels + "server: {servlet: {context-path: *a11}}\nspring: {datasource: {url: *a11}}\n",
        "deep/urls.py": "urlpatterns = [path('x', a" + ".b" * 3000 + ".urls), path('y', v)]\n",
        "ok.py": "from flask import Flask\napp = Flask('x')\n@app.get('/ok')\ndef f(): ...\n",
    } | {f"m{i}/urls.py": urls for i in range(10)}))
    assert "GET /ok" in routes(manifest)
    assert result.metrics["uncertain"] and any("include each other" in gap for gap in result.coverage_gaps)


def test_empty_env_values_do_not_swallow_the_next_line(make_ctx):
    manifest, _ = scan(make_ctx(files={".env.example": "FIRST=\nSECOND=x\n\n export THIRD = \nFOURTH=y"}))
    assert names(manifest.env_vars) == {"FIRST", "SECOND", "THIRD", "FOURTH"}


@pytest.mark.parametrize("name", [".env.example", "build.gradle", "go.mod", "Gemfile", "schema.prisma", "a.go", "a.js",
                                  "application.properties", "requirements.txt", ".npmrc", "yarn.lock", "a.graphql"])
def test_repetitive_files_do_not_stall_discovery(make_ctx, name):
    """These took minutes to hours when a pattern backtracked across lines."""
    for text in (" \n" * 400_000, "a." * 400_000, "a" + " " * 800_000 + "b" * 400, "registry=" * 90_000):
        files = {name: text, "ok.py": ""} | ({"package.json": '{"dependencies": {"a": "1"}}'} if "yarn" in name else {})
        ctx = make_ctx(files=files)
        started = time.process_time()
        scan(ctx)
        assert time.process_time() - started < 20


def scan_routes(ctx):
    manifest, result = scan(ctx)
    return routes(manifest), manifest, "\n".join(result.coverage_gaps)


def test_aspnet_controllers(make_ctx):
    found, manifest, gaps = scan_routes(make_ctx(files={
        "Api/Api.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>',
        "Api/BaseController.cs": ('[ApiController]\n[Route("api/v{version:apiVersion}/[controller]")]\n[Authorize]\n'
                                  "public abstract class BaseController : ControllerBase { }\n"),
        "Api/UsersController.cs": (
            "namespace Api;\n"
            "public class UsersController(IUsers users) : BaseController\n{\n"
            "    // [HttpGet(\"commented\")]\n"
            "    [HttpGet]\n    public async Task<ActionResult<List<User>>> List() => Ok();\n"
            "    [HttpGet(\"{id:int}\", Name = \"GetUser\"), Produces(\"application/json\")]\n"
            "    [ProducesResponseType(200)]\n    public ActionResult<User> Get(int id) => Ok();\n"
            "    [AllowAnonymous]\n    [HttpPost(\"login\")]\n    public IActionResult Login([FromBody] Login body) => Ok();\n"
            "    [HttpDelete(\"~/raw/{**path}\")]\n    public IActionResult Raw(string path) => Ok();\n"
            "    [Route(\"[action]\")]\n    [AcceptVerbs(\"PUT\", \"PATCH\")]\n    public IActionResult Rename() => Ok();\n"
            "    [HttpGet(Paths.Export)]\n    public IActionResult Export() => Ok();\n}\n"
            "public class User { [Required] public string Password { get; set; } }\n"),
        "Api/HomeController.cs": "public class HomeController : Controller { public IActionResult Index() => View(); }\n",
        "Api.Tests/FakeController.cs": '[Route("fake")]\npublic class FakeController { [HttpGet] public void A() {} }\n',
    }))
    assert found == {
        "GET /api/v{version}/Users": "Authorize", "GET /api/v{version}/Users/{id}": "Authorize",
        "POST /api/v{version}/Users/login": None, "DELETE /raw/{path}": "Authorize",
        "PUT /api/v{version}/Users/Rename": "Authorize", "PATCH /api/v{version}/Users/Rename": "Authorize"}
    assert "conventional routing) in Api/HomeController.cs" in gaps
    assert "computed at run time" in gaps and "UsersController.cs" in gaps
    assert "api" in manifest.app_types


def test_dotnet_routes_that_are_not_read_are_reported(make_ctx):
    found, manifest, gaps = scan_routes(make_ctx(files={
        "App.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>',
        "Pages/Orders.cshtml": '@page "{id}"\n<p></p>\n', "Views/Shared/_Layout.cshtml": "<p></p>\n",
        "X.fs": '[<Route("api/x")>]\ntype XController() = class end\n',
        "Fast.cs": 'public class Save : Endpoint<Request> { public override void Configure() { Post("/save"); } }\n',
        "Health.cs": 'class H : ICarterModule { void AddRoutes(IEndpointRouteBuilder app) { app.MapGet("/health", () => 1); } }\n'}))
    assert set(found) == {"GET /health"} and "web" in manifest.app_types
    for expected in ("Razor Pages in Pages/Orders.cshtml", "F# routes in X.fs", "FastEndpoints classes in Fast.cs"):
        assert expected in gaps, expected
    assert "_Layout" not in gaps


def test_containers_of_test_fixtures_are_not_the_application(make_ctx):
    manifest, result = scan(make_ctx(files={
        "tool.py": "x = 1\n", "tests/fixtures/a/Dockerfile": "FROM a\nCMD [\"a\"]\n", "tests/fixtures/b/Dockerfile": "FROM b\n",
        "tests/tool/pyproject.toml": "[project]\nname = 'fixture'\n[project.scripts]\nfixture = 'a:b'\n",
        "tests/docker-compose.yml": "services:\n  db:\n    image: postgres\n"}))
    assert not manifest.dockerfiles and not manifest.compose_files and "microservices" not in manifest.app_types
    assert "fixture" not in names(manifest.entry_points)
    assert any("test folder" in gap and "Dockerfile" in gap for gap in result.coverage_gaps)


def test_aspnet_minimal_api(make_ctx):
    found, _, gaps = scan_routes(make_ctx(files={
        "Program.cs": (
            "var app = builder.Build();\n"
            'app.MapGet("/", () => "Hello (world)");\n'
            'var api = app.MapGroup("/api").RequireAuthorization();\n'
            'api.MapGet("/items/{id:guid}", (Guid id) => { return Results.Ok("}"); }).WithName("x");\n'
            'api.MapPost("/open", Open).AllowAnonymous();\n'
            'var admin = api.MapGroup("/admin");\nadmin.MapDelete("/{id?}", Remove);\n'
            'app.MapGroup("/users").MapUsers();\n'
            'app.MapMethods("/multi", new[] { "GET", "PUT" }, Multi);\n'
            'app.MapGet(Paths.Hidden, Hidden);\napp.MapHub<Chat>("/chat");\n'
            'app.MapControllerRoute("default", "{controller=Home}/{action=Index}");\napp.MapMystery();\napp.MapControllers();\n'),
        "Users.cs": ("public static class Users {\n"
                     "  public static RouteGroupBuilder MapUsers(this RouteGroupBuilder group) {\n"
                     '    group.MapGet("/", List);\n    group.MapPost("/{id}", Add).RequireAuthorization("admin");\n'
                     "    return group;\n  }\n}\n"),
    }))
    assert found == {
        "GET /": None, "GET /api/items/{id}": "RequireAuthorization", "POST /api/open": "RequireAuthorization",
        "DELETE /api/admin/{id}": "RequireAuthorization", "GET /users/": None, "POST /users/{id}": "RequireAuthorization",
        "GET /multi": None, "PUT /multi": None, "WEBSOCKET /chat": None} | {"POST /api/open": None}
    for expected in ("MapControllerRoute", "MapMystery", "computed at run time"):
        assert expected in gaps
    assert "MapControllers()" not in gaps


def test_rails_routes(make_ctx):
    found, _, gaps = scan_routes(make_ctx(files={
        "Gemfile": "gem 'rails', '~> 7.1'\n",
        "config/routes.rb": (
            "Rails.application.routes.draw do\n"
            "  # get '/commented', to: 'x#y'\n"
            "=begin\n  get '/block-comment', to: 'x#y'\n=end\n"
            "  root 'home#index'\n"
            "  get '/about', to: 'pages#about'\n  get 'help' => 'pages#help'\n"
            "  match 'search(.:format)', to: 'search#run', via: [:get, :post]\n"
            "  concern :commentable do\n    resources :comments, only: [:index, :create]\n  end\n"
            "  resources :photos, only: %i[index show], concerns: :commentable do\n"
            "    member do\n      post :publish\n    end\n"
            "    get :recent, on: :collection\n  end\n"
            "  namespace :admin do\n    resources :categories, param: :slug,\n      except: [:new, :edit, :destroy]\n  end\n"
            "  scope '/v1', module: 'v1' do\n    resource :profile, only: :show\n  end\n"
            "  authenticate :user do\n    get 'secret', to: 'secret#show'\n  end\n"
            "  resources(:tags, only: []) { get :cloud, on: :collection }\n"
            "  devise_for :users\n  mount Sidekiq::Web => '/sidekiq'\n  draw :extra\n"
            "  %w[a b].each do |name|\n    get \"/#{name}\", to: 'x#y'\n  end\n"
            "  get PATH, to: 'x#y'\n  frobnicate :things\n"
            "end\n"),
        "config/routes/extra.rb": "get '/drawn/:id', to: 'x#y'\n",
        "config/routes/lonely.rb": "get '/never', to: 'x#y'\n",
        "app/controllers/photos_controller.rb": "class PhotosController\n  before_action :authenticate_user!\nend\n",
    }))
    assert found == dict.fromkeys([
        "GET /", "GET /about", "GET /help", "GET /search", "POST /search", "GET /photos", "GET /photos/{id}",
        "GET /photos/{photo_id}/comments", "POST /photos/{photo_id}/comments", "POST /photos/{id}/publish",
        "GET /photos/recent", "GET /admin/categories", "POST /admin/categories", "GET /admin/categories/{slug}",
        "PATCH /admin/categories/{slug}", "PUT /admin/categories/{slug}", "GET /v1/profile", "GET /tags/cloud",
        "ANY /sidekiq", "GET /drawn/{id}"]) | {"GET /secret": "authenticate"}
    for expected in ("devise_for", "mounted engines", "computed at run time", "never drawn in config/routes/lonely.rb",
                     "not understood (frobnicate)", "before_action"):
        assert expected in gaps, expected


def test_rails_api_only_and_default_actions(make_ctx):
    files = {"config/routes.rb": "Rails.application.routes.draw do\n  resources :posts\nend\n"}
    full, _, _ = scan_routes(make_ctx(files=files))
    assert set(full) == {"GET /posts", "POST /posts", "GET /posts/new", "GET /posts/{id}", "GET /posts/{id}/edit",
                         "PATCH /posts/{id}", "PUT /posts/{id}", "DELETE /posts/{id}"}
    api, _, _ = scan_routes(make_ctx(files=files | {"config/application.rb": "config.api_only = true\n"}))
    assert set(full) - set(api) == {"GET /posts/new", "GET /posts/{id}/edit"}


def test_laravel_routes(make_ctx):
    found, _, gaps = scan_routes(make_ctx(files={
        "composer.json": json.dumps({"require": {"laravel/framework": "^11.0"}}),
        "routes/web.php": (
            "<?php\nuse Illuminate\\Support\\Facades\\Route;\n"
            "// Route::get('/commented', fn () => 1);\n# Route::get('/hash', fn () => 1);\n"
            "Route::get('/', function () { return view('welcome'); });\n"
            "Route::view('/about', 'about');\n"
            "Route::prefix('admin')->middleware(['web', 'auth:sanctum'])->group(function () {\n"
            "    Route::get('/users/{user:slug}/{tab?}', [UserController::class, 'show'])->name('x');\n"
            "    Route::group(['prefix' => 'deep', 'as' => 'd.'], function () {\n"
            "        Route::match(['get', 'post'], '/both', 'C@m');\n    });\n"
            "    Route::get('/open', 'C@m')->withoutMiddleware('auth:sanctum');\n});\n"
            "Route::resource('photos.comments', C::class)->only(['index', 'show']);\n"
            "Route::resources(['tags' => TagController::class]);\n"
            "Route::get($dynamic, 'C@m');\nRoute::mystery('/x');\nAuth::routes();\n"
            "Route::middleware('auth')->group(fn () => Route::delete('/account', 'C@m'));\n"
            "require __DIR__.'/auth.php';\n"),
        "routes/auth.php": "<?php\nRoute::post('/login', 'C@m')->middleware('throttle:5');\n",
        "routes/api.php": "<?php\nRoute::apiResource('blog-posts', C::class)->except('destroy')->middleware('can:edit');\n",
        "routes/console.php": "<?php\nArtisan::command('x', fn () => 1);\n",
        "tests/RouteTest.php": "<?php\nRoute::get('/in-tests', 'x');\n",
    }))
    tags = {"GET /tags", "GET /tags/create", "POST /tags", "GET /tags/{tag}", "GET /tags/{tag}/edit", "PUT /tags/{tag}",
            "PATCH /tags/{tag}", "DELETE /tags/{tag}"}
    assert found == dict.fromkeys(tags) | {
        "GET /": None, "GET /about": None, "GET /admin/users/{user}/{tab}": "auth:sanctum",
        "GET /admin/deep/both": "auth:sanctum", "POST /admin/deep/both": "auth:sanctum", "GET /admin/open": None,
        "GET /photos/{photo}/comments": None, "GET /photos/{photo}/comments/{comment}": None,
        "DELETE /account": "auth", "POST /login": None, "GET /api/blog-posts": "can:edit",
        "POST /api/blog-posts": "can:edit", "GET /api/blog-posts/{blog_post}": "can:edit",
        "PUT /api/blog-posts/{blog_post}": "can:edit", "PATCH /api/blog-posts/{blog_post}": "can:edit"}
    for expected in ("not understood (mystery)", "Auth::routes()", "computed at run time"):
        assert expected in gaps, expected


def test_laravel_provider_sets_the_prefix(make_ctx):
    found, _, _ = scan_routes(make_ctx(files={
        "composer.json": json.dumps({"require": {"laravel/framework": "^9.0"}}),
        "app/Providers/RouteServiceProvider.php": (
            "<?php class RouteServiceProvider { function boot() {\n Route::prefix('rest')->middleware('api')\n"
            "   ->group(base_path('routes/api.php')); } }\n"),
        "routes/api.php": "<?php\nRoute::get('/ping', 'C@m');\n"}))
    assert set(found) == {"GET /rest/ping"}


def test_nextjs_routes(make_ctx):
    found, _, gaps = scan_routes(make_ctx(files={
        "web/package.json": '{"dependencies": {"next": "15.0.0", "react": "19.0.0"}}',
        "web/next.config.mjs": "export default { basePath: '/shop', async rewrites() { return [] } }\n",
        "web/pages/index.tsx": "export default function Home() {}\n", "web/pages/_app.tsx": "export default 1\n",
        "web/pages/api/users/[id].ts": (
            "export default function handler(req, res) {\n  if (req.method !== 'POST') return res.status(405).end()\n}\n"),
        "web/pages/api/any.js": "export default (req, res) => { if (req.method === 'GET') {} else {} }\n",
        "web/src/app/(shop)/cart/page.tsx": "export default function Cart() {}\n",
        "web/src/app/api/test/[...slug]/route.ts": (
            "// export async function DELETE() {}\nexport async function GET() { const s = await auth(); }\n"
            "export const POST = async () => {}\n"),
        "web/src/app/api/auth/[[...nextauth]]/route.ts": "const handler = 1\nexport { handler as GET, handler as POST }\n",
        "web/src/app/api/re/route.ts": "export * from './impl'\n",
        "web/src/app/_private/route.ts": "export function GET() {}\n",
        "web/src/app/actions.ts": "'use server'\nexport async function save() {}\n",
        "web/middleware.ts": "export default withAuth({})\n",
        "other/pages/api/not-next.ts": "export default 1\n",
    }))
    assert found == {
        "GET /shop/": None, "POST /shop/api/users/{id}": None, "ANY /shop/api/any": None, "GET /shop/cart": None,
        "GET /shop/api/test/{slug}": "auth", "POST /shop/api/test/{slug}": "auth",
        "GET /shop/api/auth/{nextauth}": None, "POST /shop/api/auth/{nextauth}": None, "ANY /shop/api/re": None}
    for expected in ("server actions", "rewrites", "exported from another module"):
        assert expected in gaps, expected


HOSTILE = {
    "Program.cs": ['app.MapGroup("/a").', "app.MapGet(", 'var a = b.MapGroup("/x");\n', "[HttpGet(\n", "[", "class A(",
                   "static void M(this WebApplication a) {\n", "a.Map ", "public "],
    "config/routes.rb": ["resources :a do\n", "scope '/a' do\n", "get(\n", "get '/a' {get ", "=begin\n", "concern :a do\n",
                         "resources :a, ", "end\n", "get '", "a do "],
    "routes/web.php": ["Route::group(", "Route::prefix('a')->group(function () {\n", "Route::", "$router->get(", "require '",
                       "Route::get('/a', 1);\n", "->a(", "Route::resources(['a' => 1, 'only' => "],
    "app/api/route.ts": ["export {", "export const ", "method === 'GET' ", "auth ", "basePath: "],
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_route_files_finish(make_ctx, name):
    base = {"package.json": '{"dependencies": {"next": "1"}}', "composer.json": '{"require": {"laravel/framework": "1"}}'}
    for part in HOSTILE[name]:
        ctx = make_ctx(files=base | {name: part * (900_000 // len(part))})
        started = time.process_time()
        scan(ctx)
        assert time.process_time() - started < 30, part


def test_rails_concerns_cannot_multiply(make_ctx):
    concerns = "".join(f"concern :c{n} do\n" + f"  concerns :c{n + 1}\n" * 10 + "end\n" for n in range(12))
    text = f"Rails.application.routes.draw do\n{concerns}resources :a, concerns: :c0\nend\n"
    found, _, gaps = scan_routes(make_ctx(files={"config/routes.rb": text}))
    assert "GET /a" in found and "more statements than are evaluated" in gaps


LOCKS = {
    "uv": ({"pyproject.toml": '[project]\nname = "shop"\ndependencies = ["Direct-Lib>=1"]\n',
            "uv.lock": ('version = 1\n[[package]]\nname = "shop"\nversion = "0.1"\nsource = { editable = "." }\n\n'
                        '[[package]]\nname = "direct-lib"\nversion = "1.5"\nsource = { registry = "https://pypi.org/simple" }\n\n'
                        '[[package]]\nname = "deep"\nversion = "2.0"\nsource = { registry = "https://pypi.org/simple" }\n')},
           {"Direct-Lib": "1.5"}, {"deep": "2.0"}),
    "poetry": ({"pyproject.toml": '[tool.poetry]\nname = "shop"\n[tool.poetry.dependencies]\npython = "^3.12"\ndirect = "^1"\n',
                "poetry.lock": '[[package]]\nname = "direct"\nversion = "1.5"\n\n[[package]]\nname = "deep"\nversion = "2.0"\n'},
               {"direct": "1.5"}, {"deep": "2.0"}),
    "pipenv": ({"Pipfile": '[packages]\ndirect = "*"\n',
                "Pipfile.lock": '{"default": {"direct": {"version": "==1.5"}}, "develop": {"deep": {"version": "==2.0"}}}'},
               {"direct": "1.5"}, {"deep": "2.0"}),
    "npm": ({"package.json": '{"dependencies": {"direct": "^1"}, "workspaces": ["web"]}',
             "web/package.json": '{"dependencies": {"member": "^3"}}',
             "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
                 "": {}, "web": {"version": "9"}, "node_modules/web": {"link": True},
                 "node_modules/direct": {"version": "1.5"}, "node_modules/member": {"version": "3.1"},
                 "node_modules/deep": {"version": "2.0"}, "node_modules/deep/node_modules/direct": {"version": "0.9"}}})},
            {"direct": "1.5", "member": "3.1"}, {"deep": "2.0", "direct": "0.9"}),
    "npm 6": ({"package.json": '{"dependencies": {"direct": "^1"}}',
               "package-lock.json": json.dumps({"lockfileVersion": 1, "dependencies": {
                   "direct": {"version": "1.5", "dependencies": {"deep": {"version": "2.0"}}}}})},
              {"direct": "1.5"}, {"deep": "2.0"}),
    "yarn": ({"package.json": '{"dependencies": {"@a/direct": "^1"}}',
              "yarn.lock": ('# yarn lockfile v1\n\n"@a/direct@^1", "@a/direct@^1.2":\n  version "1.5"\n  dependencies:\n'
                            '    deep "^2"\n\ndeep@^2:\n  version "2.0"\n')}, {"@a/direct": "1.5"}, {"deep": "2.0"}),
    "pnpm": ({"package.json": '{"dependencies": {"@a/direct": "^1"}}',
              "pnpm-lock.yaml": ("lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n\npackages:\n\n"
                                 "  '@a/direct@1.5.0':\n    resolution: {integrity: x}\n\n  deep@2.0.0:\n    resolution: {integrity: x}\n")},
             {"@a/direct": "1.5.0"}, {"deep": "2.0.0"}),
    "yarn 4": ({"package.json": '{"dependencies": {"direct": "^1"}}',
                "yarn.lock": ('__metadata:\n  version: 8\n\n"direct@npm:^1":\n  version: 1.5.0\n  resolution: "direct@npm:1.5.0"\n\n'
                              '"deep@npm:^2, deep@npm:^2.0":\n  version: 2.0.0\n\n"shop@workspace:.":\n  version: 0.0.0-use.local\n')},
               {"direct": "1.5.0"}, {"deep": "2.0.0"}),
    "pnpm 6": ({"package.json": '{"dependencies": {"@a/direct": "^1"}}',
                "pnpm-lock.yaml": ("lockfileVersion: '6.0'\n\npackages:\n\n  /@a/direct@1.5.0(react@18.0.0):\n    dev: false\n\n"
                                   "  /deep@2.0.0:\n    dev: false\n")}, {"@a/direct": "1.5.0"}, {"deep": "2.0.0"}),
    "pnpm 5": ({"package.json": '{"dependencies": {"@a/direct": "^1"}}',
                "pnpm-lock.yaml": ("lockfileVersion: 5.4\n\npackages:\n\n  /@a/direct/1.5.0:\n    dev: false\n\n"
                                   "  /deep/2.0.0:\n    dev: false\n")}, {"@a/direct": "1.5.0"}, {"deep": "2.0.0"}),
    "bun": ({"package.json": '{"dependencies": {"@a/direct": "^1"}}',
             "bun.lock": ('{\n  "lockfileVersion": 1,\n  "packages": {\n    "@a/direct": ["@a/direct@1.5.0", "", {}, "sha512-x"],\n\n'
                          '    "deep": ["deep@2.0.0", "", {}, "sha512-y"],\n  }\n}\n')}, {"@a/direct": "1.5.0"}, {"deep": "2.0.0"}),
    "gradle": ({"build.gradle": "dependencies {\n    implementation 'g.a:direct:1.+'\n}\n",
                "gradle.lockfile": ("# comment\ng.a:direct:1.5=compileClasspath,runtimeClasspath\n"
                                    "g.a:deep:2.0=runtimeClasspath\nempty=annotationProcessor\n")},
               {"g.a:direct": "1.5"}, {"g.a:deep": "2.0"}),
    "cargo": ({"Cargo.toml": '[package]\nname = "shop"\n[dependencies]\ndirect = "1"\n',
               "Cargo.lock": ('version = 3\n\n[[package]]\nname = "shop"\nversion = "0.1.0"\n\n[[package]]\nname = "direct"\n'
                              'version = "1.5.0"\nsource = "registry+x"\n\n[[package]]\nname = "deep"\nversion = "2.0.0"\n'
                              'source = "registry+x"\n')}, {"direct": "1.5.0"}, {"deep": "2.0.0"}),
    "bundler": ({"Gemfile": "gem 'direct', '~> 1'\n",
                 "Gemfile.lock": ("PATH\n  remote: .\n  specs:\n    shop (0.1)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n"
                                  "    deep (2.0)\n    direct (1.5)\n      deep (~> 2)\n\nDEPENDENCIES\n  direct\n")},
                {"direct": "1.5"}, {"deep": "2.0"}),
    "composer": ({"composer.json": '{"require": {"a/direct": "^1"}}',
                  "composer.lock": ('{"packages": [{"name": "a/direct", "version": "1.5"}], '
                                    '"packages-dev": [{"name": "a/deep", "version": "2.0"}]}')},
                 {"a/direct": "1.5"}, {"a/deep": "2.0"}),
    "go": ({"go.mod": "module shop\n\nrequire (\n\tx.io/direct v1.5.0\n\tx.io/deep v2.0.0 // indirect\n)\n",
            "go.sum": "x.io/direct v1.5.0 h1:a=\n"}, {"x.io/direct": "v1.5.0"}, {"x.io/deep": "v2.0.0"}),
    "nuget": ({"App.csproj": '<Project><ItemGroup><PackageReference Include="Direct" Version="1.*" /></ItemGroup></Project>',
               "packages.lock.json": json.dumps({"dependencies": {"net8.0": {
                   "Direct": {"type": "Direct", "resolved": "1.5.0"}, "Deep": {"type": "Transitive", "resolved": "2.0.0"},
                   "other": {"type": "Project"}}}})}, {"Direct": "1.5.0"}, {"Deep": "2.0.0"}),
}


@pytest.mark.parametrize("name", LOCKS)
def test_transitive_dependencies_come_from_the_lockfile(make_ctx, name):
    files, direct, transitive = LOCKS[name]
    manifest, result = scan(make_ctx(files=files))
    listed = [(is_transitive(item), item.name, item.version) for item in manifest.dependencies]
    assert sorted(listed) == sorted([(False, *item) for item in direct.items()] + [(True, *item) for item in transitive.items()])
    assert result.metrics["transitive_dependencies"] == len(transitive)
    assert f"{len(direct)} direct and {len(transitive)} transitive" in result.summary


@pytest.mark.parametrize("name", ["Program.cs", "Api.cs", "app.js", "main.go"])
def test_very_many_routes_are_never_cut_silently(make_ctx, name):
    head, line = {
        "Program.cs": ("var app = builder.Build();\n", 'app.MapGet("/r%d", H);\n'),
        "Api.cs": ("public class A : Controller {\n", '[HttpGet("/r%d")]\npublic void M() {}\n'),
        "app.js": ("const app = require('express')();\n", "app.get('/r%d', h);\n"),
        "main.go": ('import "github.com/gin-gonic/gin"\nfunc main() {\n r := gin.Default()\n', ' r.GET("/r%d", h)\n')}[name]
    count = 11_000 if name == "Api.cs" else 2500
    found, _, gaps = scan_routes(make_ctx(files={"package.json": "{}", name: head + "".join(line % n for n in range(count))}))
    assert "GET /r1999" in found
    assert len(found) == count or "after the first" in gaps or "Only the first" in gaps


def test_server_without_recognized_routes_is_reported(make_ctx):
    _, _, gaps = scan_routes(make_ctx(files={
        "package.json": '{"dependencies": {"express": "4"}}', "app.js": "build(require('express')).listen(3000)\n"}))
    assert "Express is used, but none of its routes were recognized" in gaps


def test_many_kinds_of_gaps_cannot_hide_one(make_ctx):
    unknown = "".join(f"  aaa_{n} :x\n" for n in range(60))
    _, _, gaps = scan_routes(make_ctx(files={
        "config/routes.rb": f"Rails.application.routes.draw do\n{unknown}end\n", "Pages/X.cshtml": "@page\n"}))
    assert "more kinds of routes were not extracted" in gaps and "config/routes.rb" in gaps


def test_unusable_lockfiles_are_reported(make_ctx):
    manifest, result = scan(make_ctx(files={
        "a/package.json": '{"dependencies": {"left": "^1"}}', "a/package-lock.json": '{"packages": ',
        "b/package.json": '{"dependencies": {"right": "^1"}}', "b/bun.lockb": "binary",
        "e/package.json": '{"dependencies": {"up": "^1"}}', "e/yarn.lock": "not a real lockfile\n",
        "c/yarn.lock": 'alone@^1:\n  version "1.0"\n', "d/go.mod": "module d\nrequire x.io/e v1 // indirect\n"}))
    gaps = "\n".join(result.coverage_gaps)
    assert [(item.name, item.version) for item in manifest.dependencies if not is_transitive(item)][:2] == [
        ("left", "^1"), ("right", "^1")]
    assert "alone" in names(manifest.dependencies)
    for expected in ("a/package-lock.json", "b/bun.lockb is a binary lockfile", "c/yarn.lock has no manifest", "d/go.mod",
                     "No package could be read from e/yarn.lock"):
        assert expected in gaps, expected


@pytest.mark.parametrize(("path", "language"), [("vendor/app/main.go", "Go"), ("build/index.php", "PHP")])
def test_source_only_in_a_skipped_folder_is_reported(make_ctx, path, language):
    _, result = scan(make_ctx(files={"tool.py": "x = 1\n", path: "package main\n"}))
    assert result.metrics["uncertain"]
    assert any("only source" in gap and f"{language} ({path.split('/')[0]}" in gap for gap in result.coverage_gaps)


def test_installed_packages_are_not_hidden_source(make_ctx):
    _, result = scan(make_ctx(files={
        "tool.py": "x = 1\n", "package.json": "{}", "node_modules/a/index.js": "x", ".venv/lib/a.c": "x", "build/tool.py": "x = 1\n"}))
    assert not result.metrics["uncertain"]
    assert not any("only source" in gap for gap in result.coverage_gaps)


def test_mermaid_labels_cannot_inject(make_ctx):
    manifest, _ = scan(make_ctx(files={
        "compose.yml": ('services:\n  \'a"] --> evil["<script>alert(1)</script>\':\n    build: .\n'
                        "  'b\n\n    click n1 call()':\n    build: .\n"),
    }))
    lines = manifest.architecture_mermaid.strip().splitlines()
    allowed = re.compile(r'flowchart LR|  n\d+(\["[^"<>\[\]{}|;#`]+"\]|\(\["[^"<>]+"\]\)|\[\("[^"<>]+"\)\]|'
                         r'\{\{"[^"<>]+"\}\})|  n\d+ -->(\|[^|"<>]+\|)? n\d+')
    assert all(allowed.fullmatch(line) for line in lines), lines


def test_utf16_requirements(make_ctx):
    ctx = make_ctx(files={"a.py": ""})
    (ctx.target / "requirements.txt").write_bytes("requests==2.31.0\r\n".encode("utf-16"))
    manifest, _ = scan(ctx)
    assert [(item.name, item.version) for item in manifest.dependencies] == [("requests", "2.31.0")]


def test_links_are_not_followed(make_ctx, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("import os\nos.environ['OUTSIDE']\n")
    ctx = make_ctx(files={"a.py": "x = 1\n"})
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(outside), str(ctx.target / "link"))
    else:
        os.symlink(outside, ctx.target / "link")
        os.symlink(outside / "secret.py", ctx.target / "b.py")
        os.mkfifo(ctx.target / "pipe.py")
    manifest, result = scan(ctx)
    assert manifest.files_total == 1 and not manifest.env_vars
    assert any("Links not followed" in gap and "link" in gap for gap in result.coverage_gaps)


def test_empty_project_is_an_error(make_ctx):
    ctx = make_ctx()
    result = discover.run(ctx)
    assert result.status is StepStatus.ERROR and result.reason
    assert ctx.load("manifest", Manifest) is None


def test_limits_are_reported(make_ctx, monkeypatch):
    ctx = make_ctx(files={"big.py": "x = 1\n" * 200_000, "a.py": "", "b.py": "", "vendor/lib.py": ""})
    _, result = scan(ctx)
    gaps = "\n".join(result.coverage_gaps)
    assert "larger than 1024 KiB: big.py" in gaps and "vendor" in gaps
    monkeypatch.setattr("shrike.discovery.files.MAX_FILES", 2)
    assert scan_tree(ctx.target).truncated


def test_cancellation_stops_discovery(make_ctx):
    ctx = make_ctx(files={"a.py": ""})
    ctx.cancel.set()
    with pytest.raises(Cancelled):
        discover.run(ctx)


def test_result_is_deterministic(make_ctx):
    ctx = make_ctx(files=FLASK)
    first, _ = scan(ctx)
    second, _ = scan(ctx)
    assert first == second


def test_parsers_refuse_bombs():
    with pytest.raises(Malformed):
        load_xml('<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>'.encode("utf-16"))
    levels = "a0: &a0 {k: v}\n" + "".join(
        f"a{i}: &a{i}\n  <<: [{', '.join([f'*a{i - 1}'] * 20)}]\n" for i in range(1, 9))
    try:  # older PyYAML versions copy keys exponentially here; newer ones remove duplicates themselves
        assert len(load_yaml(levels)[0]["a8"]) == 1
    except Malformed:
        pass
    assert strip_comments("a = 'http://x' // no\nb") == "a = 'http://x'  \nb"


def test_scan_of_this_repository(make_ctx):
    """Sanity check on real code. Other files change often, so only stable facts are asserted."""
    manifest, _ = scan(make_ctx(target=ROOT))
    assert manifest.languages["Python"] > 5
    assert "cli" in manifest.app_types
    assert "shrike" in names(manifest.entry_points)
    assert "pytest" in names(manifest.test_suites)
    assert "pydantic" in {item.name for item in manifest.dependencies}
