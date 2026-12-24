"""Next.js routes, which are defined by file names: pages, pages/api and app/**/route.ts."""

from __future__ import annotations

import re

from shrike.discovery.facts import Facts, join_path
from shrike.discovery.files import SourceFile

FRAMEWORK = "Next.js"
SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs"}
VERB = r"GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS"
EXPORTED = re.compile(rf"\bexport\s{{1,20}}(?:async\s{{1,20}})?(?:function\*?|const|let|var)\s{{1,20}}({VERB})\b")
EXPORT_LIST = re.compile(r"\bexport\s{1,20}(?:const\s{1,20})?\{([^{}]{0,1000})\}")
METHOD_CHECK = re.compile(rf"""(?:\bmethod\s{{0,5}}[!=]==?\s{{0,5}}|\bcase\s{{1,5}})["']({VERB})["']""")
REFUSES = re.compile(r"\b405\b|[\"']Allow[\"']")
GUARD = re.compile(r"\b(getServerSession|getSession|getToken|withAuth\w{0,40}|require(?:Auth|User|Session|Admin|Role)\w{0,40}|"
                   r"currentUser|verify(?:Token|Jwt|JWT|Session|Auth)\w{0,40}|auth|authenticate\w{0,40}|"
                   r"isAuthenticated|checkAuth\w{0,40})\s{0,5}\(")
BASE_PATH = re.compile(r"\bbasePath\s{0,5}:\s{0,5}(?:[\"'](/[^\"'\n]{0,200})[\"'])?")
DYNAMIC = re.compile(r"\[{1,2}(?:\.\.\.)?([^\[\]]{1,80})\]{1,2}")


class NextRoutes:
    def __init__(self, facts: Facts) -> None:
        self.facts = facts
        self.files: list[tuple[SourceFile, str]] = []

    def add(self, file: SourceFile, text: str) -> None:
        if re.search(r"(?:^|/)(?:app|pages)/|(?:^|/)(?:next\.config|middleware|proxy)\.\w+$", file.rel):
            self.files.append((file, text))

    def analyze(self) -> None:
        manifest = self.facts.manifest
        roots = {item.manifest.rpartition("/")[0] for item in manifest.dependencies
                 if item.name == "next" and item.manifest.endswith("package.json")}
        base: dict[str, str] = {}
        for file, text in self.files:
            if re.fullmatch(r"next\.config\.\w{2,3}", file.name) and not file.is_test:
                roots.add(file.folder)
                self._config(file, text, base)
        # The longest root wins, so that an application inside a monorepo is not read as part of the outer one.
        ordered = sorted(roots, key=len, reverse=True)
        for file, text in self.files:
            root = next((item for item in ordered if not item or file.rel.startswith(f"{item}/")), None)
            if root is None or file.suffix not in SUFFIXES or file.name.endswith(".d.ts"):
                continue
            parts = file.rel[len(root) + 1 if root else 0:].split("/")
            if parts[0] == "src":
                parts = parts[1:]
            # Below app/ and pages/ a folder called `test` is part of the URL, so is_test does not apply here.
            if len(parts) > 1 and parts[0] in {"app", "pages"} and not re.search(r"\.(?:test|spec)\.\w+$", file.name):
                self._route(file, text, parts, base.get(root, ""))
            elif len(parts) == 1 and re.fullmatch(r"(?:middleware|proxy)\.[jt]s", parts[0]) and GUARD.search(text):
                self.facts.auth("Next.js middleware", file.rel, None, "may guard any route; see its matcher")

    def _config(self, file: SourceFile, text: str, base: dict[str, str]) -> None:
        if found := BASE_PATH.search(text):
            base[file.folder] = found.group(1) or ""
            if not found.group(1):
                self.facts.runtime_paths.add(file.rel)
        for option in ("rewrites", "pageExtensions"):
            if re.search(rf"\b{option}\b", text):
                self.facts.partial(f"Next.js {option} configuration", file.rel)

    def _route(self, file: SourceFile, text: str, parts: list[str], base: str) -> None:
        stem = file.name.removesuffix(file.path.suffix)
        folders = parts[1:-1]
        methods = ["GET"]
        if parts[0] == "app":
            if stem not in {"route", "page"} or any(re.match(r"_|\(\.", folder) for folder in folders):
                self._actions(file, text)
                return
            segments = [folder for folder in folders if not re.fullmatch(r"\(.*\)|@.*", folder)]
            if stem == "route":
                methods = self._exports(file, text)
        else:
            if stem.startswith("_"):  # _app, _document, _middleware
                return
            segments = [*folders, *([] if stem == "index" else [stem])]
            if segments[:1] == ["api"] or (parts[1:2] == ["api"]):
                found = list(dict.fromkeys(METHOD_CHECK.findall(text)))
                # Only a handler that turns other methods away is known to accept just the ones it names.
                methods = found if found and REFUSES.search(text) else ["ANY"]
        guard = GUARD.search(text)
        path = "/".join(DYNAMIC.sub(r"{\1}", segment) for segment in segments)
        for method in methods:
            self.facts.endpoint(method, join_path(base, f"/{path}"), file.rel, None, FRAMEWORK,
                                guard.group(1) if guard else None)
        self._actions(file, text)

    def _exports(self, file: SourceFile, text: str) -> list[str]:
        found = EXPORTED.findall(text)
        for names in EXPORT_LIST.findall(text):
            for name in names.split(","):
                words = name.replace(":", " ").split()
                if words and re.fullmatch(VERB, words[-1]):
                    found.append(words[-1])
        if re.search(r"\bexport\s{1,20}\*", text):
            self.facts.partial("Next.js route handlers exported from another module", file.rel)
        if not found:
            self.facts.partial("Next.js route handlers whose methods are not visible", file.rel)
        return list(dict.fromkeys(found)) or ["ANY"]

    def _actions(self, file: SourceFile, text: str) -> None:
        if re.search(r"""^\s{0,20}["']use server["']""", text, re.MULTILINE):
            self.facts.partial("Next.js server actions", file.rel)
