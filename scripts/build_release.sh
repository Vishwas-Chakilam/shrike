#!/bin/sh
# Builds every package, then installs them in a clean environment the way a customer does: sh scripts/build_release.sh DIRECTORY
set -eu
out=${1:?Name a new directory for the release files}
[ ! -e "$out" ] || { echo "$out already exists" >&2; exit 1; }
export UV_PYTHON=3.12
rm -rf build packages/*/build  # setuptools would copy files from an earlier build into the wheels
uv build --quiet --all-packages --wheel --out-dir "$out"
uv export --quiet --frozen --no-dev --extra all --no-emit-workspace --format requirements.txt --output-file "$out/requirements.txt"
uv export --quiet --frozen --no-dev --extra all --no-emit-workspace --format cyclonedx1.5 --output-file "$out/sbom.cdx.json"
cp LICENSE THIRD_PARTY_NOTICES.md "$out/"
rm -f "$out/.gitignore"
rm -rf build packages/*/build

clean=$(mktemp -d)
trap 'rm -rf "$clean"' EXIT
uv venv --quiet "$clean/venv"
programs="$clean/venv/bin" python="$clean/venv/bin/python"
if [ -d "$clean/venv/Scripts" ]; then programs="$clean/venv/Scripts" python="$clean/venv/Scripts/python.exe"; fi
uv pip install --quiet --python "$python" --require-hashes -r "$out/requirements.txt"
uv pip install --quiet --python "$python" --no-index --find-links "$out" "shrike[all]"
(cd "$clean" && SHRIKE_HOME="$clean/home" "$programs/shrike" phases >/dev/null && SHRIKE_HOME="$clean/home" "$python" -I -c "
from importlib import import_module
from shrike.catalog import STEPS
from shrike.packages import FEATURES
assert all(feature.load() for feature in FEATURES), 'a package is missing'
for step in STEPS:
    assert callable(import_module(step.module).run), step.name
print(f'{len(FEATURES)} packages and {len(STEPS)} steps work')")
(cd "$out" && sha256sum -- * > "$clean/SHA256SUMS" && mv "$clean/SHA256SUMS" SHA256SUMS)
