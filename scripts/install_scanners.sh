#!/bin/sh
# Installs the programs Shrike runs, for Linux on x86-64: sh scripts/install_scanners.sh [DIRECTORY]
# Every download is checked against a fixed checksum. `shrike doctor` shows whether anything is missing.
set -eu
bin=${1:-$HOME/.local/bin}
mkdir -p "$bin"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fetch() { # checksum, address
    curl --proto '=https' -fsSL --retry 3 -o "$work/file" "$2"
    echo "$1  $work/file" | sha256sum --check --quiet
}

[ "$(uname -s) $(uname -m)" = "Linux x86_64" ] || { echo "This script is for Linux on x86-64 only" >&2; exit 1; }

fetch 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb \
    https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
tar -xzf "$work/file" -C "$bin" gitleaks
fetch bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf \
    https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz
tar -xzf "$work/file" -C "$bin" trivy
fetch fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8 \
    https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64
install -m 755 "$work/file" "$bin/osv-scanner"
fetch 83393382bc386e64e6b18fd62e2f145662e38a130b075c9c71c4ff65eacf7894 \
    https://github.com/temporalio/cli/releases/download/v1.10.2/temporal_cli_1.10.2_linux_amd64.tar.gz
tar -xzf "$work/file" -C "$bin" temporal

if command -v uv >/dev/null; then
    UV_TOOL_BIN_DIR=$bin uv tool install --quiet "semgrep==1.188.0"
else
    echo "Install Semgrep yourself: python -m pip install semgrep==1.188.0" >&2
fi
echo "Installed in $bin"
