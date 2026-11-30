#!/usr/bin/env bash
# XRPanel toolchain installer — Go (local, no sudo, no system-wide change)
#
# Installs Go 1.27.4 (the version pinned by go.mod: `go 1.27.4`) into
# ~/workspace/.go/go and prints the PATH export needed to use it.
# Re-running is safe: an existing install of the same version is reused.
# Usage:
#   bash tools/xrpanel-go-install.sh
#   export PATH="$HOME/workspace/.go/go/bin:$PATH"
#   go version   # expect: go version go1.27.4 linux/amd64
#
# Why local: this VM has no system Go (checked 2026-11-27: `go: command not
# found`) and the task forbids touching the system or using sudo. The
# upstream 3x-ui build needs CGO for the SQLite driver (mattn/go-sqlite3),
# so gcc is also required — check with `gcc --version` (13.3.0 present here).
# Fallback if the download fails: build inside Docker instead
# (`docker compose build`, golang:1.27-alpine stage) or on a server that
# already has Go >= 1.27 — see XRPanel-INSTALL.md §5.

set -euo pipefail

GO_VERSION="${XRPANEL_GO_VERSION:-1.27.4}"
GO_DIR="${XRPANEL_GO_DIR:-$HOME/workspace/.go}"
TARBALL="go${GO_VERSION}.linux-amd64.tar.gz"
URL="https://go.dev/dl/${TARBALL}"

mkdir -p "${GO_DIR}"
cd "${GO_DIR}"

if [[ -x "${GO_DIR}/go/bin/go" ]]; then
    installed="$("${GO_DIR}/go/bin/go" version | awk '{print $3}')"
    if [[ "${installed}" == "go${GO_VERSION}" ]]; then
        echo "Go ${GO_VERSION} already installed at ${GO_DIR}/go (${installed})."
        echo "Use it with: export PATH=\"${GO_DIR}/go/bin:\$PATH\""
        exit 0
    fi
    echo "Found ${installed} at ${GO_DIR}/go, replacing with go${GO_VERSION}."
    rm -rf "${GO_DIR}/go"
fi

if [[ ! -f "${TARBALL}" ]]; then
    echo "Downloading ${URL} ..."
    curl -fL --max-time 300 -o "${TARBALL}" "${URL}"
fi

echo "Extracting ${TARBALL} ..."
tar -xzf "${TARBALL}"

echo "Verifying ..."
"${GO_DIR}/go/bin/go" version

echo
echo "Go ${GO_VERSION} installed at ${GO_DIR}/go."
echo "Use it with: export PATH=\"${GO_DIR}/go/bin:\$PATH\""
echo "Node check: $(node --version 2>/dev/null || echo 'node not found') (frontend needs Node >= 26, see frontend/package.json)"
