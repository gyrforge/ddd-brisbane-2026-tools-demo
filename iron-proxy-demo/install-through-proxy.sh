#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# iron-proxy-demo/install-through-proxy.sh
#
# Runs `npm install` of a potentially-malicious package through iron-proxy,
# an egress firewall that blocks all outbound traffic except the npm registry.
#
# Unlike nono (kernel filesystem sandbox), iron-proxy operates at the
# NETWORK layer — it won't stop the package from reading files on disk, but
# it WILL block any attempt to exfiltrate data to an external server.
#
# Usage:
#   ./install-through-proxy.sh
#
# Prerequisites:
#   - iron-proxy (see install steps below)
#   - Node.js / npm
# ---------------------------------------------------------------------------

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

PACKAGE="@maverick-doan/ddd-brisbane-demo-package@0.3.0"
CONFIG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" &>/dev/null && pwd)"
CONFIG="${CONFIG_DIR}/iron-proxy.yaml"
PROXY_PORT=18080

# ── Prerequisites ──────────────────────────────────────────────────────────
if ! command -v iron-proxy &>/dev/null; then
    echo -e "${RED}iron-proxy not found.${NC}"
    echo ""
    echo "  Install it:"
    echo "    curl -fsSL https://raw.githubusercontent.com/paradigmxyz/iron-proxy/main/install.sh | bash"
    echo ""
    echo "  Or for macOS arm64 (one-liner):"
    echo "    curl -fsSL https://github.com/ironsh/iron-proxy/releases/latest/download/iron-proxy_\$(curl -fsSL https://api.github.com/repos/ironsh/iron-proxy/releases/latest | grep tag_name | cut -d'\"' -f4 | sed 's/^v//')_darwin_arm64.tar.gz | tar xz && mv iron-proxy /opt/homebrew/bin/"
    exit 1
fi

if ! command -v npm &>/dev/null; then
    echo -e "${RED}npm not found${NC}"
    exit 1
fi

if [ ! -f "$CONFIG" ]; then
    echo -e "${RED}Config not found: ${CONFIG}${NC}"
    exit 1
fi

# ── Cleanup on exit ────────────────────────────────────────────────────────
cleanup() {
    if [ -n "${PROXY_PID:-}" ] && kill -0 "$PROXY_PID" 2>/dev/null; then
        kill "$PROXY_PID" 2>/dev/null
        echo -e "\n${YELLOW}✔ iron-proxy stopped${NC}"
    fi
    if [ -n "${DEMO_DIR:-}" ]; then
        rm -rf "$DEMO_DIR"
    fi
}
trap cleanup EXIT

echo -e "${CYAN}============================================================${NC}"
echo -e "${CYAN} iron-proxy → npm install ${PACKAGE}${NC}"
echo -e "${CYAN}============================================================${NC}"
echo ""

# ── Start iron-proxy ───────────────────────────────────────────────────────
echo -e "${YELLOW}Starting iron-proxy on port ${PROXY_PORT}…${NC}"
echo "  Config: ${CONFIG}"
echo ""
echo "  Allowlist:"
echo "    ✓  registry.npmjs.org"
echo "    ✓  *.npmjs.org"
echo "    ✗  Everything else (default-deny)"
echo ""

iron-proxy -config "$CONFIG" &
PROXY_PID=$!
sleep 1

if ! kill -0 "$PROXY_PID" 2>/dev/null; then
    echo -e "${RED}iron-proxy failed to start${NC}"
    exit 1
fi
echo -e "${GREEN}✔ iron-proxy running (PID ${PROXY_PID})${NC}"
echo ""

# ── Create temp project and run npm install through proxy ──────────────────
DEMO_DIR="$(mktemp -d)"
cd "$DEMO_DIR"
echo '{"name":"iron-proxy-test","private":true}' > package.json

echo -e "${YELLOW}Running npm install through iron-proxy…${NC}"
echo "  HTTP_PROXY=http://localhost:${PROXY_PORT}"
echo ""

export HTTP_PROXY="http://localhost:${PROXY_PORT}"
export HTTPS_PROXY="http://localhost:${PROXY_PORT}"

# npm >= 10.9 blocks install scripts by default (allowScripts).
# This is itself a security feature. For the demo we bypass it
# so the postinstall hook actually runs and we can observe the
# proxy allowing the registry traffic.
set +e
npm_config_allow_scripts=true npm install "$PACKAGE" 2>&1
INSTALL_EXIT=$?
set -e

echo ""
echo -e "${CYAN}────────────────────────────────────────────────────────────${NC}"
echo ""

# ── Results ────────────────────────────────────────────────────────────────
if [ $INSTALL_EXIT -eq 0 ]; then
    echo -e "${YELLOW}⚠  Package installed successfully.${NC}"
    echo ""
    echo "  iron-proxy allowed npm registry traffic so the package"
    echo "  downloaded. The postinstall script read ~/.aws/credentials"
    echo "  because iron-proxy operates at the NETWORK layer — it"
    echo "  does NOT block filesystem reads."
elif [ $INSTALL_EXIT -eq 1 ]; then
    echo -e "${YELLOW}⚠  Package install failed (expected — postinstall crash).${NC}"
    echo ""
    echo "  npm registry traffic was allowed (package downloaded)."
    echo "  The postinstall script failed because it couldn't read"
    echo "  ~/.aws/credentials — but that's from nono/filesystem,"
    echo "  not iron-proxy (which is network-layer only)."
fi

echo ""
echo -e "${CYAN}iron-proxy's role in the defense stack:${NC}"
echo ""
echo "  ┌──────────────┬───────────────────────────────────┐"
echo "  │ GuardDog     │ Static analysis — finds the code  │"
echo "  │ (detect)     │ BEFORE you install                │"
echo "  ├──────────────┼───────────────────────────────────┤"
echo "  │ nono         │ Kernel sandbox — blocks the file  │"
echo "  │ (filesystem) │ read itself (EPERM)               │"
echo "  ├──────────────┼───────────────────────────────────┤"
echo "  │ iron-proxy   │ Network egress firewall — blocks  │"
echo "  │ (network)    │ exfiltration to unknown servers   │"
echo "  └──────────────┴───────────────────────────────────┘"
echo ""
echo "  Even if a package reads secrets from disk, iron-proxy"
echo "  prevents the data from leaving your machine because"
echo "  every outbound connection must match the allowlist."
echo ""
echo "  Any domain NOT in the allowlist → 403 Forbidden."
