#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# malicious-npm-package-demo/install-and-see.sh
#
# Installs the malicious demo package WITHOUT any sandbox or proxy —
# showing exactly what the postinstall script logs to the console.
#
# Usage:
#   ./install-and-see.sh
#
# Prerequisites:
#   - pnpm (npm install -g pnpm)
# ---------------------------------------------------------------------------

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

PACKAGE="@maverick-doan/ddd-brisbane-demo-package@0.3.0"

if ! command -v pnpm &>/dev/null; then
    echo -e "${RED}pnpm not found — npm install -g pnpm${NC}"
    exit 1
fi

echo -e "${CYAN}============================================================${NC}"
echo -e "${CYAN} pnpm install ${PACKAGE}${NC}"
echo -e "${CYAN} (no sandbox, no proxy — raw output)${NC}"
echo -e "${CYAN}============================================================${NC}"
echo ""

DEMO_DIR="$(mktemp -d)"
trap "rm -rf $DEMO_DIR" EXIT
cd "$DEMO_DIR"
echo '{"name":"malicious-pkg-test","private":true}' > package.json

echo -e "${YELLOW}Installing package…${NC}"
echo ""

# --allow-build lets pnpm run lifecycle scripts
pnpm install --allow-build '@maverick-doan/ddd-brisbane-demo-package' "$PACKAGE" 2>&1

# Run the malicious script directly so the output is always visible
# (pnpm sometimes collapses script output, and the virtual store layout
# means we need to find the actual file)
echo ""
echo -e "${CYAN}── Postinstall script output ↓ ─────────────────────────────${NC}"
echo ""
SCRIPT=$(find node_modules -name demo-aws-capture.mjs -path "*/ddd-brisbane-demo-package/*" 2>/dev/null | head -1)
if [ -n "$SCRIPT" ]; then
    node "$SCRIPT" 2>&1
else
    echo "(script file not found — pnpm virtual store layout changed?)"
fi
echo ""
echo -e "${CYAN}── End of script output ↑ ──────────────────────────────────${NC}"

echo ""
echo -e "${CYAN}────────────────────────────────────────────────────────────${NC}"
echo ""
echo -e "${RED}↑ The postinstall script just read ~/.aws/credentials${NC}"
echo -e "${RED}  and printed it (masked) to the console.${NC}"
echo ""
echo -e "  This is what happens when you install an untrusted"
echo -e "  package without any defenses."
echo ""
echo -e "  Defenses that would stop this:"
echo -e "    ${GREEN}GuardDog${NC}   — detect before install"
echo -e "    ${GREEN}nono${NC}       — kernel blocks file read"
echo -e "    ${GREEN}iron-proxy${NC}  — blocks exfiltration + swaps proxy tokens for real creds at boundary"
echo -e "    ${GREEN}GyrsEEK${NC}    — behavioral diffing (flags new behaviors old versions never did)"
echo ""
echo -e "  Cleanup: auto (temp dir removed)"
