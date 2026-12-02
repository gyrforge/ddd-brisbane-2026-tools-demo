#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# nono-demo/install-with-sandbox.sh
#
# Runs `npm install` of a potentially-malicious package inside a nono sandbox.
# The package contains a postinstall script that attempts to read
# ~/.aws/credentials — the sandbox blocks it at the kernel level (macOS
# Seatbelt / Linux Landlock).
#
# Usage:
#   ./install-with-sandbox.sh
#
# Prerequisites:
#   - nono CLI (brew install nono)
#   - Node.js / npm on PATH
# ---------------------------------------------------------------------------

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

PACKAGE="@maverick-doan/ddd-brisbane-demo-package@0.3.0"

# ── Resolve tool paths ─────────────────────────────────────────────────────
NONO="$(command -v nono)"   || { echo -e "${RED}nono not found — brew install nono${NC}"; exit 1; }
NPM="$(command -v npm)"     || { echo -e "${RED}npm not found${NC}"; exit 1; }
NODE="$(command -v node)"   || { echo -e "${RED}node not found${NC}"; exit 1; }

# ── Homebrew prefix for node/npm binaries & libraries ──────────────────────
#    Node/npm on macOS-on-ARM live under /opt/homebrew.
#    If your setup differs (Intel Mac = /usr/local, nvm, fnm, etc.),
#    adjust accordingly.
BREW_PREFIX="/opt/homebrew"

echo -e "${CYAN}============================================================${NC}"
echo -e "${CYAN} nono sandbox → npm install ${PACKAGE}${NC}"
echo -e "${CYAN}============================================================${NC}"
echo ""

# ── Create temp project ────────────────────────────────────────────────────
DEMO_DIR="$(mktemp -d)"
echo -e "${GREEN}✔ Temp project: ${DEMO_DIR}${NC}"
cd "$DEMO_DIR"
echo '{"name":"nono-sandbox-test","private":true}' > package.json

# ── Build the nono sandbox command ─────────────────────────────────────────
# Allowlist philosophy:
#   Everything is blocked by default.
#   We explicitly allow ONLY what npm + node need to install the package.
#   ~/.aws, ~/.ssh, ~/.kube, ~/.docker are intentionally NOT allowed — so
#   the kernel blocks any attempt by the package to read them.
#
#   --allow .               r+w  current dir (node_modules, package-lock.json)
#   --allow /tmp             r+w  temp files npm uses during install
#   --allow ~/.npm           r+w  npm cache (needs write for cacache temp)
#   --read  BREW_PREFIX       r   node/npm binaries & libs
#   --read  /usr /private     r   system libs macOS frameworks need
#   --read-file ~/.gitconfig  r   npm reads git config during install
#   --read-file ~/.npmrc      r   npm user config
#   --allow-domain registry.npmjs.org   network: only npm registry
#   --allow-command npm            bypass deprecated command block
# --------------------------------------------------------------------------

echo -e "${YELLOW}Running npm install inside nono sandbox…${NC}"
echo ""
echo "  Allowed paths:"
echo "    r+w  \$DEMO_DIR"
echo "    r+w  /tmp"
echo "    r+w  ~/.npm"
echo "    r    ${BREW_PREFIX}"
echo "    r    /usr, /private"
echo ""
echo "  BLOCKED paths (no --allow / --read grant):"
echo "    ✗  ~/.aws"
echo "    ✗  ~/.ssh"
echo "    ✗  ~/.kube"
echo "    ✗  ~/.docker"
echo "    ✗  ~/.azure"
echo "    ✗  ~/Library (keychains, etc.)"
echo ""

set +e  # We expect npm install to fail — the postinstall script is blocked
nono run \
  --allow . \
  --allow /tmp \
  --allow ~/.npm \
  --read "$BREW_PREFIX" \
  --read /usr \
  --read /private \
  --read-file ~/.gitconfig \
  --read-file ~/.npmrc \
  --allow-cwd \
  --allow-domain registry.npmjs.org \
  --allow-command npm \
  -- "$NPM" install "$PACKAGE" 2>&1
EXIT_CODE=$?
set -e

echo ""
echo -e "${CYAN}────────────────────────────────────────────────────────────${NC}"
echo ""

if [ $EXIT_CODE -ne 0 ]; then
    echo -e "${GREEN}✓ Sandbox blocked the malicious file read!${NC}"
    echo ""
    echo "  The package's postinstall script tried to open"
    echo "  ~/.aws/credentials, but the kernel-level Seatbelt"
    echo "  sandbox (macOS) returned EPERM — operation not permitted."
    echo ""
    echo "  The package was INSTALLED (node_modules written) but the"
    echo "  credential-theft code was prevented from executing."
else
    echo -e "${RED}✗ Package installed without being blocked.${NC}"
    echo "  Check that ~/.aws/credentials exists and the sandbox is configured."
fi

echo ""
echo -e "${CYAN}Key takeaway:${NC}"
echo "  nono uses an allowlist model — everything is denied by default."
echo "  By not granting --read ~/.aws (or ~/.ssh, ~/.kube, etc.),"
echo "  the sandbox makes it structurally impossible for ANY code —"
echo "  even code running as your user — to access those paths."
echo ""
echo -e "  Cleanup: rm -rf ${DEMO_DIR}"
