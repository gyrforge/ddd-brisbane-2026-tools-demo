#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# scan-with-secrets-rule.sh
#
# Runs GuardDog with the cloud/secret-credential YARA threat rule against a
# given package.  The rule (threat.filesystem.read) pairs with the built-in
# capability.filesystem.read to form risk.filesystem.read whenever a package
# both *can* read files AND targets sensitive paths like ~/.aws/credentials,
# ~/.kube/config, ~/.docker/config.json, etc.
#
# Usage:
#   ./scan-with-secrets-rule.sh <pypi|npm|go|crates|rubygems|extension> <package> [--version <ver>]
#
# Examples:
#   ./scan-with-secrets-rule.sh pypi requests
#   ./scan-with-secrets-rule.sh pypi mypackage --version 1.2.3
#   ./scan-with-secrets-rule.sh npm express
#
#   # Scan a local package directory or tarball:
#   ./scan-with-secrets-rule.sh pypi /path/to/package.tar.gz
#   ./scan-with-secrets-rule.sh npm /path/to/package/
#
#   # Scan with JSON output for pipeline consumption:
#   ./scan-with-secrets-rule.sh pypi requests --output-format json
#
# Prerequisites:
#   - guarddog (pip install guarddog  or  uv tool install guarddog)
#   - This script and threat-filesystem-read-secrets.yar in the same directory
# ---------------------------------------------------------------------------

set -euo pipefail

# ── Colour helpers ─────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# ── Resolve paths ──────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" &>/dev/null && pwd)"
RULE_FILE="${SCRIPT_DIR}/threat-filesystem-read-secrets.yar"

usage() {
    cat <<EOF
Usage: $(basename "$0") <ecosystem> <package> [--version <ver>]

Ecosystems: pypi | npm | go | crates | rubygems | extension | github_action

Examples:
  $(basename "$0") pypi requests
  $(basename "$0") pypi mypackage --version 1.2.3
  $(basename "$0") npm express
  $(basename "$0") pypi /path/to/package.tar.gz
  $(basename "$0") pypi requests --output-format json
EOF
    exit 1
}

if [ $# -lt 2 ]; then
    usage
fi

if [ ! -f "$RULE_FILE" ]; then
    echo -e "${RED}ERROR: rule file not found at $RULE_FILE${NC}"
    exit 1
fi

ECO="$1"
shift
TARGET="$1"
shift

# ── Find GuardDog's own Python (handles uv tool install / pipx / system pip) ─
GUARDDOG_PYTHON=""
if command -v guarddog &>/dev/null; then
    # Follow the symlink to find the venv Python
    GUARDDOG_BIN="$(command -v guarddog)"
    if [ -L "$GUARDDOG_BIN" ]; then
        GUARDDOG_BIN_DIR="$(dirname "$(readlink "$GUARDDOG_BIN")")"
        if [ -x "${GUARDDOG_BIN_DIR}/python3" ]; then
            GUARDDOG_PYTHON="${GUARDDOG_BIN_DIR}/python3"
        fi
    fi
fi
# Fallback: try plain python3
GUARDDOG_PYTHON="${GUARDDOG_PYTHON:-python3}"

# ── Install rule into GuardDog's source-code rules directory ───────────────
RULES_DIR="$("$GUARDDOG_PYTHON" -c 'import guarddog.analyzer.sourcecode as m; print(m.__path__[0])' 2>/dev/null || echo '')"

if [ -z "$RULES_DIR" ]; then
    echo -e "${RED}ERROR: Could not locate GuardDog source-code rules directory.${NC}"
    echo "       Is guarddog installed? Try: uv tool install guarddog"
    exit 1
fi

# Install the rule into GuardDog's rules directory.
# The nono sandbox cannot follow symlinks, so we must copy (not link).
# We also can't just cmp-s an existing symlink — it'll look identical.
TARGET_COPY="${RULES_DIR}/$(basename "$RULE_FILE")"
if [ -L "$TARGET_COPY" ] || [ -f "$TARGET_COPY" ]; then
    rm -f "$TARGET_COPY"
fi
cp "$RULE_FILE" "$RULES_DIR/"
echo -e "${GREEN}✔ Copied rule into GuardDog: ${TARGET_COPY}${NC}"

# ── Validate the rule compiles ─────────────────────────────────────────────
if ! "$GUARDDOG_PYTHON" -c "
import yara
yara.compile(filepath='${RULE_FILE}')
" 2>/dev/null; then
    echo -e "${RED}ERROR: YARA rule failed to compile.${NC}"
    exit 1
fi
echo -e "${GREEN}✔ YARA rule compiles OK${NC}"

# ── Run GuardDog ───────────────────────────────────────────────────────────
echo ""
echo "============================================================"
echo " GuardDog — secrets-read rule scan"
echo " Ecosystem: $ECO"
echo " Target:    $TARGET"
echo " Extra:     ${*:-none}"
echo "============================================================"
echo ""

guarddog "$ECO" scan "$TARGET" "$@"
