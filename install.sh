#!/usr/bin/env bash
# secscan one-command installer for Ubuntu/Debian.
#   curl -fsSL https://terekoondishir.vibetty.xyz/secscan/install.sh | bash
# Read-only tool: it installs itself, it never changes your server config.
set -euo pipefail

BASE="${SECSCAN_BASE:-https://terekoondishir.vibetty.xyz/secscan}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

say() { printf '\033[36msecscan\033[0m %s\n' "$*"; }

# 1. Python 3 ---------------------------------------------------------------
if ! command -v python3 >/dev/null 2>&1; then
  say "python3 not found, installing it (apt)..."
  apt-get update -qq
  apt-get install -y -qq python3 python3-pip ca-certificates curl
fi
PY=python3

# 2. pip --------------------------------------------------------------------
if ! "$PY" -m pip --version >/dev/null 2>&1; then
  say "pip not found, installing it (apt)..."
  apt-get update -qq
  apt-get install -y -qq python3-pip
fi

# 3. Download the source ----------------------------------------------------
DL="curl"
command -v curl >/dev/null 2>&1 || DL="wget"
say "downloading secscan from $BASE/secscan.tar.gz"
if [ "$DL" = "curl" ]; then
  curl -fsSL "$BASE/secscan.tar.gz" -o "$TMP/secscan.tar.gz"
else
  wget -qO "$TMP/secscan.tar.gz" "$BASE/secscan.tar.gz"
fi
tar -xzf "$TMP/secscan.tar.gz" -C "$TMP"

# 4. Install ----------------------------------------------------------------
say "installing (pip)..."
"$PY" -m pip install --upgrade "$TMP/secscan" \
  || "$PY" -m pip install --break-system-packages --upgrade "$TMP/secscan" \
  || "$PY" -m pip install --user --upgrade "$TMP/secscan"

# 5. Verify -----------------------------------------------------------------
say "installed: $("$PY" -m secscan --version 2>/dev/null || echo 'secscan (module)')"
say "run it with:  sudo secscan"
