#!/usr/bin/env bash
# Provision the standalone Solidity validation libraries without altering the existing runtime.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/node-runtime.sh"
TOOLS="$ROOT/scripts/solidity-validation-tools"
if [[ -f "$TOOLS/package-lock.json" ]]; then
  npm ci --prefix "$TOOLS" --ignore-scripts --no-audit --no-fund
else
  npm install --prefix "$TOOLS" --ignore-scripts --no-audit --no-fund
fi
npm ls --prefix "$TOOLS" --depth=0
