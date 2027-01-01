#!/usr/bin/env bash
# Seed and run the authorized TRON DAO (h1-tron_dao) investigation locally or in Cloud Run.
# Defaults to polyglot scope: tronprotocol/java-tron (Java) + tronprotocol/tronweb (TypeScript/JS).
set -Eeuo pipefail
umask 077

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SCOPE="polyglot"
TIMEOUT_MIN="60"
LIST_ONLY="0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --scope)
      SCOPE="${2:-}"
      shift 2
      ;;
    --timeout-min)
      TIMEOUT_MIN="${2:-}"
      shift 2
      ;;
    --list)
      LIST_ONLY="1"
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage:
  bash scripts/run-trondao.sh [--scope polyglot|java|js] [--timeout-min 60] [--list]

Seeds TRON DAO (h1-tron_dao) into the local SQLite database and launches the
single-program investigation using the existing controller and Ollama/Gemini stack.
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

case "$SCOPE" in
  polyglot|java|js) ;;
  *)
    echo "Invalid --scope '$SCOPE' (expected polyglot, java, or js)" >&2
    exit 2
    ;;
esac

source "$ROOT/scripts/node-runtime.sh"

DB_FILE="${DB_PATH:-data/bounty.db}"
if [[ ! -f "$DB_FILE" ]]; then
  node --import tsx scripts/initialize-db.ts
fi

node --import tsx scripts/seed-trondao.ts --scope "$SCOPE"

export HACKERONE_ENABLED=true

if [[ "$LIST_ONLY" == "1" ]]; then
  exec bash scripts/run-one-bounty.sh --list
fi

exec bash scripts/run-one-bounty.sh --program h1-tron_dao --timeout-min "$TIMEOUT_MIN"
