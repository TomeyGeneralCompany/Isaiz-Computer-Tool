#!/usr/bin/env bash
# Deterministic specialist provisioning for the self-hosted LOTUS laptop.
# Isolated from system Python, project node_modules, and the installed LOTUS instance.
set -Eeuo pipefail
MODE="full"
for arg in "$@"; do
  case "$arg" in
    --core) MODE="core" ;;
    --solidity) MODE="solidity" ;;
    --polyglot) MODE="polyglot" ;;
    --full) MODE="full" ;;
    *) echo "Usage: $0 [--core|--solidity|--polyglot|--full]" >&2; exit 2 ;;
  esac
done
ROOT="${LOTUS_SPECIALIST_ROOT:-$HOME/.lotus-tools}"
mkdir -p "$ROOT/bin" "$ROOT/downloads" "$ROOT/logs"
LOG="$ROOT/logs/install.log"
exec > >(tee -a "$LOG") 2>&1
echo "[SPECIALIST_INSTALL] root=$ROOT mode=$MODE"
export PATH="$ROOT/bin:$ROOT/python/bin:$HOME/.foundry/bin:$PATH"
FAILURES=()
fetch() { curl -fL --retry 4 --retry-delay 4 --connect-timeout 20 "$1" -o "$2"; }
attempt() {
  local name="$1"; shift
  if "$@"; then echo "[SPECIALIST_READY] $name"; else
    echo "[SPECIALIST_FAILED] $name"; FAILURES+=("$name")
  fi
}
setup_python() {
  if [[ -x "$ROOT/python/bin/python3" ]] && "$ROOT/python/bin/python3" -c "import libcst, z3, tree_sitter, tree_sitter_python, tree_sitter_java, tree_sitter_javascript" >/dev/null 2>&1; then
    ln -sf "$ROOT/python/bin/python3" "$ROOT/bin/python3"
    echo "[SPECIALIST_CACHED] python-specialists already verified"
    return 0
  fi
  python3 -m venv "$ROOT/python"
  "$ROOT/python/bin/python" -m pip install --upgrade pip wheel
  "$ROOT/python/bin/python" -m pip install \
    "libcst==1.9.0" "z3-solver==5.4.1.0" "tree-sitter==0.26.1" \
    "tree-sitter-python==0.25.0" "tree-sitter-javascript==0.25.0" \
    "tree-sitter-java==0.23.5"
  "$ROOT/python/bin/python" -m pip install "bandit" "ruff" "vyper" >/dev/null 2>&1 || true
  [[ -x "$ROOT/python/bin/vyper" ]] && ln -sf "$ROOT/python/bin/vyper" "$ROOT/bin/vyper" || true
  "$ROOT/python/bin/python" -m pip install "tree-sitter-solidity" "tree-sitter-go" "tree-sitter-rust" "tree-sitter-c" "tree-sitter-cpp" >/dev/null 2>&1 || true
  [[ -x "$ROOT/python/bin/bandit" ]] && ln -sf "$ROOT/python/bin/bandit" "$ROOT/bin/bandit" || true
  [[ -x "$ROOT/python/bin/ruff" ]] && ln -sf "$ROOT/python/bin/ruff" "$ROOT/bin/ruff" || true
  "$ROOT/python/bin/python3" - <<'PY'
import libcst, z3, tree_sitter, tree_sitter_python, tree_sitter_java, tree_sitter_javascript
assert z3.Solver().check() == z3.sat
solver=z3.Solver(); x=z3.Int("x"); solver.add(x>1,x<0)
assert solver.check() == z3.unsat
assert libcst.parse_module("x = 1\n")
assert tree_sitter.Language(tree_sitter_python.language())
assert tree_sitter.Language(tree_sitter_java.language())
assert tree_sitter.Language(tree_sitter_javascript.language())
PY
  ln -sf "$ROOT/python/bin/python3" "$ROOT/bin/python3"
}
setup_javaparser() {
  local jar="$ROOT/javaparser-core-3.26.3.jar" url="https://repo.maven.apache.org/maven2/com/github/javaparser/javaparser-core/3.26.3/javaparser-core-3.26.3.jar"
  if [[ -s "$jar" ]] && command -v java >/dev/null 2>&1; then
    export JAVAPARSER_JAR="$jar"
    echo "$jar" > "$ROOT/javaparser-path.txt"
    echo "[SPECIALIST_CACHED] javaparser already present at $jar"
    return 0
  fi
  fetch "$url" "$jar"
  local expected
  expected="$(curl -fsSL "$url.sha1" | tr -d '\r\n ')"
  [[ "$expected" =~ ^[0-9a-fA-F]{40}$ ]]
  echo "$expected  $jar" | sha1sum -c -
  java -version
  export JAVAPARSER_JAR="$jar"
  echo "$jar" > "$ROOT/javaparser-path.txt"
}
setup_foundry() {
  if [[ -x "$ROOT/bin/forge" ]] && "$ROOT/bin/forge" --version >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] foundry already verified ($("$ROOT/bin/forge" --version | head -n 1))"
    return 0
  fi
  local version="v1.10.0" base="https://github.com/foundry-rs/foundry/releases/download/v1.10.0"
  local file="$ROOT/downloads/foundry_${version}_linux_amd64.tar.gz"
  fetch "$base/foundry_${version}_linux_amd64.tar.gz" "$file"
  local expected
  expected="$(curl -fsSL "$base/foundry_${version}_linux_amd64.sha256" | awk '{print $1}')"
  [[ "$expected" =~ ^[0-9a-fA-F]{64}$ ]]
  echo "$expected  $file" | sha256sum -c -
  tar -xzf "$file" -C "$ROOT/bin" forge cast anvil chisel
  "$ROOT/bin/forge" --version
}
setup_mythril() {
  if [[ -x "$ROOT/mythril/bin/myth" ]] && "$ROOT/mythril/bin/myth" version >/dev/null 2>&1; then
    echo "$ROOT/mythril/bin/myth" > "$ROOT/mythril-path.txt"
    echo "[SPECIALIST_CACHED] mythril already verified"
    return 0
  fi
  local py=python3.10
  command -v "$py" >/dev/null 2>&1 || py=python3
  "$py" -m venv "$ROOT/mythril"
  "$ROOT/mythril/bin/python" -m pip install --upgrade pip "setuptools<70" wheel
  "$ROOT/mythril/bin/python" -m pip install "mythril==0.24.8"
  "$ROOT/mythril/bin/myth" version
  echo "$ROOT/mythril/bin/myth" > "$ROOT/mythril-path.txt"
}
setup_joern() {
  if [[ -x "$ROOT/bin/joern-parse" ]] && "$ROOT/bin/joern-parse" --help >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] joern already verified"
    return 0
  fi
  local version="v4.0.687" base="https://github.com/joernio/joern/releases/download/v4.0.687"
  local zip="$ROOT/downloads/joern-cli-linux-x86_64.zip"
  fetch "$base/joern-cli-linux-x86_64.zip" "$zip"
  local expected
  expected="$(curl -fsSL "$base/joern-cli-linux-x86_64.zip.sha512" | awk '{print $1}')"
  [[ "$expected" =~ ^[0-9a-fA-F]{128}$ ]]
  echo "$expected  $zip" | sha512sum -c -
  mkdir -p "$ROOT/joern"
  unzip -qo "$zip" -d "$ROOT/joern"
  local parser
  parser="$(find "$ROOT/joern" -maxdepth 5 -type f -name joern-parse | head -1)"
  [[ -n "$parser" ]]
  chmod +x "$parser"
  ln -sf "$parser" "$ROOT/bin/joern-parse"
  "$ROOT/bin/joern-parse" --help >/dev/null
  echo "$(dirname "$parser")" > "$ROOT/joern-path.txt"
}
setup_solhint() {
  if [[ -x "$ROOT/bin/solhint" ]] && "$ROOT/bin/solhint" --version >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] solhint already verified"; return 0
  fi
  mkdir -p "$ROOT/solhint"
  npm install --prefix "$ROOT/solhint" --ignore-scripts --no-audit --no-fund solhint@5.0.5
  ln -sf "$ROOT/solhint/node_modules/.bin/solhint" "$ROOT/bin/solhint"
  "$ROOT/bin/solhint" --version
}
setup_halmos() {
  if [[ -x "$ROOT/bin/halmos" ]] && "$ROOT/bin/halmos" --version >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] halmos already verified"; return 0
  fi
  python3 -m venv "$ROOT/halmos"
  "$ROOT/halmos/bin/python" -m pip install --upgrade pip wheel
  "$ROOT/halmos/bin/python" -m pip install halmos
  ln -sf "$ROOT/halmos/bin/halmos" "$ROOT/bin/halmos"
  "$ROOT/bin/halmos" --version
}
setup_aderyn() {
  if [[ -x "$ROOT/bin/aderyn" ]] && "$ROOT/bin/aderyn" --version >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] aderyn already verified"; return 0
  fi
  local url="https://github.com/Cyfrin/aderyn/releases/latest/download/aderyn-x86_64-unknown-linux-gnu.tar.xz"
  local file="$ROOT/downloads/aderyn-linux-amd64.tar.xz"
  fetch "$url" "$file"
  mkdir -p "$ROOT/aderyn"
  tar -xJf "$file" -C "$ROOT/aderyn"
  local bin; bin="$(find "$ROOT/aderyn" -maxdepth 3 -type f -name aderyn | head -1)"; [[ -n "$bin" ]]
  chmod +x "$bin"; ln -sf "$bin" "$ROOT/bin/aderyn"
  "$ROOT/bin/aderyn" --version
}
setup_echidna() {
  if [[ -x "$ROOT/bin/echidna" ]] && "$ROOT/bin/echidna" --version >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] echidna already verified"; return 0
  fi
  local url="https://github.com/crytic/echidna/releases/download/v2.2.7/echidna-2.2.7-x86_64-linux.tar.gz"
  local file="$ROOT/downloads/echidna_v2.2.7_linux.tar.gz"
  fetch "$url" "$file"
  tar -xzf "$file" -C "$ROOT/bin"
  chmod +x "$ROOT/bin/echidna"; "$ROOT/bin/echidna" --version
}
setup_medusa() {
  if [[ -x "$ROOT/bin/medusa" ]] && "$ROOT/bin/medusa" --version >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] medusa already verified"; return 0
  fi
  local url="https://github.com/crytic/medusa/releases/download/v0.1.7/medusa-linux-x64.tar.gz"
  local file="$ROOT/downloads/medusa_v0.1.7_linux.tar.gz"
  fetch "$url" "$file"
  tar -xzf "$file" -C "$ROOT/bin"
  chmod +x "$ROOT/bin/medusa"; "$ROOT/bin/medusa" --version
}

setup_eslint() {
  if [[ -x "$ROOT/bin/eslint" ]] && "$ROOT/bin/eslint" --version >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] eslint already verified"; return 0
  fi
  mkdir -p "$ROOT/eslint"
  npm install --prefix "$ROOT/eslint" --ignore-scripts --no-audit --no-fund eslint@9 eslint-plugin-security
  ln -sf "$ROOT/eslint/node_modules/.bin/eslint" "$ROOT/bin/eslint"
  "$ROOT/bin/eslint" --version
}

setup_pmd() {
  if [[ -x "$ROOT/bin/pmd" ]] && "$ROOT/bin/pmd" --version >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] pmd already verified"; return 0
  fi
  local ver="7.11.0"
  local url="https://github.com/pmd/pmd/releases/download/pmd_releases%2F${ver}/pmd-dist-${ver}-bin.zip"
  local zip="$ROOT/downloads/pmd-${ver}.zip"
  fetch "$url" "$zip"
  mkdir -p "$ROOT/pmd"
  unzip -qo "$zip" -d "$ROOT/pmd"
  local bin; bin="$(find "$ROOT/pmd" -maxdepth 4 -type f -name pmd | head -1)"; [[ -n "$bin" ]]
  chmod +x "$bin"; ln -sf "$bin" "$ROOT/bin/pmd"
  "$ROOT/bin/pmd" --version
}

setup_gosec() {
  if [[ -x "$ROOT/bin/gosec" ]] && "$ROOT/bin/gosec" -version >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] gosec already verified"; return 0
  fi
  local ver="2.22.2"
  local url="https://github.com/securego/gosec/releases/download/v${ver}/gosec_${ver}_linux_amd64.tar.gz"
  local tgz="$ROOT/downloads/gosec-${ver}.tar.gz"
  fetch "$url" "$tgz"
  tar -xzf "$tgz" -C "$ROOT/bin" gosec
  chmod +x "$ROOT/bin/gosec"; "$ROOT/bin/gosec" -version
}

setup_osv_scanner() {
  if [[ -x "$ROOT/bin/osv-scanner" ]] && "$ROOT/bin/osv-scanner" --version >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] osv-scanner already verified"; return 0
  fi
  local ver="2.0.1"
  local url="https://github.com/google/osv-scanner/releases/download/v${ver}/osv-scanner_linux_amd64"
  fetch "$url" "$ROOT/bin/osv-scanner"
  chmod +x "$ROOT/bin/osv-scanner"; "$ROOT/bin/osv-scanner" --version
}

attempt python-specialists setup_python
attempt javaparser setup_javaparser
attempt foundry setup_foundry
attempt solhint setup_solhint
attempt eslint setup_eslint
if [[ "$MODE" == "core" || "$MODE" == "full" || "$MODE" == "solidity" ]]; then
  attempt aderyn setup_aderyn
  attempt halmos setup_halmos
  attempt echidna setup_echidna
  attempt medusa setup_medusa
  attempt mythril setup_mythril
fi
if [[ "$MODE" == "full" || "$MODE" == "polyglot" ]]; then
  attempt pmd setup_pmd
  attempt gosec setup_gosec
  attempt osv-scanner setup_osv_scanner
  attempt joern setup_joern
fi
if [[ "$MODE" == "core" ]]; then
  echo "[SPECIALIST_SKIPPED] pmd,gosec,osv-scanner,joern (mode=core includes Solidity specialists; pass --polyglot or --full for Java/Go/CPG extras)"
fi
export MYTHRIL_BIN="$ROOT/mythril/bin/myth"
export JOERN_HOME="$(cat "$ROOT/joern-path.txt" 2>/dev/null || echo "$ROOT/joern")"
export JAVAPARSER_JAR="$(cat "$ROOT/javaparser-path.txt" 2>/dev/null || echo "$ROOT/javaparser-core-3.26.3.jar")"
export LOTUS_PYTHON="$ROOT/python/bin/python3"
{
  printf 'export PATH=%q:"$PATH"\n' "$ROOT/bin:$ROOT/python/bin:$HOME/.foundry/bin"
  printf 'export MYTHRIL_BIN=%q\n' "$MYTHRIL_BIN"
  printf 'export JOERN_HOME=%q\n' "$JOERN_HOME"
  printf 'export JAVAPARSER_JAR=%q\n' "$JAVAPARSER_JAR"
  printf 'export LOTUS_PYTHON=%q\n' "$LOTUS_PYTHON"
  printf 'export ADERYN_BIN=%q\n' "$ROOT/bin/aderyn"
  printf 'export HALMOS_BIN=%q\n' "$ROOT/bin/halmos"
  printf 'export ECHIDNA_BIN=%q\n' "$ROOT/bin/echidna"
  printf 'export MEDUSA_BIN=%q\n' "$ROOT/bin/medusa"
  printf 'export FORGE_BIN=%q\n' "$ROOT/bin/forge"
  printf 'export ANVIL_BIN=%q\n' "$ROOT/bin/anvil"
  printf 'export CAST_BIN=%q\n' "$ROOT/bin/cast"
  printf 'export SOLHINT_BIN=%q\n' "$ROOT/bin/solhint"
  printf 'export BANDIT_BIN=%q\n' "$ROOT/bin/bandit"
  printf 'export RUFF_BIN=%q\n' "$ROOT/bin/ruff"
  printf 'export ESLINT_BIN=%q\n' "$ROOT/bin/eslint"
  printf 'export PMD_BIN=%q\n' "$ROOT/bin/pmd"
  printf 'export GOSEC_BIN=%q\n' "$ROOT/bin/gosec"
  printf 'export OSV_SCANNER_BIN=%q\n' "$ROOT/bin/osv-scanner"
  printf 'export VYPER_BIN=%q\n' "$ROOT/bin/vyper"
} > "$ROOT/env.sh"
if [[ -n "${GITHUB_PATH:-}" ]]; then
  printf "%s\n%s\n%s\n" "$ROOT/bin" "$ROOT/python/bin" "$HOME/.foundry/bin" >> "$GITHUB_PATH"
fi
if [[ -n "${GITHUB_ENV:-}" ]]; then
  {
    printf "MYTHRIL_BIN=%s\n" "$MYTHRIL_BIN"
    printf "JOERN_HOME=%s\n" "$JOERN_HOME"
    printf "JAVAPARSER_JAR=%s\n" "$JAVAPARSER_JAR"
    printf "LOTUS_PYTHON=%s\n" "$LOTUS_PYTHON"
    printf "ADERYN_BIN=%s\n" "$ROOT/bin/aderyn"
    printf "HALMOS_BIN=%s\n" "$ROOT/bin/halmos"
    printf "ECHIDNA_BIN=%s\n" "$ROOT/bin/echidna"
    printf "MEDUSA_BIN=%s\n" "$ROOT/bin/medusa"
    printf "FORGE_BIN=%s\n" "$ROOT/bin/forge"
    printf "ANVIL_BIN=%s\n" "$ROOT/bin/anvil"
    printf "CAST_BIN=%s\n" "$ROOT/bin/cast"
    printf "SOLHINT_BIN=%s\n" "$ROOT/bin/solhint"
    printf "BANDIT_BIN=%s\n" "$ROOT/bin/bandit"
    printf "RUFF_BIN=%s\n" "$ROOT/bin/ruff"
    printf "ESLINT_BIN=%s\n" "$ROOT/bin/eslint"
    printf "PMD_BIN=%s\n" "$ROOT/bin/pmd"
    printf "GOSEC_BIN=%s\n" "$ROOT/bin/gosec"
    printf "OSV_SCANNER_BIN=%s\n" "$ROOT/bin/osv-scanner"
    printf "VYPER_BIN=%s\n" "$ROOT/bin/vyper"
  } >> "$GITHUB_ENV"
fi
echo "[SPECIALIST_VERSIONS]"
python3 -m pip freeze 2>/dev/null | grep -E '^(libcst|z3-solver|tree-sitter)' || true
"$ROOT/bin/forge" --version 2>/dev/null || true
"$MYTHRIL_BIN" version 2>/dev/null || true
printf '[SPECIALIST_INSTALL_RESULT] failed=%s\n' "${FAILURES[*]-}"
if (("${#FAILURES[@]}" > 0)); then exit 1; fi
