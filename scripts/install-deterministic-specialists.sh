#!/usr/bin/env bash
# Deterministic specialist provisioning for the self-hosted LOTUS laptop and Cloud Run.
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
  if [[ -x "$ROOT/python/bin/python3" ]] && "$ROOT/python/bin/python3" -c "import libcst, z3, tree_sitter, tree_sitter_python, tree_sitter_java, tree_sitter_javascript, tree_sitter_typescript" >/dev/null 2>&1; then
    ln -sf "$ROOT/python/bin/python3" "$ROOT/bin/python3"
    echo "[SPECIALIST_CACHED] python-specialists already verified"
    return 0
  fi
  python3 -m venv "$ROOT/python"
  "$ROOT/python/bin/python" -m pip install --upgrade pip wheel
  "$ROOT/python/bin/python" -m pip install \
    "libcst==1.9.0" "z3-solver==5.4.1.0" "tree-sitter==0.26.1" \
    "tree-sitter-python==0.25.0" "tree-sitter-javascript==0.25.0" \
    "tree-sitter-typescript==0.23.2" "tree-sitter-java==0.23.5"
  "$ROOT/python/bin/python" -m pip install "bandit" "ruff" "vyper" >/dev/null 2>&1 || true
  [[ -x "$ROOT/python/bin/vyper" ]] && ln -sf "$ROOT/python/bin/vyper" "$ROOT/bin/vyper" || true
  "$ROOT/python/bin/python" -m pip install "tree-sitter-solidity" "tree-sitter-go" "tree-sitter-rust" "tree-sitter-c" "tree-sitter-cpp" >/dev/null 2>&1 || true
  [[ -x "$ROOT/python/bin/bandit" ]] && ln -sf "$ROOT/python/bin/bandit" "$ROOT/bin/bandit" || true
  [[ -x "$ROOT/python/bin/ruff" ]] && ln -sf "$ROOT/python/bin/ruff" "$ROOT/bin/ruff" || true
  "$ROOT/python/bin/python3" - <<'PY'
import libcst, z3, tree_sitter, tree_sitter_python, tree_sitter_java, tree_sitter_javascript, tree_sitter_typescript
assert z3.Solver().check() == z3.sat
solver=z3.Solver(); x=z3.Int("x"); solver.add(x>1,x<0)
assert solver.check() == z3.unsat
assert libcst.parse_module("x = 1\n")
assert tree_sitter.Language(tree_sitter_python.language())
assert tree_sitter.Language(tree_sitter_java.language())
assert tree_sitter.Language(tree_sitter_javascript.language())
assert tree_sitter.Language(tree_sitter_typescript.language_typescript())
assert tree_sitter.Language(tree_sitter_typescript.language_tsx())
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
  expected="$(curl -fsSL "$url.sha1" | awk '{print $1}' | tr -d '\r\n ')"
  [[ "$expected" =~ ^[0-9a-fA-F]{40}$ ]]
  echo "$expected  $jar" | sha1sum -c -
  java -version
  export JAVAPARSER_JAR="$jar"
  echo "$jar" > "$ROOT/javaparser-path.txt"
}

setup_spotbugs() {
  local sb_ver="4.9.3" fsb_ver="1.13.0"
  local fsb_jar="$ROOT/spotbugs/plugin/findsecbugs-plugin-${fsb_ver}.jar"
  if [[ -x "$ROOT/bin/spotbugs" ]] && [[ -s "$fsb_jar" ]] && "$ROOT/bin/spotbugs" -version >/dev/null 2>&1; then
    echo "$fsb_jar" > "$ROOT/findsecbugs-path.txt"
    echo "[SPECIALIST_CACHED] spotbugs+findsecbugs already verified"
    return 0
  fi
  local sb_url="https://github.com/spotbugs/spotbugs/releases/download/${sb_ver}/spotbugs-${sb_ver}.tgz"
  local sb_tgz="$ROOT/downloads/spotbugs-${sb_ver}.tgz"
  fetch "$sb_url" "$sb_tgz"
  rm -rf "$ROOT/spotbugs"
  mkdir -p "$ROOT/spotbugs"
  tar -xzf "$sb_tgz" -C "$ROOT/spotbugs" --strip-components=1
  mkdir -p "$ROOT/spotbugs/plugin"
  local fsb_url="https://repo1.maven.org/maven2/com/h3xstream/findsecbugs/findsecbugs-plugin/${fsb_ver}/findsecbugs-plugin-${fsb_ver}.jar"
  fetch "$fsb_url" "$fsb_jar"
  local expected
  expected="$(curl -fsSL "${fsb_url}.sha1" | awk '{print $1}' | tr -d '\r\n ')"
  [[ "$expected" =~ ^[0-9a-fA-F]{40}$ ]]
  echo "$expected  $fsb_jar" | sha1sum -c -
  chmod +x "$ROOT/spotbugs/bin/spotbugs"
  printf "#!/usr/bin/env bash\nexec \"%s\" \"\$@\"\n" "$ROOT/spotbugs/bin/spotbugs" > "$ROOT/bin/spotbugs"
  chmod +x "$ROOT/bin/spotbugs"
  echo "$fsb_jar" > "$ROOT/findsecbugs-path.txt"
  "$ROOT/bin/spotbugs" -version
}

setup_java_build_tools() {
  if command -v mvn >/dev/null 2>&1 && mvn --version >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] maven already available ($(mvn --version | head -n 1))"
  elif [[ -x "$ROOT/bin/mvn" ]] && "$ROOT/bin/mvn" --version >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] maven already verified"
  else
    local mver="3.9.9"
    local murl="https://repo1.maven.org/maven2/org/apache/maven/apache-maven/${mver}/apache-maven-${mver}-bin.tar.gz"
    local mtgz="$ROOT/downloads/apache-maven-${mver}-bin.tar.gz"
    fetch "$murl" "$mtgz"
    local msha
    msha="$(curl -fsSL "${murl}.sha1" | awk '{print $1}' | tr -d '\r\n ')"
    [[ "$msha" =~ ^[0-9a-fA-F]{40}$ ]]
    echo "$msha  $mtgz" | sha1sum -c -
    rm -rf "$ROOT/maven"
    mkdir -p "$ROOT/maven"
    tar -xzf "$mtgz" -C "$ROOT/maven" --strip-components=1
    printf "#!/usr/bin/env bash\nexec \"%s\" \"\$@\"\n" "$ROOT/maven/bin/mvn" > "$ROOT/bin/mvn"
    chmod +x "$ROOT/bin/mvn"
    "$ROOT/bin/mvn" --version | head -n 1
  fi
  if command -v gradle >/dev/null 2>&1 && gradle --version >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] gradle already available"
  elif [[ -x "$ROOT/bin/gradle" ]] && "$ROOT/bin/gradle" --version >/dev/null 2>&1; then
    echo "[SPECIALIST_CACHED] gradle already verified"
  else
    local gver="8.12.1"
    local gurl="https://services.gradle.org/distributions/gradle-${gver}-bin.zip"
    local gzip="$ROOT/downloads/gradle-${gver}-bin.zip"
    fetch "$gurl" "$gzip"
    rm -rf "$ROOT/gradle"
    mkdir -p "$ROOT/gradle"
    unzip -qo "$gzip" -d "$ROOT/gradle"
    local gbin
    gbin="$(find "$ROOT/gradle" -maxdepth 3 -type f -name gradle | head -1)"
    [[ -n "$gbin" ]]
    chmod +x "$gbin"
    printf "#!/usr/bin/env bash\nexec \"%s\" \"\$@\"\n" "$gbin" > "$ROOT/bin/gradle"
    chmod +x "$ROOT/bin/gradle"
    "$ROOT/bin/gradle" --version | head -n 4
  fi
}

setup_java_web_apis() {
  local libdir="$ROOT/java-libs"
  mkdir -p "$libdir"
  local specs=(
    "jakarta/servlet/jakarta.servlet-api/6.0.0/jakarta.servlet-api-6.0.0.jar"
    "javax/servlet/javax.servlet-api/4.0.1/javax.servlet-api-4.0.1.jar"
    "jakarta/ws/rs/jakarta.ws.rs-api/3.1.0/jakarta.ws.rs-api-3.1.0.jar"
    "jakarta/annotation/jakarta.annotation-api/3.0.0/jakarta.annotation-api-3.0.0.jar"
    "javax/annotation/javax.annotation-api/1.3.2/javax.annotation-api-1.3.2.jar"
    "org/springframework/spring-web/6.1.14/spring-web-6.1.14.jar"
    "org/springframework/spring-webmvc/6.1.14/spring-webmvc-6.1.14.jar"
    "org/springframework/spring-context/6.1.14/spring-context-6.1.14.jar"
    "org/springframework/spring-core/6.1.14/spring-core-6.1.14.jar"
    "org/springframework/spring-beans/6.1.14/spring-beans-6.1.14.jar"
    "org/springframework/security/spring-security-core/6.3.4/spring-security-core-6.3.4.jar"
    "org/springframework/security/spring-security-web/6.3.4/spring-security-web-6.3.4.jar"
    "org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar"
    "com/google/guava/guava/33.3.1-jre/guava-33.3.1-jre.jar"
    "com/google/protobuf/protobuf-java/3.25.5/protobuf-java-3.25.5.jar"
    "com/fasterxml/jackson/core/jackson-databind/2.18.1/jackson-databind-2.18.1.jar"
    "com/fasterxml/jackson/core/jackson-core/2.18.1/jackson-core-2.18.1.jar"
    "com/fasterxml/jackson/core/jackson-annotations/2.18.1/jackson-annotations-2.18.1.jar"
    "com/google/code/gson/gson/2.11.0/gson-2.11.0.jar"
    "org/apache/commons/commons-lang3/3.17.0/commons-lang3-3.17.0.jar"
    "commons-io/commons-io/2.17.0/commons-io-2.17.0.jar"
    "org/projectlombok/lombok/1.18.36/lombok-1.18.36.jar"
    "org/bouncycastle/bcprov-jdk18on/1.79/bcprov-jdk18on-1.79.jar"
    "io/netty/netty-buffer/4.1.115.Final/netty-buffer-4.1.115.Final.jar"
    "io/netty/netty-codec-http/4.1.115.Final/netty-codec-http-4.1.115.Final.jar"
  )
  local base="https://repo1.maven.org/maven2"
  local downloaded=0
  for rel in "${specs[@]}"; do
    local name="${rel##*/}"
    local dest="$libdir/$name"
    if [[ -s "$dest" ]]; then
      continue
    fi
    fetch "$base/$rel" "$dest"
    local expected
    expected="$(curl -fsSL "$base/$rel.sha1" | awk '{print $1}' | tr -d '\r\n ')"
    if [[ "$expected" =~ ^[0-9a-fA-F]{40}$ ]]; then
      echo "$expected  $dest" | sha1sum -c - >/dev/null
    fi
    downloaded=$((downloaded + 1))
  done
  echo "$libdir" > "$ROOT/java-libs-path.txt"
  echo "[SPECIALIST_JAVA_LIBS] dir=$libdir total=${#specs[@]} downloaded=$downloaded"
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
  if [[ -x "$ROOT/bin/eslint" ]] && "$ROOT/bin/eslint" --version >/dev/null 2>&1 && \
     [[ -d "$ROOT/eslint/node_modules/@typescript-eslint/parser" ]] && \
     [[ -d "$ROOT/eslint/node_modules/eslint-plugin-security" ]] && \
     [[ -d "$ROOT/eslint/node_modules/eslint-plugin-no-unsanitized" ]] && \
     [[ -d "$ROOT/eslint/node_modules/typescript" ]]; then
    echo "[SPECIALIST_CACHED] eslint+ts-security already verified"; return 0
  fi
  mkdir -p "$ROOT/eslint"
  npm install --prefix "$ROOT/eslint" --ignore-scripts --no-audit --no-fund \
    eslint@9 eslint-plugin-security eslint-plugin-no-unsanitized \
    @typescript-eslint/parser @typescript-eslint/eslint-plugin typescript@5.8.3
  ln -sf "$ROOT/eslint/node_modules/.bin/eslint" "$ROOT/bin/eslint"
  ln -sf "$ROOT/eslint/node_modules/.bin/tsc" "$ROOT/bin/tsc"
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
  chmod +x "$bin"
  printf "#!/usr/bin/env bash\nexec \"%s\" \"\$@\"\n" "$bin" > "$ROOT/bin/pmd"
  chmod +x "$ROOT/bin/pmd"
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
attempt eslint setup_eslint
attempt pmd setup_pmd
attempt spotbugs setup_spotbugs
attempt java-web-apis setup_java_web_apis
attempt osv-scanner setup_osv_scanner

if [[ "$MODE" == "core" || "$MODE" == "full" || "$MODE" == "solidity" ]]; then
  attempt foundry setup_foundry
  attempt solhint setup_solhint
  attempt aderyn setup_aderyn
  attempt halmos setup_halmos
  attempt echidna setup_echidna
  attempt medusa setup_medusa
  attempt mythril setup_mythril
fi

if [[ "$MODE" == "core" || "$MODE" == "full" || "$MODE" == "polyglot" ]]; then
  attempt java-build-tools setup_java_build_tools
  attempt gosec setup_gosec
  attempt joern setup_joern
fi

export MYTHRIL_BIN="$ROOT/mythril/bin/myth"
export JOERN_HOME="$(cat "$ROOT/joern-path.txt" 2>/dev/null || echo "$ROOT/joern")"
export JAVAPARSER_JAR="$(cat "$ROOT/javaparser-path.txt" 2>/dev/null || echo "$ROOT/javaparser-core-3.26.3.jar")"
export FINDSECBUGS_PLUGIN="$(cat "$ROOT/findsecbugs-path.txt" 2>/dev/null || echo "$ROOT/spotbugs/plugin/findsecbugs-plugin-1.13.0.jar")"
export LOTUS_JAVA_LIBS="$(cat "$ROOT/java-libs-path.txt" 2>/dev/null || echo "$ROOT/java-libs")"
export LOTUS_ESLINT_DIR="$ROOT/eslint"
export LOTUS_PYTHON="$ROOT/python/bin/python3"

{
  printf 'export PATH=%q:"$PATH"\n' "$ROOT/bin:$ROOT/python/bin:$HOME/.foundry/bin"
  printf 'export MYTHRIL_BIN=%q\n' "$MYTHRIL_BIN"
  printf 'export JOERN_HOME=%q\n' "$JOERN_HOME"
  printf 'export JAVAPARSER_JAR=%q\n' "$JAVAPARSER_JAR"
  printf 'export FINDSECBUGS_PLUGIN=%q\n' "$FINDSECBUGS_PLUGIN"
  printf 'export LOTUS_JAVA_LIBS=%q\n' "$LOTUS_JAVA_LIBS"
  printf 'export LOTUS_ESLINT_DIR=%q\n' "$LOTUS_ESLINT_DIR"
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
  printf 'export SPOTBUGS_BIN=%q\n' "$ROOT/bin/spotbugs"
  printf 'export MAVEN_BIN=%q\n' "$ROOT/bin/mvn"
  printf 'export GRADLE_BIN=%q\n' "$ROOT/bin/gradle"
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
    printf "FINDSECBUGS_PLUGIN=%s\n" "$FINDSECBUGS_PLUGIN"
    printf "LOTUS_JAVA_LIBS=%s\n" "$LOTUS_JAVA_LIBS"
    printf "LOTUS_ESLINT_DIR=%s\n" "$LOTUS_ESLINT_DIR"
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
    printf "SPOTBUGS_BIN=%s\n" "$ROOT/bin/spotbugs"
    printf "MAVEN_BIN=%s\n" "$ROOT/bin/mvn"
    printf "GRADLE_BIN=%s\n" "$ROOT/bin/gradle"
    printf "GOSEC_BIN=%s\n" "$ROOT/bin/gosec"
    printf "OSV_SCANNER_BIN=%s\n" "$ROOT/bin/osv-scanner"
    printf "VYPER_BIN=%s\n" "$ROOT/bin/vyper"
  } >> "$GITHUB_ENV"
fi

echo "[SPECIALIST_VERSIONS]"
python3 -m pip freeze 2>/dev/null | grep -E "^(libcst|z3-solver|tree-sitter)" || true
"$ROOT/bin/forge" --version 2>/dev/null || true
"$ROOT/bin/pmd" --version 2>/dev/null || true
"$ROOT/bin/spotbugs" -version 2>/dev/null || true
"$ROOT/bin/eslint" --version 2>/dev/null || true
"$ROOT/bin/osv-scanner" --version 2>/dev/null || true
"$MYTHRIL_BIN" version 2>/dev/null || true
printf "[SPECIALIST_INSTALL_RESULT] failed=%s\n" "${FAILURES[*]-}"
if (("${#FAILURES[@]}" > 0)); then exit 1; fi
