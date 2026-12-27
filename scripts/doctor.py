#!/usr/bin/env python3
"""Local prerequisite check; never contacts bounty targets or submits reports."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
STAGE = ROOT / ".autohack-next-stage"
checks = {}

def executable(name):
    checks[name] = shutil.which(name) or "missing"

for tool in ("node", "npm", "python3", "git", "ollama", "bwrap", "podman", "docker"):
    executable(tool)

checks["node_modules"] = (ROOT / "node_modules").is_dir()
checks["runtime_env"] = (ROOT / ".env").is_file()
checks["database_directory"] = (ROOT / "data").is_dir()
specialist_root = Path(os.environ.get("LOTUS_SPECIALIST_ROOT") or (Path.home() / ".lotus-tools"))
checks["reproduction_runtime"] = (ROOT / "scripts/reproduction-runtime/node_modules").is_dir()
checks["solidity_compilers"] = {
    pkg: (ROOT / "scripts/reproduction-runtime/node_modules" / pkg / "package.json").is_file()
    for pkg in (
        "solc_0_4_18", "solc_0_4", "solc_0_5", "solc_0_6", "solc_0_7",
        "solc_0_8_4", "solc_0_8_19", "solc_0_8_20", "solc_0_8_24", "solc",
    )
}
checks["solidity_validation_tools"] = all(
    (ROOT / "scripts/solidity-validation-tools/node_modules" / pkg / "package.json").is_file()
    for pkg in ("solc-typed-ast", "solidity-ast", "@openzeppelin/upgrades-core", "eth-scribble")
)
checks["static_analysis_venv"] = {
    "semgrep": (ROOT / ".venv-static/bin/semgrep").is_file(),
    "slither": (ROOT / ".venv-static/bin/slither").is_file(),
    "solc_0_8_30": (ROOT / ".venv-static/solc-0.8.30").is_file(),
}
checks["deterministic_specialists"] = {
    "env_sh": (specialist_root / "env.sh").is_file(),
    "python": (specialist_root / "python/bin/python3").is_file(),
    "forge": (specialist_root / "bin/forge").is_file() or bool(shutil.which("forge")),
    "mythril": (specialist_root / "mythril/bin/myth").is_file() or bool(shutil.which("myth")),
    "aderyn": (specialist_root / "bin/aderyn").is_file() or bool(shutil.which("aderyn")),
    "halmos": (specialist_root / "bin/halmos").is_file() or bool(shutil.which("halmos")),
    "echidna": (specialist_root / "bin/echidna").is_file() or bool(shutil.which("echidna")),
    "medusa": (specialist_root / "bin/medusa").is_file() or bool(shutil.which("medusa")),
    "solhint": (specialist_root / "bin/solhint").is_file() or (ROOT / "node_modules/.bin/solhint").is_file() or bool(shutil.which("solhint")),
    "evm_bytecode_analyzer": True,
    "multi_language_analyzer": True,
    "bandit": (specialist_root / "bin/bandit").is_file() or (specialist_root / "python/bin/bandit").is_file() or bool(shutil.which("bandit")),
    "ruff": (specialist_root / "bin/ruff").is_file() or (specialist_root / "python/bin/ruff").is_file() or bool(shutil.which("ruff")),
    "eslint": (specialist_root / "bin/eslint").is_file() or (ROOT / "node_modules/.bin/eslint").is_file() or bool(shutil.which("eslint")),
    "pmd": (specialist_root / "bin/pmd").is_file() or bool(shutil.which("pmd")),
    "spotbugs": (specialist_root / "bin/spotbugs").is_file() or bool(shutil.which("spotbugs")),
    "gosec": (specialist_root / "bin/gosec").is_file() or bool(shutil.which("gosec")),
    "cargo_audit": (specialist_root / "bin/cargo-audit").is_file() or bool(shutil.which("cargo-audit")),
    "osv_scanner": (specialist_root / "bin/osv-scanner").is_file() or bool(shutil.which("osv-scanner")),
    "certora": bool(shutil.which("certoraRun")),
    "vyper": (specialist_root / "bin/vyper").is_file() or (specialist_root / "python/bin/vyper").is_file() or bool(shutil.which("vyper")),
    "go_test": bool(shutil.which("go")),
    "cargo_test": bool(shutil.which("cargo")),
    "c_sanitizer": bool(shutil.which("clang") or shutil.which("gcc")),
    "javaparser": (specialist_root / "javaparser-path.txt").is_file() or (specialist_root / "javaparser-core-3.26.3.jar").is_file(),
}
checks["workers"] = {
    name: (STAGE / relative).is_file()
    for name, relative in {
        "scope": "immunefi/sync.py",
        "monitor": "worker.py",
        "investigator": "investigator/engine.py",
        "triage": "investigator/triage/worker.py",
        "verification": "investigator/verification/verifier.py",
        "reproduction": "investigator/reproduction/worker.py",
        "research": "research-engine/worker.py",
        "evidence": "autonomous/worker.py",
    }.items()
}
try:
    request = urllib.request.Request("http://127.0.0.1:11434/api/tags")
    with urllib.request.urlopen(request, timeout=3) as response:
        models = json.load(response).get("models", [])
    checks["ollama_models"] = [m.get("name") for m in models if isinstance(m, dict)]
except Exception as exc:
    checks["ollama_models"] = f"unavailable: {type(exc).__name__}"
try:
    cfg = json.loads((STAGE / "research-engine/config.json").read_text())
    checks["research_model"] = cfg.get("model")
    checks["foundry_image"] = cfg.get("foundry_image")
except (OSError, ValueError) as exc:
    checks["research_config"] = f"invalid: {exc}"

print(json.dumps(checks, indent=2))
required = ["node", "npm", "python3", "git"]
missing = [name for name in required if checks[name] == "missing"]
missing += [name for name, present in checks["workers"].items() if not present]
if not checks["node_modules"]:
    missing.append("node_modules (run npm ci)")
if missing:
    print("Required prerequisites missing: " + ", ".join(missing), file=sys.stderr)
    sys.exit(1)
print("Core prerequisites present. This does not verify bounty scope or end-to-end operation.")
