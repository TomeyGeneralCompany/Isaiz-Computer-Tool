import * as nodeMod from "node:module";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { declaredProbeTarget, probeChoices } from "../packages/security-solver/src/probe-target-validation";
import {
  buildProgramFactsGraph,
  generateHypotheses,
  discoverFoundryDeployScripts,
  buildMultiContractFoundryHarness,
  parseVyperCombinedJson,
  parseGoTestJsonOutput,
  parseCargoTestOutput,
  parseSanitizerOutput,
  runCCppSanitizerVerification,
  isCSanitizerAvailable,
  runClosedLoopLeadAnalysis,
  resolveLocalModelAdapter,
  EXTERNAL_ADAPTER_CATALOG,
} from "../packages/security-solver/src/deterministic";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function testDefaultModelAdapterUnchanged() {
  assert.equal(resolveLocalModelAdapter({}), "ollama", "Default LOCAL_MODEL_ADAPTER must remain ollama");
  console.log("[PASS] Default LOCAL_MODEL_ADAPTER preserved as ollama (Ollama + Gemini help untouched)");
}

function testMultiContractFoundryHarnessAndDeployScripts() {
  const scripts = discoverFoundryDeployScripts([
    {
      path: "script/DeployProtocol.s.sol",
      content: `
        contract DeployProtocol {
          function run() external {
            MockToken t = new MockToken();
            Vault v = new Vault(address(t));
          }
        }
      `,
    },
  ]);
  assert.equal(scripts.length, 1);
  assert.equal(scripts[0].contractName, "DeployProtocol");
  assert.equal(scripts[0].hasRunFunction, true);
  assert.ok(scripts[0].deployedContracts.includes("MockToken"));
  assert.ok(scripts[0].deployedContracts.includes("Vault"));

  const vaultSol = `
    pragma solidity ^0.8.20;
    contract TokenVault {
      IERC20 public asset;
      address public oracle;
      constructor(IERC20 _asset, address _oracle) { asset = _asset; oracle = _oracle; }
      function initialize() external {}
      function sweep(address to, uint256 amount) external { asset.transfer(to, amount); }
    }
  `;
  const harness = buildMultiContractFoundryHarness({
    targetFile: "src/TokenVault.sol",
    targetContract: "TokenVault",
    targetSource: vaultSol,
    targetFunction: "sweep",
  });
  assert.ok(harness, "Expected multi-contract harness for constructor-bearing vault");
  assert.ok(harness.includes("contract LotusMockERC20"), "Expected auto-synthesized LotusMockERC20");
  assert.ok(harness.includes("new TokenVault(IERC20(address(mockToken)), address(this))"), "Expected wired constructor args");
  assert.ok(harness.includes("target.initialize()"), "Expected initialize() wiring");
  assert.ok(harness.includes("testFuzz_Unauthorized_sweep"), "Expected fuzz access-control probe");
  console.log("[PASS] Multi-contract DeFi Foundry harness synthesis & deploy-script discovery");
}

function testTypeScriptTranspileAndProbeLogic() {
  // Verify Node native TS type stripping works identically to probe.cjs loadJsOrTsModule()
  assert.equal(typeof nodeMod.stripTypeScriptTypes, "function", "Node stripTypeScriptTypes must be available");
  const tsCode = `
    export function buildQuery(user: string): string {
      return "SELECT * FROM users WHERE name = '" + user + "'";
    }
    export function buildShell(arg: string): string {
      return "ls -la " + arg;
    }
  `;
  const stripped = nodeMod.stripTypeScriptTypes(tsCode, { mode: "transform" });
  const tmp = mkdtempSync(join(tmpdir(), "lotus-ts-test-"));
  try {
    const mjsPath = join(tmp, "mod.mjs");
    writeFileSync(mjsPath, stripped, "utf8");
    const out = execFileSync(
      "node",
      [
        "--input-type=module",
        "-e",
        `import { buildQuery, buildShell } from ${JSON.stringify("file://" + mjsPath)};
         const nonce = "0123456789abcdef0123456789abcdef";
         const q = buildQuery("TOMEY_SQL_' OR '1'='1_" + nonce);
         const c = buildShell("TOMEY_CMD_$(id)_" + nonce + ";echo");
         if (!q.includes("TOMEY_SQL_' OR '1'='1_" + nonce)) process.exit(2);
         if (!c.includes("TOMEY_CMD_$(id)_" + nonce + ";echo")) process.exit(3);
         console.log("TS_PROBE_OK");`,
      ],
      { encoding: "utf8" },
    );
    assert.ok(out.includes("TS_PROBE_OK"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  console.log("[PASS] TypeScript (.ts) zero-dependency stripping & SQL/Command probe execution");
}

function testPythonSafeCommandAndSqlProbe() {
  // Run Python command-mock spy logic in isolation and verify it NEVER executes OS commands
  const tmp = mkdtempSync(join(tmpdir(), "lotus-py-probe-"));
  try {
    writeFileSync(
      join(tmp, "vuln.py"),
      `import os, subprocess
def run_cmd(user):
    os.system("echo " + user)
def make_sql(user):
    return f"SELECT * FROM accounts WHERE user='{user}'"
`,
      "utf8",
    );
    const out = execFileSync(
      "python3",
      [
        "-c",
        `import sys, os, subprocess
sys.path.insert(0, ${JSON.stringify(tmp)})
import vuln
recorded = []
def spy_sys(cmd): recorded.append('SHELL:' + str(cmd)); return 0
os.system = spy_sys
nonce = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
vuln.run_cmd('TOMEY_CMD_$(id)_' + nonce + ';echo')
assert any('SHELL:echo TOMEY_CMD_$(id)_' + nonce + ';echo' in r for r in recorded), recorded
sql = vuln.make_sql("TOMEY_SQL_' OR '1'='1_" + nonce)
assert "TOMEY_SQL_' OR '1'='1_" + nonce in sql
print("PY_SQL_CMD_OK")`,
      ],
      { encoding: "utf8" },
    );
    assert.ok(out.includes("PY_SQL_CMD_OK"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  console.log("[PASS] Python safe non-executing command spy & SQL construction verification");
}

function testPolyglotDynamicVerifierParsersAndEscalation() {
  // 1. Vyper combined_json parser
  const vy = parseVyperCombinedJson(
    JSON.stringify({
      version: "0.3.10",
      "Pool.vy": { abi: [{ name: "kill", type: "function" }], bytecode: "0x6080", bytecode_runtime: "0x6080ff" },
    }),
    "Pool.vy",
  );
  assert.equal(vy.status, "completed");
  assert.equal(vy.compilerVersion, "0.3.10");

  // 2. Go test -json parser
  const goRes = parseGoTestJsonOutput(
    [
      JSON.stringify({ Action: "output", Package: "pkg/api", Test: "TestSqlSafety", Output: "unexpected SQL interpolation\n" }),
      JSON.stringify({ Action: "fail", Package: "pkg/api", Test: "TestSqlSafety", Elapsed: 0.01 }),
      JSON.stringify({ Action: "pass", Package: "pkg/api", Test: "TestAuth", Elapsed: 0.01 }),
    ].join("\n"),
    "pkg/api/handler_test.go",
  );
  assert.equal(goRes.passedCount, 1);
  assert.equal(goRes.failedCount, 1);
  assert.equal(goRes.facts.find((f) => f.symbol === "TestSqlSafety")?.kind, "property_counterexample");

  // 3. Cargo test parser
  const rsRes = parseCargoTestOutput(
    "running 2 tests\ntest vault::test_signer_check ... FAILED\ntest vault::test_deposit ... ok\n",
    "programs/vault/src/lib.rs",
  );
  assert.equal(rsRes.passedCount, 1);
  assert.equal(rsRes.failedCount, 1);

  // 4. ASan/UBSan output parser (+ live C sanitizer check if compiler installed)
  const sanFacts = parseSanitizerOutput(
    "==123==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7fff\nruntime error: signed integer overflow",
    "native/buf.c",
  );
  assert.equal(sanFacts.length, 2);
  assert.equal(sanFacts[0].severity, "critical");

  if (isCSanitizerAvailable()) {
    const liveSan = runCCppSanitizerVerification({
      file: "native/overflow.c",
      source: `#include <string.h>\nint main(){ char b[4]; strcpy(b, "AAAAAAAAAAAAAAAA"); return b[0]; }\n`,
    });
    assert.equal(liveSan.status, "completed");
    assert.ok(liveSan.failedCount >= 1, "Expected live ASan to catch stack buffer overflow");
    console.log("[PASS] LIVE C AddressSanitizer caught real stack-buffer-overflow dynamically!");
  }

  // 5. Catalog + closed-loop escalation hooks for Vyper, Go, Rust, C/C++
  const ids = new Set(EXTERNAL_ADAPTER_CATALOG.map((x) => x.id));
  for (const id of ["vyper-verifier", "go-test", "cargo-test", "c-sanitizer"]) {
    assert.ok(ids.has(id), `Catalog missing dynamic verifier '${id}'`);
  }

  const rsSources = [{ path: "src/lib.rs", content: "pub fn withdraw() { unsafe { } }\n" }];
  const g = buildProgramFactsGraph({ sources: rsSources });
  const esc = runClosedLoopLeadAnalysis({
    graph: g,
    sources: rsSources,
    lead: { leadId: "rs-1", path: "src/lib.rs", selector: "withdraw", sourceEvidence: "src/lib.rs:1" },
    hooks: {
      runRustTest: () => ({
        status: "completed",
        facts: [{ id: "rt1", kind: "property_counterexample", language: "rust", file: "src/lib.rs", line: 1, symbol: "test_signer", severity: "high", adapter: "cargo-test", detail: "[cargo-test] test_signer FAILED" }],
      }),
    },
  });
  assert.ok(esc.escalatedAdapters.includes("cargo-test"));
  console.log("[PASS] Vyper, Go, Rust/Anchor, and C/C++ dynamic verifiers & closed-loop escalation");
}

testDefaultModelAdapterUnchanged();
testMultiContractFoundryHarnessAndDeployScripts();
testTypeScriptTranspileAndProbeLogic();
testPythonSafeCommandAndSqlProbe();
testPolyglotDynamicVerifierParsersAndEscalation();

async function testOuterLoopHypothesesAndTsValidation() {
  const graph = buildProgramFactsGraph({
    sources: [
      {
        path: "api/search.ts",
        content: `
          export function findUser(q: string): string {
            return db.query(\`SELECT * FROM users WHERE name = '\${q}'\`);
          }
          export const runTool = (arg: string): string => execSync(\`ls \${arg}\`);
        `,
      },
    ],
  });
  const hyps = generateHypotheses(graph);
  const sqlH = hyps.find((h) => h.selector === "findUser" && h.category === "sql_injection");
  const cmdH = hyps.find((h) => h.selector === "runTool" && h.category === "command_or_eval");
  assert.equal(sqlH?.recommendedProbeKind, "sql_construction", "Expected sql_construction probe recommendation");
  assert.equal(cmdH?.recommendedProbeKind, "command_construction", "Expected command_construction probe recommendation");
  assert.ok(sqlH?.recommendedAdapters.includes("eslint-security"));

  const tmp = mkdtempSync(join(tmpdir(), "lotus-ptv-"));
  try {
    const tsFile = join(tmp, "search.ts");
    writeFileSync(
      tsFile,
      `export function findUser(q: string): string { return q; }
export const runTool = (arg: string): string => arg;
`,
      "utf8",
    );
    assert.equal(await declaredProbeTarget(tsFile, "findUser"), true);
    assert.equal(await declaredProbeTarget(tsFile, "runTool"), true);
    const choices = await probeChoices(tsFile, "sql_construction", 12);
    assert.ok(choices.some((c) => c.selector === "findUser" && c.kind === "sql_construction"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  console.log("[PASS] Outer-loop hypothesis probe recommendations & TypeScript probe-target validation");
}

await testOuterLoopHypothesesAndTsValidation();
console.log("\nALL DYNAMIC MULTI-CONTRACT & POLYGLOT VERIFIER TESTS PASSED!");
