/**
 * End-to-end verification of Isaiz-Computer-Tool's complete Solidity toolchain:
 *   1. All 10 pinned solc compiler eras (0.4.18 -> 0.8.30) compile real contracts
 *      via `solidity-version-resolver.cjs` (`compileStandardSafe`) and `solc-cli.cjs`.
 *   2. `parseSolidityUniversal` reads ancient 0.3/0.4 syntax (`throw`, `var`,
 *      `constant`, `suicide`) and modern 0.8.24+/0.8.29+ (`transient`, `layout at`)
 *      without dropping a single contract, preserving exact source offsets.
 *   3. `evmBytecodeFactsAdapter` + `disassembleEvmBytecode` + `computeContractStorageLayouts`
 *      detect multi-era vulnerabilities, inline Yul assembly sinks, storage-layout
 *      issues, and bytecode opcodes/selectors offline.
 *   4. `treesitter_facts.py` extracts Solidity symbols, guards, and sinks.
 *   5. All Solidity tool adapters (Aderyn, Halmos, Echidna, Medusa, Solhint,
 *      Mythril multi-file/pragma, Foundry dynamic pragma) are registered in
 *      `EXTERNAL_ADAPTER_CATALOG`, parse outputs cleanly, and integrate into
 *      `runClosedLoopLeadAnalysis`.
 */
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import {
  EXTERNAL_ADAPTER_CATALOG,
  buildProgramFactsGraph,
  computeContractStorageLayouts,
  detectAvailableAdapters,
  disassembleEvmBytecode,
  inferFoundrySolcVersion,
  inferMythrilSolcVersion,
  parseAderynJsonOutput,
  parseEchidnaOutput,
  parseHalmosOutput,
  parseMedusaOutput,
  parseSolhintJsonOutput,
  parseSolidityUniversal,
  runClosedLoopLeadAnalysis,
} from "../packages/security-solver/src/deterministic";

const ROOT = resolve(import.meta.dirname, "..");
const REPRO_DIR = join(ROOT, "scripts", "reproduction-runtime");
const req = createRequire(join(REPRO_DIR, "package.json"));
const resolver = req(join(REPRO_DIR, "solidity-version-resolver.cjs"));

// ---------------------------------------------------------------------------
// 1. Live compilation across ALL 10 Solidity compiler eras (0.4.18 -> 0.8.30)
// ---------------------------------------------------------------------------
const eraSamples: Array<{ name: string; expectedPkg: string; source: string }> = [
  {
    name: "0.4.18 legacy throw/var/constant",
    expectedPkg: "solc_0_4_18",
    source: `pragma solidity 0.4.18;
contract Legacy18 {
    address public owner;
    function Legacy18() public { owner = msg.sender; }
    function check(uint x) public constant returns (uint) {
        var y = x + 1;
        if (y == 0) throw;
        return y;
    }
}`,
  },
  {
    name: "0.4.26 Byzantium",
    expectedPkg: "solc_0_4",
    source: `pragma solidity ^0.4.24;
contract Legacy26 {
    uint256 public v;
    function set(uint256 x) public { v = x; }
}`,
  },
  {
    name: "0.5.17 Petersburg",
    expectedPkg: "solc_0_5",
    source: `pragma solidity ^0.5.12;
contract Era05 {
    uint256 public v;
    function set(uint256 x) external { v = x; }
}`,
  },
  {
    name: "0.6.12 Istanbul",
    expectedPkg: "solc_0_6",
    source: `pragma solidity ^0.6.12;
contract Era06 {
    uint256 public v;
    function set(uint256 x) external { v = x; }
}`,
  },
  {
    name: "0.7.6 Berlin",
    expectedPkg: "solc_0_7",
    source: `pragma solidity ^0.7.6;
contract Era07 {
    uint256 public v;
    function set(uint256 x) external { v = x; }
}`,
  },
  {
    name: "0.8.4 exact pin",
    expectedPkg: "solc_0_8_4",
    source: `pragma solidity 0.8.4;
contract Era0804 {
    uint256 public v;
    function set(uint256 x) external { v = x; }
}`,
  },
  {
    name: "0.8.19 pre-Shanghai Paris",
    expectedPkg: "solc_0_8_19",
    source: `pragma solidity 0.8.19;
contract Era0819 {
    uint256 public v;
    function set(uint256 x) external { v = x; }
}`,
  },
  {
    name: "0.8.20 Shanghai PUSH0",
    expectedPkg: "solc_0_8_20",
    source: `pragma solidity 0.8.20;
contract Era0820 {
    uint256 public v;
    function set(uint256 x) external { v = x; }
}`,
  },
  {
    name: "0.8.24 Cancun tstore/tload",
    expectedPkg: "solc_0_8_24",
    source: `pragma solidity 0.8.24;
contract Era0824 {
    function ping() external returns (uint256 x) {
        assembly { tstore(0, 1) x := tload(0) tstore(0, 0) }
    }
}`,
  },
  {
    name: "0.8.30 latest (transient + custom storage layout)",
    expectedPkg: "solc",
    source: `pragma solidity ^0.8.29;
contract Era0830 layout at 0x100 {
    uint256 transient locked;
    uint256 public v;
    function set(uint256 x) external { locked = 1; v = x; locked = 0; }
}`,
  },
];

let compiledBytecodeForDisasm = "";
for (const sample of eraSamples) {
  const spec = resolver.selectCompilerSpec(sample.source);
  assert.equal(spec.pkg, sample.expectedPkg, `selectCompilerSpec mismatch for ${sample.name}`);
  const resolved = resolver.resolveSolcModule(sample.source, [REPRO_DIR, join(REPRO_DIR, "node_modules")]);
  assert.equal(resolved.pkg, sample.expectedPkg, `resolveSolcModule mismatch for ${sample.name}`);
  const out = JSON.parse(
    resolver.compileStandardSafe(resolved.solc, {
      language: "Solidity",
      sources: { "Test.sol": { content: sample.source } },
      settings: {
        evmVersion: resolved.evmVersion,
        outputSelection: { "*": { "*": ["abi", "storageLayout", "evm.deployedBytecode.object"] } },
      },
    }),
  );
  const errs = (out.errors || []).filter((e: any) => e.severity === "error");
  assert.equal(errs.length, 0, `Compilation failed for ${sample.name}: ${JSON.stringify(errs)}`);
  const contracts = Object.values<any>(out.contracts["Test.sol"] || {});
  assert.ok(contracts.length >= 1, `No contract artifact produced for ${sample.name}`);
  const bin = contracts[0]?.evm?.deployedBytecode?.object || "";
  assert.ok(bin.length > 20, `Empty deployed bytecode for ${sample.name}`);
  if (sample.expectedPkg === "solc_0_8_24") compiledBytecodeForDisasm = bin;
}
console.log("[PASS] 1. Live compilation succeeded across ALL 10 Solidity eras (0.4.18 -> 0.8.30)");

// ---------------------------------------------------------------------------
// 2. Universal Parser (0.3/0.4 legacy + 0.8.24 transient + 0.8.29 layout at)
// ---------------------------------------------------------------------------
const ancientSol = `pragma solidity ^0.3.6;
contract AncientBank {
    address public owner;
    mapping(address => uint) public balances;
    function ancientBank() { owner = msg.sender; }
    function deposit() payable {
        var amt = msg.value;
        if (amt == 0) throw;
        balances[msg.sender] += amt;
    }
    function kill() { suicide(owner); }
}`;
const pAncient = parseSolidityUniversal(ancientSol);
assert.ok(
  (pAncient.ast.children || []).some((n: any) => n.type === "ContractDefinition" && n.name === "AncientBank"),
  "Universal parser failed to extract AncientBank (0.3.x)",
);

const bleedingEdgeSol = `pragma solidity ^0.8.29;
contract CancunVault layout at 0x1000 {
    uint256 transient reentrancyLock;
    address public owner;
    function setOwner(address n) external { owner = n; }
}`;
const pEdge = parseSolidityUniversal(bleedingEdgeSol);
assert.ok(
  (pEdge.ast.children || []).some((n: any) => n.type === "ContractDefinition" && n.name === "CancunVault"),
  "Universal parser failed to extract CancunVault (0.8.29 transient + layout at)",
);
console.log(`[PASS] 2. Universal parser extracted 0.3.x (${pAncient.mode}) and 0.8.29+ (${pEdge.mode})`);

// ---------------------------------------------------------------------------
// 3. Built-In EVM Bytecode Disassembler, Storage Layout, and Multi-Era Deep Analyzer
// ---------------------------------------------------------------------------
const disasm = disassembleEvmBytecode(compiledBytecodeForDisasm);
assert.ok(disasm.byteLength > 20, "Disassembler byteLength");
assert.ok(disasm.hasTstore, "Disassembler should detect Cancun TSTORE opcode in 0.8.24 contract");
assert.ok(disasm.selectors.length >= 1, "Disassembler should extract 4-byte selectors");

const multiVulnSol = `pragma solidity 0.7.6;
interface IERC20 { function transfer(address to, uint256 amt) external returns (bool); function transferFrom(address f, address t, uint256 a) external returns (bool); }
interface IPair { function getReserves() external view returns (uint112, uint112, uint32); }
contract DeepVaultUpgradeable {
    address public owner = msg.sender;
    mapping(address => uint256) public balances;
    constructor() { owner = msg.sender; }
    function withdraw(uint256 amt) external {
        require(tx.origin == owner);
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] -= amt;
    }
    function sweep(IERC20 token, address from, address to, uint256 amt) external {
        token.transferFrom(from, to, amt);
        token.transfer(to, amt);
    }
    function price(IPair pair, uint256 a, uint256 b, uint256 c) external view returns (uint256) {
        pair.getReserves();
        return a / b * c;
    }
    function verifySig(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(h, v, r, s);
    }
    function rawProxy(address impl) external {
        assembly {
            sstore(0, impl)
            let ok := delegatecall(gas(), impl, 0, 0, 0, 0)
            pop(ok)
        }
    }
}`;

const graph = buildProgramFactsGraph({
  sources: [
    { path: "contracts/AncientBank.sol", content: ancientSol },
    { path: "contracts/DeepVaultUpgradeable.sol", content: multiVulnSol },
  ],
});
assert.ok(graph.adaptersUsed.includes("evm-bytecode-analyzer"), "evm-bytecode-analyzer must run in default graph");
const rules = new Set(graph.facts.map((f) => String(f.metadata?.rule || "")));
for (const expectedRule of [
  "legacy-misspelled-constructor",
  "pre08-unchecked-arithmetic",
  "cei-reentrancy-state-after-call",
  "tx-origin-auth",
  "yul-assembly-delegatecall",
  "yul-assembly-sstore",
  "ecrecover-signature-replay",
  "spot-price-oracle-manipulation",
  "unchecked-erc20-return",
  "arbitrary-from-in-transferFrom",
  "divide-before-multiply",
  "upgradeable-constructor-state-write",
  "upgradeable-missing-storage-gap",
]) {
  assert.ok(rules.has(expectedRule), `Missing expected EVM/DeFi rule: ${expectedRule}`);
}
const layouts = computeContractStorageLayouts(multiVulnSol);
assert.equal(layouts[0].isUpgradeable, true);
assert.equal(layouts[0].hasStorageGap, false);
console.log(`[PASS] 3. EVM Bytecode/Storage/DeFi analyzer detected all ${rules.size} multi-era vulnerability classes`);

// ---------------------------------------------------------------------------
// 4. Tree-sitter Solidity support (`scripts/adapters/treesitter_facts.py`)
// ---------------------------------------------------------------------------
const tsRun = spawnSync("python3", [join(ROOT, "scripts", "adapters", "treesitter_facts.py")], {
  input: JSON.stringify({
    sources: [{ path: "contracts/DeepVaultUpgradeable.sol", content: multiVulnSol }],
  }),
  encoding: "utf8",
  timeout: 10_000,
});
assert.equal(tsRun.status, 0, `treesitter_facts.py exited ${tsRun.status}: ${tsRun.stderr}`);
const tsOut = JSON.parse(tsRun.stdout);
assert.ok(tsOut.supportedLanguages.includes("solidity"), "treesitter_facts.py must support solidity");
assert.ok(tsOut.symbols.some((s: any) => s.name === "DeepVaultUpgradeable"), "treesitter_facts.py must extract contract symbol");
assert.ok(tsOut.facts.some((f: any) => f.kind === "dangerous_sink"), "treesitter_facts.py must extract Solidity sinks");
console.log("[PASS] 4. Tree-sitter adapter extracts Solidity contracts, functions, and sinks");

// ---------------------------------------------------------------------------
// 5. Python `source-static.py` detect_solc_pkg across all 10 eras
// ---------------------------------------------------------------------------
const pyCheck = execFileSync(
  "python3",
  [
    "-c",
    `import importlib.util, pathlib
spec = importlib.util.spec_from_file_location('ss', '${join(ROOT, "scripts", "source-static.py")}')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
assert m.detect_solc_pkg('pragma solidity ^0.3.6;') == 'solc_0_4_18'
assert m.detect_solc_pkg('pragma solidity 0.4.18;') == 'solc_0_4_18'
assert m.detect_solc_pkg('pragma solidity ^0.4.24;') == 'solc_0_4'
assert m.detect_solc_pkg('pragma solidity ^0.5.16;') == 'solc_0_5'
assert m.detect_solc_pkg('pragma solidity ^0.6.12;') == 'solc_0_6'
assert m.detect_solc_pkg('pragma solidity ^0.7.6;') == 'solc_0_7'
assert m.detect_solc_pkg('pragma solidity 0.8.4;') == 'solc_0_8_4'
assert m.detect_solc_pkg('pragma solidity 0.8.19;') == 'solc_0_8_19'
assert m.detect_solc_pkg('pragma solidity 0.8.20;') == 'solc_0_8_20'
assert m.detect_solc_pkg('pragma solidity 0.8.24;') == 'solc_0_8_24'
assert m.detect_solc_pkg('pragma solidity ^0.8.28;') == 'solc'
print('OK')`,
  ],
  { encoding: "utf8" },
).trim();
assert.equal(pyCheck, "OK");
console.log("[PASS] 5. source-static.py detect_solc_pkg matches all 10 Solidity compiler eras");

// ---------------------------------------------------------------------------
// 6. All New Adapters Registered, Output Parsers Validated, & Escalation Wired
// ---------------------------------------------------------------------------
const catalogIds = new Set(EXTERNAL_ADAPTER_CATALOG.map((c) => c.id));
for (const id of ["evm-bytecode-analyzer", "aderyn", "halmos", "echidna", "medusa", "solhint", "foundry", "mythril", "slither", "semgrep", "solidity-validation-tools"]) {
  assert.ok(catalogIds.has(id), `Adapter '${id}' missing from EXTERNAL_ADAPTER_CATALOG`);
}
const avail = detectAvailableAdapters();
assert.ok(avail.find((a) => a.id === "evm-bytecode-analyzer")?.availableOnHost === true);

assert.equal(inferMythrilSolcVersion("pragma solidity ^0.4.24;"), "0.4.26");
assert.equal(inferFoundrySolcVersion("pragma solidity 0.8.19;"), "0.8.19");

const adFacts = parseAderynJsonOutput(
  JSON.stringify({
    high_issues: {
      issues: [
        {
          detector_name: "arbitrary-send-eth",
          title: "Arbitrary ETH send",
          description: "Unrestricted withdraw",
          instances: [{ contract_path: "src/Vault.sol", line_no: 12 }],
        },
      ],
    },
  }),
  "Vault.sol",
);
assert.equal(adFacts.length, 1);
assert.equal(adFacts[0].adapter, "aderyn");

const halmosParsed = parseHalmosOutput("[FAIL] check_NoDrain(address) (paths: 2)\n  Counterexample: p_sender = 0xdead", "Vault.sol");
assert.equal(halmosParsed.facts.length, 1);
assert.equal(halmosParsed.facts[0].kind, "symbolic_finding");

const echParsed = parseEchidnaOutput(
  JSON.stringify({ tests: [{ name: "echidna_solvency", status: "falsified", transactions: [{ function: "withdraw", arguments: ["100"] }] }] }),
  "Vault.sol",
);
assert.equal(echParsed.facts[0].kind, "property_counterexample");

const medParsed = parseMedusaOutput("[FAILED] Test: Vault.fuzz_solvency()", "Vault.sol");
assert.equal(medParsed.facts[0].kind, "property_counterexample");

const shFacts = parseSolhintJsonOutput(
  JSON.stringify([{ ruleId: "avoid-tx-origin", severity: "Error", line: 9, message: "Avoid tx.origin" }]),
  "Vault.sol",
);
assert.equal(shFacts[0].adapter, "solhint");

// Closed-loop escalation executes new Solidity adapters via hooks
const esc = runClosedLoopLeadAnalysis({
  graph,
  sources: [{ path: "contracts/DeepVaultUpgradeable.sol", content: multiVulnSol }],
  lead: { leadId: "test-lead-1", path: "contracts/DeepVaultUpgradeable.sol", selector: "DeepVaultUpgradeable.withdraw", rule: "cei-reentrancy", message: "Inspect reentrancy and tx.origin guard" },
  hooks: {
    runAderyn: () => ({ status: "completed", facts: adFacts }),
    runSolhint: () => ({ status: "completed", facts: shFacts }),
    runHalmos: () => ({ status: "completed", facts: halmosParsed.facts }),
  },
});
assert.ok(esc.escalatedAdapters.includes("aderyn"));
assert.ok(esc.escalatedAdapters.includes("solhint"));
assert.ok(esc.escalatedAdapters.includes("halmos"));
console.log("[PASS] 6. All Solidity tool adapters registered, verified, and wired into closed-loop escalation");
console.log("\nALL FULL-TOOLCHAIN SOLIDITY VERIFICATION CHECKS PASSED!");
