import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildAnalysisCandidateQueue,
  detectAvailableAdapters,
  inspectSoliditySourceWithValidationTools,
  instrumentSolidityWithScribble,
  isSolidityValidationToolsAvailable,
  resolveOverloadedSelectorsForSource,
} from "../packages/security-solver/src/deterministic";
import { SoliditySourceIndex } from "../packages/security-solver/src/solidity-source-index";

async function main() {
  const commit = "a".repeat(40);

  // 1. Adapter availability detection
  const toolsInstalled = isSolidityValidationToolsAvailable();
  assert.equal(toolsInstalled, true, "Solidity validation tools must be installed for wiring test");
  const caps = detectAvailableAdapters();
  const entry = caps.find((c) => c.id === "solidity-validation-tools");
  assert.ok(entry && entry.availableOnHost, "detectAvailableAdapters must report solidity-validation-tools available");

  // 2. Overloaded DeFi entrypoints (mirroring 88mph DInterest.deposit / receive)
  const overloadedSource = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

contract DInterest {
    uint256 public totalDeposit;
    mapping(address => uint256) public balances;

    function deposit(uint256 depositAmount, uint64 maturationTimestamp) external {
        require(depositAmount > 0 && maturationTimestamp > 0, "bad");
        totalDeposit += depositAmount;
        balances[msg.sender] += depositAmount;
    }

    function deposit(uint256 depositAmount, uint64 maturationTimestamp, uint256 minimumInterestAmount) external {
        require(depositAmount > 0 && maturationTimestamp > 0 && minimumInterestAmount >= 0, "bad");
        totalDeposit += depositAmount;
        balances[msg.sender] += depositAmount;
    }

    receive() external payable {}
}
`;

  const tempDir = mkdtempSync(join(tmpdir(), "lotus-sol-wiring-"));
  try {
    const solPath = join(tempDir, "DInterest.sol");
    writeFileSync(solPath, overloadedSource, "utf8");

    const index = new SoliditySourceIndex(tempDir);
    const menu = await index.probeMenu(solPath, 64);

    // Resolve overloaded selectors via compiler-backed validation tools (solc-typed-ast + solidity-ast)
    const resolved = resolveOverloadedSelectorsForSource({
      filePath: "contracts/DInterest.sol",
      sourceContent: overloadedSource,
      selectors: ["DInterest.deposit", "DInterest.receive"],
      menu,
    });
    assert.equal(resolved.available, true);
    assert.equal(resolved.compiled, true);
    assert.equal(resolved.overloadsDisambiguated, 1);
    assert.equal(resolved.compilerDisambiguated, 2);
    assert.deepEqual(resolved.expandedSelectors, [
      "DInterest.deposit(uint256,uint64)",
      "DInterest.deposit(uint256,uint64,uint256)",
      "DInterest.receive",
    ]);

    // Verify candidate queue admits BOTH overloads and receive() with ZERO blockers
    const queue = buildAnalysisCandidateQueue({
      items: [
        {
          path: "contracts/DInterest.sol",
          sourceCommit: commit,
          sourceContent: overloadedSource,
          unqueuedSelectors: resolved.expandedSelectors,
        },
      ],
      maxAdmitted: 10,
      maxPerFile: 10,
    });
    assert.equal(queue.blocked.length, 0, `Expected 0 blocked, got: ${JSON.stringify(queue.blocked)}`);
    assert.deepEqual(
      queue.inventory.map((c) => c.selector).sort(),
      [
        "DInterest.deposit(uint256,uint64)",
        "DInterest.deposit(uint256,uint64,uint256)",
        "DInterest.receive",
      ],
    );

    // Verify SoliditySourceIndex.context accepts exact ABI overload signature while still rejecting bare overload
    await assert.rejects(
      index.context(solPath, "DInterest.deposit", 0, 8000),
      /overloaded/,
    );
    const exactCtx = await index.context(solPath, "DInterest.deposit(uint256,uint64)", 0, 8000);
    assert.ok(exactCtx.excerpts.some((e) => e.text.includes("deposit(uint256 depositAmount, uint64 maturationTimestamp)")));
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }

  // 3. @openzeppelin/upgrades-core detects unsafe constructor/selfdestruct in upgradeable contract
  const unsafeUpgradeable = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

contract UnsafeVaultUpgradeable {
    address public owner;
    constructor() { owner = msg.sender; }
    function initialize(address _owner) external { owner = _owner; }
    function nuke(address payable to) external { selfdestruct(to); }
}
`;
  const inspected = inspectSoliditySourceWithValidationTools({
    filePath: "contracts/UnsafeVaultUpgradeable.sol",
    sourceContent: unsafeUpgradeable,
  });
  assert.equal(inspected.available, true);
  assert.equal(inspected.compiled, true);
  assert.ok(inspected.upgradeSafetyReports.length >= 1, "Expected upgrades-core safety report");
  assert.equal(inspected.upgradeSafetyReports[0].ok, false, "Unsafe upgradeable contract must fail upgrades-core check");
  assert.match(inspected.upgradeSafetyReports[0].explanation, /constructor|selfdestruct/i);

  // 4. eth-scribble instruments annotated Solidity property
  const scribbleSource = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.4;
contract Counter {
    /// #if_succeeds {:msg "monotonic"} y == x + 1;
    function inc(uint256 x) public pure returns (uint256 y) { return x + 1; }
}
`;
  const scribbleRes = instrumentSolidityWithScribble({ sourceContent: scribbleSource, compilerVersion: "0.8.4" });
  assert.equal(scribbleRes.available, true);
  assert.equal(scribbleRes.ok, true, scribbleRes.error);
  assert.match(scribbleRes.instrumentedSource || "", /assert\s*\(/);

  console.log("PASS: Solidity validation tools wiring (solc-typed-ast, solidity-ast, upgrades-core, eth-scribble, overloads, receive)");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
