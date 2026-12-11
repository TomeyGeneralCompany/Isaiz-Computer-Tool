import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import {
  buildAnalysisCandidateQueue,
  buildProgramFactsGraph,
  createHostFactsAdapters,
  detectAvailableAdapters,
  evaluateAnalysisLead,
  inspectSoliditySourceWithValidationTools,
  instrumentSolidityWithScribble,
  isSolidityValidationToolsAvailable,
  resolveOverloadedSelectorsForSource,
} from "../packages/security-solver/src/deterministic";
import { constructSolidityExperiments } from "../packages/security-solver/src/controller-solidity-experiment-planner";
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

  // 5. @openzeppelin/upgrades-core works when base contract is resolved dynamically via allSources
  const baseSource = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
abstract contract BaseInitializable {
    bool private _initialized;
    modifier initializer() { require(!_initialized, "init"); _initialized = true; _; }
}`;
  const childUpgradeable = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
import "./BaseInitializable.sol";
contract ChildUpgradeable is BaseInitializable {
    address public owner;
    constructor() { owner = msg.sender; }
    function initialize(address _owner) external initializer { owner = _owner; }
}`;
  const importedUpgrade = inspectSoliditySourceWithValidationTools({
    filePath: "source-1/contracts/ChildUpgradeable.sol",
    sourceContent: childUpgradeable,
    allSources: [
      { path: "source-1/contracts/ChildUpgradeable.sol", content: childUpgradeable },
      { path: "source-1/contracts/BaseInitializable.sol", content: baseSource },
    ],
  });
  assert.equal(importedUpgrade.compiled, true, importedUpgrade.error);
  assert.ok(
    importedUpgrade.upgradeSafetyReports.length >= 1,
    "Upgrades-core must inspect contracts whose bases are dynamically resolved via allSources",
  );
  assert.equal(importedUpgrade.upgradeSafetyReports[0].ok, false);

  // 6. Overloaded selector matches hypothesis engine & constructs experiments (regression for 88mph NFT.mint / burn)
  const overloadedMintSource = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;
contract OverloadedToken {
    address public owner;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }
    function mint(address to, uint256 amount) external onlyOwner {
        totalSupply += amount;
        balanceOf[to] += amount;
    }
    function mint(address to, uint256 amount, uint256 tag) external onlyOwner {
        require(tag >= 0, "tag");
        totalSupply += amount;
        balanceOf[to] += amount;
    }
    function burn(uint256 amount) external onlyOwner {
        totalSupply -= amount;
    }
}`;
  const mintSha = createHash("sha256").update(overloadedMintSource).digest("hex");
  const mintSnap = { path: "source-1/contracts/OverloadedToken.sol", content: overloadedMintSource, sha256: mintSha };
  const mintGraph = buildProgramFactsGraph({ sources: [mintSnap], staticLeads: [] }, createHostFactsAdapters());
  const mintEval = evaluateAnalysisLead(mintGraph, {
    leadId: "lead-overload-mint",
    path: mintSnap.path,
    selector: "OverloadedToken.mint(address,uint256)",
  });
  assert.ok(
    mintEval.matchedHypotheses.length >= 1,
    `Overloaded selector must match bare hypotheses, got 0 (verdict=${mintEval.verdict})`,
  );
  const mintDir = mkdtempSync(join(tmpdir(), "lotus-overload-mint-"));
  try {
    const mintFile = join(mintDir, "OverloadedToken.sol");
    writeFileSync(mintFile, overloadedMintSource, "utf8");
    const mintMenu = await new SoliditySourceIndex(mintDir).probeMenu(mintFile, 64);
    const builtMint = constructSolidityExperiments({
      repositoryCommit: commit,
      targetPath: mintSnap.path,
      targetSelector: "OverloadedToken.mint(address,uint256)",
      sources: [mintSnap],
      declarations: mintMenu,
      staticLeads: [],
      hypotheses: mintEval.matchedHypotheses,
    });
    assert.equal(builtMint.ok, true, builtMint.ok ? "" : `Expected mint overload experiment, got ${builtMint.code}: ${builtMint.detail}`);
    assert.ok(builtMint.ok && builtMint.experiments.length >= 1);

    const burnEval = evaluateAnalysisLead(mintGraph, {
      leadId: "lead-burn",
      path: mintSnap.path,
      selector: "OverloadedToken.burn",
    });
    assert.ok(burnEval.matchedHypotheses.length >= 1, "burn must match minting hypothesis");
    const builtBurn = constructSolidityExperiments({
      repositoryCommit: commit,
      targetPath: mintSnap.path,
      targetSelector: "OverloadedToken.burn",
      sources: [mintSnap],
      declarations: mintMenu,
      staticLeads: [],
      hypotheses: burnEval.matchedHypotheses,
    });
    assert.equal(builtBurn.ok, true, builtBurn.ok ? "" : `Expected burn experiment, got ${builtBurn.code}: ${builtBurn.detail}`);
  } finally {
    rmSync(mintDir, { recursive: true, force: true });
  }

  console.log("PASS: Solidity validation tools wiring (solc-typed-ast, solidity-ast, upgrades-core, eth-scribble, overloads, receive, hypotheses)");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
