import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { soliditySequenceSchema } from "../packages/security-solver/src/solidity-sequence";
import { normalizeSolidityPreparationPaths } from "../packages/security-solver/src/source-reproduction";
import {
  controllerGroundedSolidityOptions,
  prioritizeSolidityStagedPlans,
  runLocalAudit,
  sanitizeOllamaFormatSchema,
  solidityProbeBasePriority,
} from "../packages/security-solver/src/local-ollama-runner";
import { decodeAuditAction } from "../packages/security-solver/src/local-audit-protocol";
import { runEvidenceOnlyReview } from "../packages/security-solver/src/evidence-only-review";
import { rankSolidityStaticTargets } from "../packages/security-solver/src/local-static-leads";
import { constructSolidityExperiments, accountingTransitionPatterns } from "../packages/security-solver/src/controller-solidity-experiment-planner";

import {reconcileHuntReason,type HuntCoverageLedger} from '../packages/security-solver/src/local-program-flow';

const sha = (s: string) => createHash("sha256").update(s).digest("hex");

// Real-world regression: dynamic Solidity accounting regexes must compile and
// match real push/pop and struct field updates, including escaped identifiers.
{
  const patterns = accountingTransitionPatterns("deposits", "amount");
  assert.ok(patterns.push.test("deposits.push(value)"));
  assert.ok(patterns.pop.test("deposits.pop()"));
  assert.ok(patterns.fieldDecrement.test("deposits[0].amount -= 400"));
  assert.equal(patterns.push.test("depositsXpush(value)"), false);
  assert.equal(patterns.pop.test("other.pop()"), false);
  const escaped = accountingTransitionPatterns("deposits$", "amount+fee");
  assert.ok(escaped.push.test("deposits$.push(value)"));
  assert.ok(escaped.fieldDecrement.test("deposits$[0].amount+fee -= 1"));
}
// #227 field evidence: 31 guarded negatives, 13 observation-only, 12
// incomplete/failed; 56 selected, no observed positive. A model's reversed
// word-order blanket-negative claim must not change any ledger disposition.
{
 const ledger:HuntCoverageLedger={
   sourceIndexed:91,sourceRead:91,leadsSelected:6,leadsAssessedByModel:0,
   leadsDeferred:0,leadsBlocked:0,experimentsSelected:56,experimentsExecuted:44,
   supportedNegative:31,observationOnly:13,fixtureFailed:12,unsupported:0,
   positiveObserved:0,verifiedFindings:0,unresolved:0,
   sourceCoverage:'complete',analysisCoverage:'partial',experimentCoverage:'partial'
 };
 const actual='The controller has observed behavior_not_observed status for all candidate functions.';
 const checked=reconcileHuntReason(actual,ledger);
 assert.deepEqual(checked.contradictions,['blanket_negative_contradicts_partial_experiment_ledger']);
 assert.match(checked.reason,/31 source-supported negative experiments/);
 assert.match(checked.reason,/13 observation-only/);
 assert.match(checked.reason,/12 failed\/incomplete fixtures/);
 assert.match(checked.reason,/Model analysis partial/i);
 assert.doesNotMatch(checked.reason,/negative status for all candidate functions/i);
 assert.equal(reconcileHuntReason('31 supported negatives and 25 unresolved or inconclusive executions.',ledger).contradictions.length,0);
}


// 1. Validate soliditySequenceSchema eth_balance and deploymentId extensions
{
  const valid = soliditySequenceSchema.safeParse({
    constructorArgs: [],
    preparation: {
      deployments: [{ id: "token", file: "contracts/mocks/ERC20Mock.sol", contract: "ERC20Mock", constructorArgs: [] }],
      operations: [],
      checks: [],
    },
    steps: [
      { operation: "eth_balance", account: "$contract" },
      { operation: "send", deploymentId: "token", function: "mint(address,uint256)", args: ["$contract", "1000"], sender: 0 },
      { operation: "observe", deploymentId: "token", function: "balanceOf(address)", args: ["$contract"], sender: 0 },
      { operation: "send", function: "rescue(address,address,uint256)", args: ["$deployment:token", "$account1", "1000"], sender: 1 },
      { operation: "eth_balance", account: "$account1" },
    ],
  });
  assert.ok(valid.success, "Valid eth_balance + deploymentId sequence should parse");
  const requiredSetup = soliditySequenceSchema.safeParse({
    constructorArgs: [],steps:[
      {operation:"send",function:"initialize()",args:[],sender:0,requiredSetup:true},
      {operation:"observe",function:"owner()",args:[]}
    ]
  });
  assert.ok(requiredSetup.success, "A required successful initializer must be accepted");
  const contradictorySetup = soliditySequenceSchema.safeParse({
    constructorArgs: [],steps:[
      {operation:"send",function:"initialize()",args:[],sender:0,requiredSetup:true,expectRevert:true},
      {operation:"observe",function:"owner()",args:[]}
    ]
  });
  assert.ok(!contradictorySetup.success, "Setup cannot require both success and revert");

  const invalidRef = soliditySequenceSchema.safeParse({
    constructorArgs: [],
    steps: [
      { operation: "send", function: "rescue(address)", args: ["$deployment:missing"], sender: 1 },
    ],
  });
  assert.ok(!invalidRef.success, "Undeclared $deployment: reference must be rejected");
}

// Regression: workspace source-1/... paths must become /repo-relative sources
// without making any neighboring repository or host path accessible.
{
  const tmp=await mkdtemp(join(tmpdir(),"lotus-fixture-path-"));
  try {
    const workspace=join(tmp,"workspace");
    const repository=join(workspace,"source-1");
    await mkdir(join(repository,"contracts"),{recursive:true});
    await writeFile(join(repository,"contracts","MockToken.sol"),"contract MockToken {}");
    await mkdir(join(workspace,"source-2"),{recursive:true});
    await writeFile(join(workspace,"source-2","Secret.sol"),"contract Secret {}");
    const sequence=soliditySequenceSchema.parse({
      constructorArgs:[],
      preparation:{deployments:[{
        id:"token",file:"source-1/contracts/MockToken.sol",
        contract:"MockToken",constructorArgs:[]
      }],operations:[],checks:[]},
      steps:[{operation:"send",function:"deposit()",args:[]},
        {operation:"observe",function:"owner()",args:[]}]
    });
    const normalized=await normalizeSolidityPreparationPaths(workspace,repository,sequence);
    assert.equal(normalized.preparation?.deployments[0].file,"contracts/MockToken.sol");
    assert.equal(sequence.preparation?.deployments[0].file,"source-1/contracts/MockToken.sol",
      "Preflight must not mutate the controller's original evidence");
    await assert.rejects(normalizeSolidityPreparationPaths(workspace,repository,{
      ...sequence,preparation:{...sequence.preparation!,
        deployments:[{...sequence.preparation!.deployments[0],file:"source-2/Secret.sol"}]}
    }),/outside selected Solidity repository/);
  } finally {await rm(tmp,{recursive:true,force:true});}
}

// 2. Test DeFi planner patterns & null commit compatibility
{
  const reinitSource = `pragma solidity 0.8.4;
contract VaultInit {
  address public owner;
  address public treasury;
  uint256 public fee;
  function initialize(address _owner, address _treasury, uint256 _fee) external {
    owner = _owner; treasury = _treasury; fee = _fee;
  }
}`;
  const mockSource = `pragma solidity 0.8.4;
contract ERC20Mock {
  mapping(address => uint256) public balanceOf;
  uint256 public totalSupply;
  function mint(address to, uint256 amt) public {
    totalSupply += amt; balanceOf[to] += amt;
  }
}`;
  const minterSource = `pragma solidity 0.8.4;
contract RealMinter {
  mapping(address => uint256) public balanceOf;
  uint256 public totalSupply;
  function mint(address to, uint256 amt) external {
    totalSupply += amt; balanceOf[to] += amt;
  }
  function deposit(uint256 amt) external {
    balanceOf[msg.sender] += amt;
  }
}`;
  const snap = [
    { path: "source-1/contracts/VaultInit.sol", content: reinitSource, sha256: sha(reinitSource) },
    { path: "source-1/contracts/mocks/ERC20Mock.sol", content: mockSource, sha256: sha(mockSource) },
    { path: "source-1/contracts/RealMinter.sol", content: minterSource, sha256: sha(minterSource) },
  ];
  const initOpts = controllerGroundedSolidityOptions(
    "source-1/contracts/VaultInit.sol",
    reinitSource,
    [
      { selector: "VaultInit.owner", operation: "call", inputs: [] },
      { selector: "VaultInit.initialize", operation: "send", inputs: ["address", "address", "uint256"] },
    ],
    snap,
    "a".repeat(40),
  );
  assert.ok(initOpts.some(o => o.selector === "VaultInit.initialize"), "Multi-arg initialize probe should be planned");
  assert.equal(
    controllerGroundedSolidityOptions("source-1/contracts/VaultInit.sol", reinitSource, [
      { selector: "VaultInit.owner", operation: "call", inputs: [] },
      { selector: "VaultInit.initialize", operation: "send", inputs: ["address", "address", "uint256"] },
    ], snap, null).length,
    0,
    "Null commit must disable new scenario construction"
  );

  const mockOpts = controllerGroundedSolidityOptions(
    "source-1/contracts/mocks/ERC20Mock.sol",
    mockSource,
    [{ selector: "ERC20Mock.mint", operation: "send", inputs: ["address", "uint256"] }],
    snap,
    "a".repeat(40),
  );
  assert.equal(mockOpts.length, 0, "Mock file unguarded minting must never be queued");

  const minterOpts = controllerGroundedSolidityOptions(
    "source-1/contracts/RealMinter.sol",
    minterSource,
    [
      { selector: "RealMinter.balanceOf", operation: "call", inputs: ["address"] },
      { selector: "RealMinter.totalSupply", operation: "call", inputs: [] },
      { selector: "RealMinter.mint", operation: "send", inputs: ["address", "uint256"] },
      { selector: "RealMinter.deposit", operation: "send", inputs: ["uint256"] },
    ],
    snap,
    "a".repeat(40),
  );
  assert.ok(minterOpts.some(o => o.selector === "RealMinter.mint"), "Non-mock unguarded mint must be queued");
  assert.ok(minterOpts.some(o => o.selector === "RealMinter.deposit"), "Core DeFi deposit entrypoint must be queued");
  const selectedDeposit = minterOpts.find(o => o.selector === "RealMinter.deposit")!;
  assert.match(selectedDeposit.probe.hypothesis, /Unauthorized caller/,
    "A source-backed unauthorized-mint hypothesis must outrank an exploratory fallback");

  // A plain entrypoint with no grounded security assertion must remain exploratory.
  const plainSource = `pragma solidity 0.8.4;
contract PlainVault {
  function deposit(uint256 amount) external {}
}`;
  const plainPath = "source-1/contracts/PlainVault.sol";
  const plainOpts = controllerGroundedSolidityOptions(
    plainPath,
    plainSource,
    [{ selector: "PlainVault.deposit", operation: "send", inputs: ["uint256"] }],
    [{ path: plainPath, content: plainSource, sha256: sha(plainSource) }],
    "a".repeat(40),
  );
  assert.equal(plainOpts.some(o => o.selector === "PlainVault.deposit"), false,
    "A plain deposit without a source-derived security assertion must not become an executable experiment");
  const plainConstruction = constructSolidityExperiments({
    repositoryCommit: "a".repeat(40),
    targetPath: plainPath,
    targetSelector: "PlainVault.deposit",
    sources: [{ path: plainPath, content: plainSource, sha256: sha(plainSource) }],
    declarations: [{ selector: "PlainVault.deposit", operation: "send", inputs: ["uint256"] }],
  });
  assert.equal(plainConstruction.ok, false,
    "The source-backed planner must retain plain deposit as a lead instead of inventing an invariant");
  if (!plainConstruction.ok) {
    assert.equal(plainConstruction.code, "UNKNOWN_ASSERTION");
    assert.match(plainConstruction.detail, /Financial entrypoint exists/);
    assert.match(plainConstruction.detail, /no source-derived prestate/);
  }
}

// 3. Queue prioritization & Tier-4 setter cap (>16 items, max 3 Tier-4 per path)
{
  const items = [
    ...Array.from({ length: 16 }, (_, i) => ({
      id: `setter-${i}`,
      plan: { path: "source-1/contracts/Config.sol", query: `Config.set${i}`, hypothesis: `source-proven owner-gated state transition ${i}` },
    })),
    {
      id: "defi-deposit",
      plan: { path: "source-1/contracts/Vault.sol", query: "Vault.deposit", hypothesis: "core DeFi entrypoint state check" },
    },
    {
      id: "eth-extract",
      plan: { path: "source-1/contracts/Vault.sol", query: "Vault.sweep", hypothesis: "unauthorized ETH extraction guard" },
    },
  ];
  const leads = [{ path: "source-1/contracts/Vault.sol", line: 10, rule: "solidity-eth-transfer", message: "eth", severity: "WARNING" }];
  const prioritized = prioritizeSolidityStagedPlans(items, leads);
  assert.equal(prioritized.selected[0].id, "eth-extract", "Tier 1 extraction probe must be first");
  assert.equal(prioritized.selected[1].id, "defi-deposit", "Tier 2 core DeFi probe must precede setters");
  assert.equal(prioritized.droppedTier4Count, 0, "Round 3 must not discard valid low-priority experiments");
  assert.equal(prioritized.selected.length, items.length,
    "Priority must order all valid options without discarding any");
  assert.equal(new Set(prioritized.selected.map(item => item.id)).size, items.length,
    "Each valid option must be retained exactly once");
}

// 4. Protocol decodeAuditAction in ANALYZE stage
{
  const decoded = decodeAuditAction(
    JSON.stringify({
      action: "discover_experiment",
      file: "source-1/contracts/Vault.sol",
      function: "Vault.deposit",
      kind: "solidity_sequence",
      sequence: { constructorArgs: [], steps: [{ operation: "send", function: "deposit(uint256)", args: ["10"], sender: 1 }] },
    }),
    true,
    true,
  );
  assert.equal(decoded.path, "source-1/contracts/Vault.sol");
  assert.equal(decoded.query, "Vault.deposit");
  assert.equal(decoded.answer, "solidity_sequence");
  assert.throws(() => decodeAuditAction(JSON.stringify({ action: "discover_experiment", path: "", query: "", answer: "" }), true, false));
}

// 5. rankSolidityStaticTargets with limit 24
{
  const targets = rankSolidityStaticTargets([
    "source-1/contracts/mocks/Fake.sol",
    "source-1/vendor/Lib.sol",
    "source-1/contracts/DInterest.sol",
    "source-1/contracts/MPHMinter.sol",
  ], "source-1", 24);
  assert.deepEqual(targets, ["contracts/DInterest.sol", "contracts/MPHMinter.sol"]);
}

// 6. keep_alive in runEvidenceOnlyReview + End-to-End runLocalAudit ANALYZE -> EXPERIMENT -> REVIEW
{
  const tmp = await mkdtemp(join(tmpdir(), "autohack-analyze-review-"));
  const prevUrl = process.env.AUTOHACK_OLLAMA_URL;
  const prevKeepAlive = process.env.LOCAL_OLLAMA_KEEP_ALIVE;
  const seenKeepAlives: string[] = [];
  let sawAnalyzeActionPrompt = false;
  let sawMultiContractSummary = false;
  let reviewCalls = 0;

  const finalSchema = {
    type: "object",
    additionalProperties: false,
    properties: {
      findings: { type: "array", items: { type: "object" } },
      outcome: { type: "string" },
      reason: { type: "string" },
    },
    required: ["findings", "outcome", "reason"],
  };

  const server = createServer(async (req, res) => {
    let body = "";
    for await (const c of req) body += c.toString();
    const payload = JSON.parse(body);
    if (typeof payload.keep_alive === "string") seenKeepAlives.push(payload.keep_alive);
    res.setHeader("content-type", "application/json");
    const lastContent = String(payload.messages?.at(-1)?.content || "");
    const enumActions: string[] = payload.format?.properties?.action?.enum || [];

    // Evidence-only review check
    if (enumActions.length === 0 && payload.format?.properties?.verdict) {
      res.end(JSON.stringify({ message: { role: "assistant", content: JSON.stringify({ verdict: "approve", recommendation: "dont_submit" }) } }));
      return;
    }

    if (enumActions.includes("discover_experiment")) {
      sawAnalyzeActionPrompt = true;
      const fmtJson = JSON.stringify(payload.format || {});
      assert.doesNotMatch(fmtJson, /"(?:minLength|maxLength|pattern)"/, "ANALYZE format must strip GBNF-exploding constraints");
      assert.equal(payload.format?.properties?.result, undefined, "ANALYZE format must omit final result schema");
      assert.ok(Array.isArray(payload.format?.properties?.leadId?.enum) && payload.format.properties.leadId.enum.length === 1,
        "ANALYZE format must pin leadId to exact pending enum instead of 64-char regex");
      const packetText=payload.messages.map((m:any)=>String(m.content||'')).join('\n');
      const leadIdMatch=packetText.match(/"id":"([a-f0-9]{64})","path":"(source-[^"]+\.sol)","selector":"([^"]+)"/);
      assert.ok(leadIdMatch,'A model action must be scoped to a source-hashed lead packet');
      const [,leadId,leadPath,selector]=leadIdMatch;
      const method=selector.split('.').at(-1);
      res.end(JSON.stringify({
        message: {
          role: "assistant",
          content: JSON.stringify({
            action: "discover_experiment",
            leadId,
            path: leadPath,
            query: selector,
            answer: "solidity_sequence",
            hypothesis: "An unauthorized sender must be rejected by the inspected owner guard.",
            sequence: {
              constructorArgs: [],
              steps: [
                { operation: "observe", function: "owner()", args: [] },
                { operation: "send", function: method+"(uint256)", args: ["10"], sender: 1, expectRevert: true },
              ],
            },
          }),
        },
      }));
      return;
    }

    if (enumActions.length === 1 && enumActions[0] === "final") {
      reviewCalls++;
      const fmtJson = JSON.stringify(payload.format || {});
      assert.doesNotMatch(fmtJson, /"(?:minLength|maxLength|pattern)"/, "REVIEW format must strip GBNF-exploding constraints");
      assert.equal(payload.format?.properties?.leadId, undefined, "REVIEW final-only format must omit leadId");
      if (payload.messages.some((m: any) => String(m.content || "").includes("Controller multi-contract experiment summary"))) {
        sawMultiContractSummary = true;
      }
      res.end(JSON.stringify({
        message: {
          role: "assistant",
          content: JSON.stringify({
            action: "final",
            path: "",
            query: "",
            answer: "",
            result: {
              findings: [],
              outcome: "no_testable_candidate",
              reason: "All executed probes were negative or observation_only across VaultA and VaultB.",
            },
          }),
        },
      }));
      return;
    }

    res.end(JSON.stringify({
      message: {
        role: "assistant",
        content: JSON.stringify({
          action: "finalize_analysis",
          path: "",
          query: "",
          answer: "",
        }),
      },
    }));
  });

  try {
    await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr !== "string");
    process.env.AUTOHACK_OLLAMA_URL = `http://127.0.0.1:${addr.port}/api/chat`;
    process.env.LOCAL_OLLAMA_KEEP_ALIVE = "45m";

    const reviewLog = join(tmp, "review.log");
    await writeFile(reviewLog, "");
    await runEvidenceOnlyReview({
      prompt: "Review",
      schema: { type: "object", properties: { verdict: { type: "string" } }, required: ["verdict"] },
      model: "mock",
      signal: new AbortController().signal,
      logFile: reviewLog,
      numCtx: 2048,
      numPredict: 128,
      validate: () => null,
    });
    assert.equal(seenKeepAlives[0], "45m", "runEvidenceOnlyReview must respect LOCAL_OLLAMA_KEEP_ALIVE");

    const repoDir = join(tmp, "source-1");
    await mkdir(join(repoDir, "contracts"), { recursive: true });
    await writeFile(
      join(repoDir, "contracts", "VaultA.sol"),
      "pragma solidity 0.8.4;\ncontract VaultA {\n  address public owner;\n  constructor(){ owner = msg.sender; }\n  function deposit(uint256 a) external {require(msg.sender == owner, \"owner\");}\n  function withdraw(uint256 a) external {}\n  function customSwap(uint256 a) external {}\n}\n",
    );
    await writeFile(
      join(repoDir, "contracts", "VaultB.sol"),
      "pragma solidity 0.8.4;\ncontract VaultB {\n  address public owner;\n  constructor(){ owner = msg.sender; }\n  function stake(uint256 a) external {}\n}\n",
    );
    execFileSync("git", ["init", "-q", repoDir]);
    execFileSync("git", ["-C", repoDir, "config", "user.email", "ci@example.com"]);
    execFileSync("git", ["-C", repoDir, "config", "user.name", "CI"]);
    execFileSync("git", ["-C", repoDir, "add", "."]);
    execFileSync("git", ["-C", repoDir, "commit", "-q", "-m", "init"]);

    process.env.LOCAL_ANALYZE_MODEL_TURNS = "1";
    const auditLog = join(tmp, "audit.log");
    const answer = await runLocalAudit(
      "Audit DeFi contracts",
      auditLog,
      20000,
      tmp,
      "mock",
      "Offline audit",
      {
        maxTurns: 30,
        numCtx: 16384,
        numPredict: 512,
        numThreads: 4,
        productionWorkflow: true,
        controllerIndex: true,
        finalSchema,
        initialSourcePaths: ["source-1/contracts/VaultA.sol", "source-1/contracts/VaultB.sol"],
        staticLeads: [
          { path: "source-1/contracts/VaultA.sol", line: 4, rule: "solidity-eth-transfer", message: "Check", severity: "WARNING" },
        ],
        verifyPython: async (_path, fnName) =>
          JSON.stringify({
            status: "observation_only",
            behavior_observed: false,
            kind: "solidity_sequence",
            observations: { function: fnName, steps: [{ operation: "send", reverted: false, passed: true }] },
            limitation: "Observation only.",
          }),
        validateFinal: raw => {
          const parsed = JSON.parse(raw);
          return Array.isArray(parsed.findings) && parsed.findings.length === 0 ? null : "Expected findings=[]";
        },
      },
    );

    const parsedAnswer = JSON.parse(answer);
    assert.equal(parsedAnswer.findings.length, 0);
    assert.ok(sawAnalyzeActionPrompt, "Bounded ANALYZE window must invoke model with discover_experiment");
    assert.ok(reviewCalls >= 1, "REVIEW stage must invoke the final-result model");
    assert.ok(sawMultiContractSummary, "REVIEW must receive the controller evidence summary even with one executable experiment");
    const transcript = await readFile(auditLog, "utf8");
    assert.match(transcript, /\[ANALYSIS_MODEL_WINDOW_STARTED\]/);
    assert.match(transcript, /\[ANALYSIS_MODEL_EXPERIMENT_ADDED\]/);
    assert.match(transcript, /\[MODEL_ANALYZE_SCENARIO_DISPATCHED\]/);
    assert.ok(seenKeepAlives.every(k => k === "45m"));
  } finally {
    server.close();
    if (prevUrl === undefined) delete process.env.AUTOHACK_OLLAMA_URL;
    else process.env.AUTOHACK_OLLAMA_URL = prevUrl;
    if (prevKeepAlive === undefined) delete process.env.LOCAL_OLLAMA_KEEP_ALIVE;
    else process.env.LOCAL_OLLAMA_KEEP_ALIVE = prevKeepAlive;
    delete process.env.LOCAL_ANALYZE_MODEL_TURNS;
    await rm(tmp, { recursive: true, force: true });
  }
}


// 7. Regression tests for #232: GBNF schema sanitization, hypothesis priority tiers, .isContract() binding, Echidna/Dummy exclusions
{
  const sanitized = sanitizeOllamaFormatSchema({
    type: "object",
    additionalProperties: false,
    properties: {
      leadId: { type: "string", pattern: "^[a-f0-9]{64}$" },
      reason: { type: "string", minLength: 20, maxLength: 600 },
      findings: { type: "array", maxItems: 0 },
    },
    required: ["findings", "reason"],
  });
  assert.equal(sanitized.properties.leadId.pattern, undefined);
  assert.equal(sanitized.properties.reason.minLength, undefined);
  assert.equal(sanitized.properties.reason.maxLength, undefined);
  assert.equal(sanitized.properties.findings.maxItems, 0);
  assert.deepEqual(sanitized.required, ["findings", "reason"]);

  assert.equal(solidityProbeBasePriority("Unauthorized caller must not mint NFTs via NFT.mint; authorized owner may."), 100);
  assert.equal(solidityProbeBasePriority("Unauthorized caller ($account1) must not extract ETH from Vault via sweep."), 100);
  assert.equal(solidityProbeBasePriority("Unauthorized caller must not re-initialize Market.initialize once initialized; initial owner authority must remain deployer ($account0)."), 40);
  assert.equal(solidityProbeBasePriority("Non-owner must not pause MPHConverter via MPHConverter.pause; owner may."), 40);
  assert.equal(solidityProbeBasePriority("Unauthorized caller must not transfer Vault ownership via transferOwnership."), 40);
  assert.equal(solidityProbeBasePriority("Unauthorized caller must not update fee via FeeModel.setFee; authorized owner may."), 10);

  const ranked = rankSolidityStaticTargets([
    "source-1/contracts/EchidnaDepositWithdrawTest.sol",
    "source-1/contracts/rewards/DummyMPHMinter.sol",
    "source-1/contracts/echidna/Harness.sol",
    "source-1/contracts/VaultTests.sol",
    "source-1/contracts/DInterest.sol",
  ], "source-1");
  assert.deepEqual(ranked, ["contracts/DInterest.sol"], "Echidna, Dummy, and *Test(s) Solidity files must be excluded");

  const marketSource = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.4;
library AddressUpgradeable { function isContract(address account) internal view returns (bool) { return account.code.length > 0; } }
abstract contract OwnableUpgradeable {
  address private _owner;
  modifier onlyOwner() { require(msg.sender == _owner, "owner"); _; }
  function __Ownable_init() internal { _owner = msg.sender; }
  function owner() public view returns (address) { return _owner; }
}
contract MarketWithContractGuards is OwnableUpgradeable {
  using AddressUpgradeable for address;
  address public cToken;
  address public rewards;
  address public stablecoin;
  bool private initialized;
  modifier initializer() { require(!initialized, "init"); initialized = true; _; }
  function initialize(address _cToken, address _rewards, address _stablecoin) external initializer {
    __Ownable_init();
    require(_cToken.isContract() && _stablecoin.isContract() && _rewards != address(0), "invalid");
    cToken = _cToken;
    rewards = _rewards;
    stablecoin = _stablecoin;
  }
  function setRewards(address _rewards) external onlyOwner {
    require(_rewards != address(0), "zero");
    rewards = _rewards;
  }
}
`;
  const marketPlan = constructSolidityExperiments({
    repositoryCommit: "0123456789abcdef0123456789abcdef01234567",
    targetPath: "source-1/contracts/MarketWithContractGuards.sol",
    targetSelector: "MarketWithContractGuards.setRewards",
    sources: [{ path: "source-1/contracts/MarketWithContractGuards.sol", content: marketSource, sha256: sha(marketSource) }],
    declarations: [
      { selector: "MarketWithContractGuards.initialize", operation: "send", inputs: ["address", "address", "address"] },
      { selector: "MarketWithContractGuards.setRewards", operation: "send", inputs: ["address"] },
      { selector: "MarketWithContractGuards.owner", operation: "call", inputs: [] },
      { selector: "MarketWithContractGuards.rewards", operation: "call", inputs: [] },
    ],
  });
  assert.equal(marketPlan.ok, true, "MarketWithContractGuards plan must succeed");
  if (marketPlan.ok) {
    const initStep = marketPlan.experiments[0].sequence.steps.find(step => step.operation === "send" && step.function.startsWith("initialize("));
    assert.ok(initStep, "Plan must include initialize setup step");
    assert.deepEqual(initStep.args, ["$contract", "$account2", "$contract"], ".isContract() initialize params must resolve to $contract");
  }
}

// 8. Regression tests: ANALYZE required schema binding, non-evictable rejection feedback, per-lead retry cap, and long hypothesis cap
{
  // Over-600-char ANALYZE hypothesis is safely truncated instead of throwing invalid_json_action
  const longHyp = "H".repeat(750);
  const decodedLong = decodeAuditAction(
    JSON.stringify({
      action: "assess_lead",
      leadId: "a".repeat(64),
      path: "source-1/contracts/VaultA.sol",
      query: "VaultA.deposit",
      hypothesis: longHyp,
      answer: "Detailed source-backed assessment of VaultA.deposit caller permissions.",
    }),
    true,
    true,
  );
  assert.equal(decodedLong.hypothesis?.length, 600, "ANALYZE hypothesis >600 chars must be safely capped");

  const tmp = await mkdtemp(join(tmpdir(), "autohack-analyze-loop-fix-"));
  const prevUrl = process.env.AUTOHACK_OLLAMA_URL;
  const seenAnalyzePrompts: string[] = [];
  const seenLeadIds: string[] = [];
  let sawRequiredFields = false;
  let lead1Attempts = 0;
  let lead2Assessed = false;
  const finalSchema = {
    type: "object",
    additionalProperties: false,
    properties: {
      findings: { type: "array", items: { type: "object" } },
      outcome: { type: "string" },
      reason: { type: "string" },
    },
    required: ["findings", "outcome", "reason"],
  };
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const c of req) body += c.toString();
    const payload = JSON.parse(body);
    res.setHeader("content-type", "application/json");
    const enumActions: string[] = payload.format?.properties?.action?.enum || [];
    const lastContent = String(payload.messages?.at(-1)?.content || "");
    if (enumActions.includes("assess_lead")) {
      const reqFields: string[] = payload.format?.required || [];
      if (reqFields.includes("leadId") && reqFields.includes("hypothesis") &&
          Array.isArray(payload.format?.properties?.path?.enum) &&
          Array.isArray(payload.format?.properties?.query?.enum)) {
        sawRequiredFields = true;
      }
      seenAnalyzePrompts.push(lastContent);
      const leadId = payload.format?.properties?.leadId?.enum?.[0] || "";
      const leadPath = payload.format?.properties?.path?.enum?.[0] || "";
      const selector = payload.format?.properties?.query?.enum?.[0] || "";
      seenLeadIds.push(leadId);
      if (!seenLeadIds.length || leadId === seenLeadIds[0]) {
        lead1Attempts++;
        // Simulate stubborn model omitting hypothesis on lead #1 -> must trigger feedback banner and cap at 3 attempts
        res.end(JSON.stringify({
          message: {
            role: "assistant",
            content: JSON.stringify({
              action: "assess_lead",
              leadId,
              path: leadPath,
              query: selector,
              hypothesis: "",
              answer: "Attempting to assess without a falsifiable hypothesis string.",
            }),
          },
        }));
        return;
      }
      lead2Assessed = true;
      res.end(JSON.stringify({
        message: {
          role: "assistant",
          content: JSON.stringify({
            action: "defer_lead",
            leadId,
            path: leadPath,
            query: selector,
            hypothesis: "none",
            answer: "No unguarded state transition observed in the inspected function body.",
          }),
        },
      }));
      return;
    }
    if (enumActions.length === 1 && enumActions[0] === "finalize_analysis") {
      res.end(JSON.stringify({
        message: { role: "assistant", content: JSON.stringify({ action: "finalize_analysis", path: "", query: "", answer: "" }) },
      }));
      return;
    }
    res.end(JSON.stringify({
      message: {
        role: "assistant",
        content: JSON.stringify({
          action: "final",
          path: "",
          query: "",
          answer: "",
          result: { findings: [], outcome: "no_testable_candidate", reason: "No verified vulnerability." },
        }),
      },
    }));
  });
  try {
    await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr !== "string");
    process.env.AUTOHACK_OLLAMA_URL = `http://127.0.0.1:${addr.port}/api/chat`;
    const repoDir = join(tmp, "source-1");
    await mkdir(join(repoDir, "contracts"), { recursive: true });
    await writeFile(
      join(repoDir, "contracts", "Alpha.sol"),
      "pragma solidity 0.8.4;\ncontract Alpha {\n  uint256 public v;\n  function ping(uint256 a) external { v = a; }\n}\n",
    );
    await writeFile(
      join(repoDir, "contracts", "Beta.sol"),
      "pragma solidity 0.8.4;\ncontract Beta {\n  uint256 public w;\n  function pong(uint256 b) external { w = b; }\n}\n",
    );
    execFileSync("git", ["init", "-q", repoDir]);
    execFileSync("git", ["-C", repoDir, "config", "user.email", "ci@example.com"]);
    execFileSync("git", ["-C", repoDir, "config", "user.name", "CI"]);
    execFileSync("git", ["-C", repoDir, "add", "."]);
    execFileSync("git", ["-C", repoDir, "commit", "-q", "-m", "init"]);
    const auditLog = join(tmp, "audit-loop.log");
    process.env.LOCAL_ANALYZE_MODEL_TURNS = "10";
    await runLocalAudit("Audit Alpha and Beta", auditLog, 25000, tmp, "mock", "Offline audit", {
      maxTurns: 30,
      numCtx: 8192,
      numPredict: 512,
      numThreads: 4,
      productionWorkflow: true,
      controllerIndex: true,
      finalSchema,
      initialSourcePaths: ["source-1/contracts/Alpha.sol", "source-1/contracts/Beta.sol"],
      staticLeads: [
        { path: "source-1/contracts/Alpha.sol", line: 4, rule: "source-review", message: "Check Alpha.ping" },
        { path: "source-1/contracts/Beta.sol", line: 4, rule: "source-review", message: "Check Beta.pong" },
      ],
      verifyPython: async () => JSON.stringify({ status: "behavior_not_observed", behavior_observed: false }),
      validateFinal: async () => null,
    });
    const logText = await readFile(auditLog, "utf8");
    assert.equal(sawRequiredFields, true, "ANALYZE format must require leadId + hypothesis and pin path + query");
    assert.equal(lead1Attempts, 3, "Stubborn lead #1 must be capped at 3 rejected attempts");
    assert.ok(seenAnalyzePrompts[1]?.includes("PREVIOUS ATTEMPT REJECTED (1/3)"),
      "Retry turn must retain non-evictable rejection feedback inside activeAnalyzeInstruction");
    assert.equal(lead2Assessed, true, "Controller must advance to lead #2 after lead #1 exhausts retries");
    assert.ok(logText.includes("[ANALYSIS_LEAD_RETRY_EXHAUSTED]"), "Audit log must record ANALYSIS_LEAD_RETRY_EXHAUSTED");
  } finally {
    server.closeAllConnections();
    server.close();
    if (prevUrl === undefined) delete process.env.AUTOHACK_OLLAMA_URL;
    else process.env.AUTOHACK_OLLAMA_URL = prevUrl;
    delete process.env.LOCAL_ANALYZE_MODEL_TURNS;
    await rm(tmp, { recursive: true, force: true });
  }
}

// 11. Regression: multi-batch AI resume + deterministic pre-triage + structured dossier in ANALYZE prompt
{
  const finalSchema = {
    type: "object",
    properties: {
      findings: { type: "array" },
      outcome: { type: "string" },
      reason: { type: "string" },
    },
    required: ["findings", "outcome", "reason"],
  };
  const tmp = await mkdtemp(join(tmpdir(), "lotus-multibatch-dossier-"));
  const prevUrl = process.env.AUTOHACK_OLLAMA_URL;
  const prevMaxLeads = process.env.LOCAL_ANALYZE_MAX_LEADS;
  const prevMaxBatches = process.env.LOCAL_ANALYZE_MAX_BATCHES;
  const prevPreTriage = process.env.LOCAL_ANALYZE_DETERMINISTIC_PRETRIAGE;
  const prevCheckpointRoot = process.env.LOTUS_ANALYSIS_CHECKPOINT_ROOT;
  const seenDossiers: Array<Record<string, unknown>> = [];
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    const enumActions: string[] = body?.format?.properties?.action?.enum || [];
    const lastUser = [...(body.messages || [])].reverse().find((m: any) => m.role === "user")?.content || "";
    res.setHeader("content-type", "application/json");
    if (enumActions.includes("assess_lead")) {
      const m = lastUser.match(/Controller-verified identity and bounded source excerpt: (\{[\s\S]*?\})\. Reply using assess_lead/);
      assert.ok(m, "ANALYZE prompt must include controller-verified identity JSON");
      const ev = JSON.parse(m[1]);
      assert.ok(ev.dossier && typeof ev.dossier === "object", "ANALYZE prompt must include structured dossier");
      assert.ok(["financial_high", "privileged", "standard"].includes(ev.dossier.tier),
        `dossier.tier must be valid (got ${ev.dossier.tier})`);
      seenDossiers.push(ev.dossier);
      res.end(JSON.stringify({
        message: {
          role: "assistant",
          content: JSON.stringify({
            action: "defer_lead",
            leadId: ev.id,
            path: ev.path,
            query: ev.selector,
            hypothesis: "none",
            answer: "No unguarded drain path observed in this isolated synthetic contract without external pool wiring.",
          }),
        },
      }));
      return;
    }
    if (enumActions.length === 1 && enumActions[0] === "finalize_analysis") {
      res.end(JSON.stringify({
        message: { role: "assistant", content: JSON.stringify({ action: "finalize_analysis", path: "", query: "", answer: "" }) },
      }));
      return;
    }
    res.end(JSON.stringify({
      message: {
        role: "assistant",
        content: JSON.stringify({
          action: "final",
          path: "",
          query: "",
          answer: "",
          result: { findings: [], outcome: "no_testable_candidate", reason: "All batches assessed cleanly." },
        }),
      },
    }));
  });
  try {
    await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr !== "string");
    process.env.AUTOHACK_OLLAMA_URL = `http://127.0.0.1:${addr.port}/api/chat`;
    process.env.LOCAL_ANALYZE_MAX_LEADS = "1";
    process.env.LOCAL_ANALYZE_MAX_BATCHES = "4";
    process.env.LOCAL_ANALYZE_DETERMINISTIC_PRETRIAGE = "true";
    process.env.LOTUS_ANALYSIS_CHECKPOINT_ROOT = join(tmp, "checkpoints");
    const repoDir = join(tmp, "source-1");
    await mkdir(join(repoDir, "contracts"), { recursive: true });
    await writeFile(
      join(repoDir, "contracts", "Vault.sol"),
      [
        "pragma solidity 0.8.4;",
        "contract Vault {",
        "  mapping(address => uint256) public balances;",
        "  function deposit() external payable { balances[msg.sender] += msg.value; }",
        "  function withdraw(uint256 amount) external { require(balances[msg.sender] >= amount, \"low\"); balances[msg.sender] -= amount; payable(msg.sender).transfer(amount); }",
        "  function note(uint256 x) external returns (uint256) { return x + 1; }",
        "}",
      ].join("\n") + "\n",
    );
    execFileSync("git", ["init", "-q", repoDir]);
    execFileSync("git", ["-C", repoDir, "config", "user.email", "ci@example.com"]);
    execFileSync("git", ["-C", repoDir, "config", "user.name", "CI"]);
    execFileSync("git", ["-C", repoDir, "add", "."]);
    execFileSync("git", ["-C", repoDir, "commit", "-q", "-m", "init"]);
    const auditLog = join(tmp, "audit-multibatch.log");
    await runLocalAudit("Audit Vault across multiple batches", auditLog, 30000, tmp, "mock", "Offline audit", {
      maxTurns: 40,
      numCtx: 8192,
      numPredict: 512,
      numThreads: 4,
      productionWorkflow: true,
      controllerIndex: true,
      finalSchema,
      initialSourcePaths: ["source-1/contracts/Vault.sol"],
      staticLeads: [
        { path: "source-1/contracts/Vault.sol", line: 4, rule: "financial-review", message: "Check deposit" },
        { path: "source-1/contracts/Vault.sol", line: 5, rule: "financial-review", message: "Check withdraw" },
      ],
      verifyPython: async () => JSON.stringify({ status: "behavior_not_observed", behavior_observed: false }),
      validateFinal: async () => null,
    });
    const logText = await readFile(auditLog, "utf8");
    assert.ok(seenDossiers.length >= 2, `Expected at least 2 AI-assessed leads across batches, got ${seenDossiers.length}`);
    assert.ok(seenDossiers.some(d => d.tier === "financial_high"),
      "Financial deposit/withdraw leads must be classified as financial_high in dossier");
    assert.ok(seenDossiers.some(d => Array.isArray(d.siblingEntrypoints) && d.siblingEntrypoints.length > 0),
      "Dossier must include siblingEntrypoints so AI sees related contract functions");
    assert.ok(logText.includes("[ANALYSIS_MULTI_BATCH_CONTINUE]"),
      "Non-deterministic AI run must continue across multiple ANALYZE batches");
    assert.ok(logText.includes('"inventoryCoverage":"complete"'),
      "Multi-batch AI run must complete the full candidate inventory");
  } finally {
    server.closeAllConnections();
    server.close();
    if (prevUrl === undefined) delete process.env.AUTOHACK_OLLAMA_URL;
    else process.env.AUTOHACK_OLLAMA_URL = prevUrl;
    if (prevMaxLeads === undefined) delete process.env.LOCAL_ANALYZE_MAX_LEADS;
    else process.env.LOCAL_ANALYZE_MAX_LEADS = prevMaxLeads;
    if (prevMaxBatches === undefined) delete process.env.LOCAL_ANALYZE_MAX_BATCHES;
    else process.env.LOCAL_ANALYZE_MAX_BATCHES = prevMaxBatches;
    if (prevPreTriage === undefined) delete process.env.LOCAL_ANALYZE_DETERMINISTIC_PRETRIAGE;
    else process.env.LOCAL_ANALYZE_DETERMINISTIC_PRETRIAGE = prevPreTriage;
    if (prevCheckpointRoot === undefined) delete process.env.LOTUS_ANALYSIS_CHECKPOINT_ROOT;
    else process.env.LOTUS_ANALYSIS_CHECKPOINT_ROOT = prevCheckpointRoot;
    await rm(tmp, { recursive: true, force: true });
  }
}

console.log("DeFi probes, security classification, ANALYZE window & REVIEW anti-bias tests PASSED");
