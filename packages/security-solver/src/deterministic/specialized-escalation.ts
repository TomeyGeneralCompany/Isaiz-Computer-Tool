/**
 * Closed-Loop Specialized Analytical Escalation Engine.
 *
 * Connects LOTUS's deterministic driver to specialized analytical adapters
 * (Z3, Joern, Mythril, Foundry, isolated fast-check via bubblewrap) inside a
 * single closed investigation loop:
 *
 *   1. Evaluate active lead on existing ProgramFactsGraph -> initialDecision
 *   2. Identify whether specialized analyzers can refine, prove, or refute the lead
 *   3. Invoke bounded specialized analyzers (cached by lead + file + sha256)
 *   4. Merge returned ProgramFacts and ProgramEdges into ProgramFactsGraph
 *   5. Re-evaluate the lead -> finalDecision (may flip assess_lead <-> defer_lead)
 */
import type { SourceSnapshot, PreparedSecurityExperiment } from "../controller-solidity-experiment-planner";
import type {
  FactLanguage,
  ProgramEdge,
  ProgramFact,
  ProgramFactsGraph,
} from "./program-facts";
import {
  evaluateAnalysisLead,
  type LeadAnalysisDecision,
  type LeadAnalysisInput,
} from "./hypothesis-engine";
import {
  checkGuardFeasibilityFact,
  isZ3Available,
} from "./adapters/z3-adapter";
import {
  isJoernAvailable,
  runJoernCpgAnalysis,
} from "./adapters/joern-adapter";
import {
  isMythrilAvailable,
  runMythrilSymbolicAnalysis,
} from "./adapters/mythril-adapter";
import {
  isFoundryAvailable,
  runFoundrySolidityTest,
  buildMultiContractFoundryHarness,
} from "./adapters/foundry-adapter";
import {
  isAderynAvailable,
  runAderynSolidityAnalysis,
} from "./adapters/aderyn-adapter";
import {
  isHalmosAvailable,
  runHalmosSymbolicTest,
} from "./adapters/halmos-adapter";
import {
  isEchidnaAvailable,
  isMedusaAvailable,
  runEchidnaFuzz,
  runMedusaFuzz,
} from "./adapters/echidna-medusa-adapter";
import {
  isSolhintAvailable,
  runSolhintSecurityLint,
} from "./adapters/solhint-adapter";
import {
  isSolidityValidationToolsAvailable,
  inspectSoliditySourceWithValidationTools,
  instrumentSolidityWithScribble,
} from "./adapters/solidity-validation-adapter";
import {
  isBanditAvailable,
  isRuffAvailable,
  runBanditPythonAnalysis,
  runRuffPythonSecurityAnalysis,
} from "./adapters/bandit-adapter";
import {
  isEslintAvailable,
  runEslintSecurityAnalysis,
} from "./adapters/eslint-security-adapter";
import {
  isPmdAvailable,
  isSpotBugsAvailable,
  runPmdJavaAnalysis,
  runSpotBugsJavaAnalysis,
} from "./adapters/java-sast-adapter";
import {
  isGosecAvailable,
  isOsvScannerAvailable,
  runGosecGoAnalysis,
  runOsvScannerAnalysis,
} from "./adapters/polyglot-sast-adapter";
import {
  isVyperAvailable,
  isGoAvailable,
  isCargoAvailable,
  isCSanitizerAvailable,
  compileVyperContract,
  runGoTestVerification,
  runRustTestVerification,
  runCCppSanitizerVerification,
} from "./adapters/polyglot-verifier-adapter";
import {
  isIsolatedJsSandboxAvailable,
  runFastCheckJsProbe,
  type FastCheckSecurityProperty,
  type IsolatedJsBatchEvaluator,
} from "./adapters/fastcheck-adapter";

export type EscalationAdapterName =
  | "z3"
  | "joern"
  | "mythril"
  | "foundry"
  | "aderyn"
  | "halmos"
  | "echidna"
  | "medusa"
  | "solhint"
  | "solidity-validation-tools"
  | "scribble"
  | "fast-check"
  | "bandit"
  | "ruff"
  | "eslint-security"
  | "pmd"
  | "spotbugs"
  | "gosec"
  | "osv-scanner"
  | "vyper-verifier"
  | "go-test"
  | "cargo-test"
  | "c-sanitizer";

export interface EscalationStepRecord {
  adapter: EscalationAdapterName;
  attempted: boolean;
  reason: string;
  status: "executed" | "unavailable" | "skipped" | "error";
  factsAdded: number;
  edgesAdded: number;
  elapsedMs: number;
  detail?: string;
}

export interface EscalationCacheEntry {
  facts: ProgramFact[];
  edges: ProgramEdge[];
  steps: EscalationStepRecord[];
}

export type EscalationCache = Map<string, EscalationCacheEntry>;

// Module-level per-file caches keyed by `${path}|${sha256}` so file-scoped
// static analyzers run once per Solidity source file instead of redundantly on
// every function lead in the same file. Bypassed when custom test hooks are passed.
const solidityValidationFileCache = new Map<string, { compiled: boolean; facts: ProgramFact[]; error?: string }>();
const aderynFileCache = new Map<string, { status: string; facts: ProgramFact[]; error?: string }>();
const solhintFileCache = new Map<string, { status: string; facts: ProgramFact[]; error?: string }>();
const mythrilFileCache = new Map<string, { status: string; facts: ProgramFact[]; error?: string }>();

export interface SpecializedEscalationHooks {
  runZ3?: (input: {
    file: string;
    line: number;
    language: FactLanguage;
    symbol?: string;
    constraints: readonly string[];
    variables?: Record<string, "int" | "uint256" | "bool">;
  }) => ProgramFact | null;
  runJoern?: (input: {
    sources: readonly SourceSnapshot[];
    lead: LeadAnalysisInput;
  }) => {
    status: "completed" | "unavailable" | "error";
    facts: ProgramFact[];
    edges: ProgramEdge[];
    error?: string;
  };
  runMythril?: (input: {
    file: string;
    contractSource: string;
    lead: LeadAnalysisInput;
  }) => {
    status: "completed" | "unavailable" | "error";
    facts: ProgramFact[];
    error?: string;
  };
  runFoundry?: (input: { file: string; contractSource: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  runAderyn?: (input: { file: string; contractSource: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  runHalmos?: (input: { file: string; contractSource: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  runSolhint?: (input: { file: string; contractSource: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  runBandit?: (input: { file: string; source: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  runRuff?: (input: { file: string; source: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  runEslint?: (input: { file: string; source: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  runPmd?: (input: { file: string; source: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  runSpotBugs?: (input: { file: string; source: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  runGosec?: (input: { file: string; source: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  runOsvScanner?: (input: { repositoryDir: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  runVyperVerifier?: (input: { file: string; source: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  runGoTest?: (input: { repositoryDir?: string; file: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  runRustTest?: (input: { repositoryDir?: string; file: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  runCSanitizer?: (input: { file: string; source: string; lead: LeadAnalysisInput; }) => { status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string; };
  isolatedJsEvaluator?: IsolatedJsBatchEvaluator;
}

export interface ClosedLoopLeadInput {
  graph: ProgramFactsGraph;
  lead: LeadAnalysisInput;
  sources: readonly SourceSnapshot[];
  cache?: EscalationCache;
  hooks?: SpecializedEscalationHooks;
  enableSpecializedEscalation?: boolean;
  maxEscalations?: number;
  repositoryDir?: string;
}

export interface ClosedLoopLeadResult {
  initialDecision: LeadAnalysisDecision;
  finalDecision: LeadAnalysisDecision;
  updatedGraph: ProgramFactsGraph;
  reconsidered: boolean;
  escalatedAdapters: EscalationAdapterName[];
  addedFacts: ProgramFact[];
  addedEdges: ProgramEdge[];
  steps: EscalationStepRecord[];
  fromCache: boolean;
}

function detectLanguageFromPath(filePath: string): FactLanguage {
  const low = filePath.toLowerCase();
  if (low.endsWith(".sol")) return "solidity";
  if (low.endsWith(".vy")) return "vyper";
  if (/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/.test(low)) return "javascript";
  if (low.endsWith(".py")) return "python";
  if (low.endsWith(".java")) return "java";
  if (low.endsWith(".go")) return "go";
  if (low.endsWith(".rs")) return "rust";
  if (/\.(?:c|h|cc|cpp|cxx|hpp|hh)$/.test(low)) return "c_cpp";
  return "unknown";
}

function shortSymbolName(selector: string): string {
  const parts = selector.split(/[.#]/).filter(Boolean);
  return parts[parts.length - 1] || selector;
}

/**
 * Extract the source slice corresponding to the target function/method so guard
 * extraction operates on the active lead rather than unrelated code.
 */
function extractTargetFunctionSlice(
  sourceCode: string,
  selector: string,
  fallbackExcerpt?: string,
): { body: string; startLine: number } {
  const name = shortSymbolName(selector).replace(/[^A-Za-z0-9_$]/g, "");
  if (name && sourceCode) {
    const lines = sourceCode.split(/\r?\n/);
    const defRe = new RegExp(
      `\\b(?:function|def|public|private|protected|internal|external|async)?\\s*${name}\\s*\\(`,
    );
    for (let i = 0; i < lines.length; i++) {
      if (defRe.test(lines[i])) {
        const windowEnd = Math.min(lines.length, i + 45);
        return {
          body: lines.slice(i, windowEnd).join("\n"),
          startLine: i + 1,
        };
      }
    }
  }
  return {
    body: fallbackExcerpt || sourceCode.slice(0, 3000),
    startLine: 1,
  };
}

const SIMPLE_COMPARISON_RE =
  /^([A-Za-z_][A-Za-z0-9_]*)\s*(<=|>=|==|!=|<|>)\s*(-?\d+|[A-Za-z_][A-Za-z0-9_]*)(?:\s*([+\-])\s*(\d+))?$/;

const RESERVED_IDENTIFIERS = new Set([
  "true",
  "false",
  "null",
  "undefined",
  "None",
  "True",
  "False",
  "this",
  "self",
  "msg",
  "tx",
  "block",
  "address",
  "require",
  "assert",
  "if",
  "return",
]);

/**
 * Extract Z3-compatible linear comparison constraints from require/assert/if
 * guards in the target function and existing constraint_guard facts.
 */
export function extractNumericGuardConstraints(
  sourceCode: string,
  selector: string,
  language: FactLanguage,
  existingFacts: readonly ProgramFact[],
  fallbackExcerpt?: string,
): {
  constraints: string[];
  variables: Record<string, "int" | "uint256" | "bool">;
  line: number;
} {
  const { body, startLine } = extractTargetFunctionSlice(sourceCode, selector, fallbackExcerpt);
  const rawExprs: string[] = [];

  // Pull expressions from existing constraint_guard facts first
  for (const f of existingFacts) {
    if (f.kind === "constraint_guard" && f.detail) {
      const m = /\(([^)]+)\)/.exec(f.detail);
      if (m) rawExprs.push(m[1]);
    }
  }

  // Pull require(...), assert(...), and if (...) conditions from target function body
  const guardPatterns = [
    /\brequire\s*\(([^,;)]+)/g,
    /\bassert\s*\(([^,;)]+)/g,
    /\bif\s*\(([^)]+)\)/g,
    /\bif\s+([^:\n]+):/g,
  ];
  for (const re of guardPatterns) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(body)) !== null) {
      if (m[1]) rawExprs.push(m[1]);
    }
  }

  const constraints: string[] = [];
  const seen = new Set<string>();
  const variables: Record<string, "int" | "uint256" | "bool"> = {};

  for (const expr of rawExprs) {
    const parts = expr.split(/&&|\band\b/i);
    for (const rawPart of parts) {
      const cleaned = rawPart.trim().replace(/^\(+|\)+$/g, "").trim();
      const match = SIMPLE_COMPARISON_RE.exec(cleaned);
      if (!match) continue;
      const lhs = match[1];
      const op = match[2];
      const rhs = match[3];
      const arithOp = match[4];
      const arithNum = match[5];
      if (RESERVED_IDENTIFIERS.has(lhs)) continue;
      if (/^[A-Za-z_]/.test(rhs) && RESERVED_IDENTIFIERS.has(rhs)) continue;

      const normalized = arithOp && arithNum
        ? `${lhs} ${op} ${rhs} ${arithOp} ${arithNum}`
        : `${lhs} ${op} ${rhs}`;
      if (seen.has(normalized)) continue;
      seen.add(normalized);
      constraints.push(normalized);

      const varType: "int" | "uint256" = language === "solidity" ? "uint256" : "int";
      variables[lhs] = varType;
      if (/^[A-Za-z_]/.test(rhs)) {
        variables[rhs] = varType;
      }
    }
  }

  return { constraints: constraints.slice(0, 12), variables, line: startLine };
}

/**
 * Immutably merge newly discovered specialized analyzer facts and edges into a
 * ProgramFactsGraph so re-evaluation sees every new symbol/file fact.
 */
export function mergeFactsIntoGraph(
  graph: ProgramFactsGraph,
  newFacts: readonly ProgramFact[],
  newEdges: readonly ProgramEdge[],
): ProgramFactsGraph {
  if (newFacts.length === 0 && newEdges.length === 0) {
    return graph;
  }

  const seenFactIds = new Set(graph.facts.map((f) => f.id));
  const mergedFacts = [...graph.facts];
  const adaptersUsed = new Set(graph.adaptersUsed);
  for (const f of newFacts) {
    if (!seenFactIds.has(f.id)) {
      seenFactIds.add(f.id);
      mergedFacts.push(f);
      adaptersUsed.add(f.adapter);
    }
  }

  const edgeKey = (e: ProgramEdge) => `${e.from}|${e.kind}|${e.to}|${e.file}|${e.line}`;
  const seenEdges = new Set(graph.edges.map(edgeKey));
  const mergedEdges = [...graph.edges];
  for (const e of newEdges) {
    const key = edgeKey(e);
    if (!seenEdges.has(key)) {
      seenEdges.add(key);
      mergedEdges.push(e);
    }
  }

  const byFile = new Map<string, { symbols: ProgramFactsGraph["symbols"]; facts: ProgramFact[] }>();
  for (const [file, entry] of graph.byFile.entries()) {
    byFile.set(file, { symbols: [...entry.symbols], facts: [...entry.facts] });
  }
  for (const f of newFacts) {
    const existing = byFile.get(f.file) || { symbols: [], facts: [] };
    if (!existing.facts.some((x) => x.id === f.id)) {
      existing.facts.push(f);
    }
    byFile.set(f.file, existing);
  }

  const bySymbol = new Map<string, ProgramFact[]>();
  for (const [sym, list] of graph.bySymbol.entries()) {
    bySymbol.set(sym, [...list]);
  }
  for (const f of newFacts) {
    if (!f.symbol) continue;
    const list = bySymbol.get(f.symbol) || [];
    if (!list.some((x) => x.id === f.id)) {
      list.push(f);
    }
    bySymbol.set(f.symbol, list);
  }

  return {
    ...graph,
    adaptersUsed: [...adaptersUsed].sort(),
    facts: mergedFacts,
    edges: mergedEdges,
    byFile,
    bySymbol,
  };
}

function chooseJsFastCheckProperty(
  facts: readonly ProgramFact[],
  sourceBody: string,
): FastCheckSecurityProperty {
  if (facts.some((f) => f.kind === "sink_html") || /innerHTML|text\/html|<[a-z]/i.test(sourceBody)) {
    return "no_raw_html_reflection";
  }
  if (facts.some((f) => f.kind === "sink_path") || /\bpath\.(?:join|resolve)\b|readFile/i.test(sourceBody)) {
    return "no_path_traversal";
  }
  if (/__proto__|constructor\.prototype|Object\.assign|merge/i.test(sourceBody)) {
    return "no_prototype_pollution";
  }
  return "no_raw_html_reflection";
}

function matchProbePragma(sourceCode: string): string {
  const m = /\bpragma\s+solidity\s+([^;]+);/i.exec(sourceCode);
  const p = m ? m[1].trim() : "";
  if (/\b0\.4\./.test(p)) return "pragma solidity >=0.4.18 <0.9.0;";
  if (/\b0\.5\./.test(p)) return "pragma solidity >=0.5.0 <0.9.0;";
  return "pragma solidity >=0.6.0 <0.9.0;";
}

function buildSynthesizedFoundryProbe(
  sourceCode: string,
  file: string,
  selector: string,
): { contractFileName: string; testContractSource: string; kind: string } | null {
  const contractMatch = /\bcontract\s+([A-Za-z_][A-Za-z0-9_]*)\b/.exec(sourceCode);
  if (!contractMatch) return null;
  const contractName = contractMatch[1];
  const fnName = shortSymbolName(selector);
  const contractFileName = file.split("/").pop() || `${contractName}.sol`;
  const pragmaLine = matchProbePragma(sourceCode);
  if (/\bconstructor\s*\(\s*[^)\s]+/.test(sourceCode)) return null;

  const setterRe = new RegExp(`\\bfunction\\s+${fnName}\\s*\\(\\s*address\\s+[A-Za-z_][A-Za-z0-9_]*\\s*\\)`);
  const roleMatch = /\baddress\s+public\s+(owner|admin|administrator|operator|manager|guardian|controller|authority|implementation)\b/.exec(sourceCode);
  if (setterRe.test(sourceCode) && roleMatch) {
    const roleGetter = roleMatch[1];
    return {
      contractFileName,
      kind: "role_access_control",
      testContractSource: `// SPDX-License-Identifier: MIT
${pragmaLine}

import "../src/${contractFileName}";
import "./Vm.sol";

contract LotusClosedLoopFoundryTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    ${contractName} target;
    function setUp() public { target = new ${contractName}(); }
    function testFuzz_UnauthorizedCallerCannotMutateRole(address nonAdmin, address newRole) public {
        vm.assume(nonAdmin != address(this) && nonAdmin != address(0));
        vm.assume(newRole != address(this) && newRole != address(0));
        address beforeRole = target.${roleGetter}();
        vm.prank(nonAdmin);
        try target.${fnName}(newRole) {
            require(target.${roleGetter}() == beforeRole, "UNAUTHORIZED_ROLE_MUTATION");
        } catch {}
    }
}
`,
    };
  }

  if (/^initialize$/i.test(fnName)) {
    const zeroInit = /\bfunction\s+initialize\s*\(\s*\)/.test(sourceCode);
    const addrInit = /\bfunction\s+initialize\s*\(\s*address\s+[A-Za-z_][A-Za-z0-9_]*\s*\)/.test(sourceCode);
    if (zeroInit || addrInit) {
      const firstCall = zeroInit ? "target.initialize();" : "target.initialize(address(this));";
      const secondCall = zeroInit ? "target.initialize()" : "target.initialize(nonAdmin)";
      return {
        contractFileName,
        kind: "reinitialization_guard",
        testContractSource: `// SPDX-License-Identifier: MIT
${pragmaLine}

import "../src/${contractFileName}";
import "./Vm.sol";

contract LotusClosedLoopFoundryTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    ${contractName} target;
    function setUp() public { target = new ${contractName}(); ${firstCall} }
    function testFuzz_CannotReinitialize(address nonAdmin) public {
        vm.assume(nonAdmin != address(this) && nonAdmin != address(0));
        vm.prank(nonAdmin);
        try ${secondCall} { revert("REINITIALIZATION_ALLOWED"); } catch {}
    }
}
`,
      };
    }
  }

  if (/^(?:withdraw|withdrawAll|sweep|emergencyWithdraw|drain)$/i.test(fnName)) {
    const zeroArg = new RegExp(`\\bfunction\\s+${fnName}\\s*\\(\\s*\\)`).test(sourceCode);
    const uintArg = new RegExp(`\\bfunction\\s+${fnName}\\s*\\(\\s*uint(?:256)?\\s+[A-Za-z_][A-Za-z0-9_]*\\s*\\)`).test(sourceCode);
    if (zeroArg || uintArg) {
      const callExpr = zeroArg ? `target.${fnName}()` : `target.${fnName}(1 ether)`;
      return {
        contractFileName,
        kind: "eth_withdrawal_guard",
        testContractSource: `// SPDX-License-Identifier: MIT
${pragmaLine}

import "../src/${contractFileName}";
import "./Vm.sol";

contract LotusClosedLoopFoundryTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    ${contractName} target;
    function setUp() public { target = new ${contractName}(); vm.deal(address(target), 10 ether); }
    function testFuzz_UnauthorizedCallerCannotWithdrawEth(address nonDepositor) public {
        vm.assume(nonDepositor != address(this) && nonDepositor != address(0));
        uint256 beforeBal = address(target).balance;
        vm.prank(nonDepositor);
        try ${callExpr} { require(address(target).balance >= beforeBal, "UNAUTHORIZED_ETH_WITHDRAWAL"); } catch {}
    }
}
`,
      };
    }
  }

  if (/^mint$/i.test(fnName)) {
    const mintTwo = /\bfunction\s+mint\s*\(\s*address\s+[A-Za-z_][A-Za-z0-9_]*\s*,\s*uint(?:256)?\s+[A-Za-z_][A-Za-z0-9_]*\s*\)/.test(sourceCode);
    const hasSupply = /\btotalSupply\s*\(\s*\)|\buint(?:256)?\s+public\s+totalSupply\b/.test(sourceCode);
    if (mintTwo && hasSupply) {
      return {
        contractFileName,
        kind: "mint_access_control",
        testContractSource: `// SPDX-License-Identifier: MIT
${pragmaLine}

import "../src/${contractFileName}";
import "./Vm.sol";

contract LotusClosedLoopFoundryTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    ${contractName} target;
    function setUp() public { target = new ${contractName}(); }
    function testFuzz_UnauthorizedCallerCannotMint(address nonMinter, uint96 amount) public {
        vm.assume(nonMinter != address(this) && nonMinter != address(0));
        vm.assume(amount > 0);
        uint256 beforeSupply = target.totalSupply();
        vm.prank(nonMinter);
        try target.mint(nonMinter, amount) { require(target.totalSupply() == beforeSupply, "UNAUTHORIZED_MINT"); } catch {}
    }
}
`,
      };
    }
  }
  // Multi-contract DeFi harness fallback (constructor args / mock ERC-20 / upgradeable initialize)
  const multiHarness = buildMultiContractFoundryHarness({
    targetFile: file,
    targetContract: contractName,
    targetSource: sourceCode,
    targetFunction: fnName,
  });
  if (multiHarness) {
    return {
      contractFileName,
      kind: "multi_contract_access_control",
      testContractSource: multiHarness,
    };
  }
  return null;
}

/**
 * Source-bound Foundry fallback for already admitted financial experiments.
 * This is deliberately narrower than the EVM reproduction runtime: contracts
 * requiring tokens, roles, initialization or externally deployed fixtures
 * remain in the EVM planner instead of receiving invented Foundry mocks.
 */
export function runPreparedFinancialFoundryProperty(
  snapshot:SourceSnapshot,experiment:PreparedSecurityExperiment,
  allSources?:readonly SourceSnapshot[],
):{step:EscalationStepRecord;facts:ProgramFact[]} {
  const unsupported=(reason:string):{step:EscalationStepRecord;facts:ProgramFact[]}=>({
    step:{adapter:"foundry",attempted:false,reason,status:"skipped",
      factsAdded:0,edgesAdded:0,elapsedMs:0},facts:[],
  });
  if(!experiment.securityProperty.startsWith("financial "))return unsupported("not_financial_property");
  if(experiment.path!==snapshot.path||
    !experiment.witnesses.some(w=>w.path===snapshot.path&&w.sourceSha256===snapshot.sha256))
    return unsupported("source_identity_not_proven");
  const sequence=experiment.sequence;
  if(sequence.preparation||sequence.constructorArgs.length||sequence.constructorValueWei)
    return unsupported("property_requires_external_fixture");
  const [contractName]=experiment.selector.split(".");
  if(!/^[A-Za-z_][A-Za-z0-9_]*$/.test(contractName)|| 
    !new RegExp("\\bcontract\\s+"+contractName+"\\b").test(snapshot.content))
    return unsupported("contract_source_not_proven");
  if(/\bconstructor\s*\(/.test(snapshot.content))
    return unsupported("nontrivial_constructor_fixture");
  const actions:string[]=[];
  for(const step of sequence.steps){
    if(step.operation==="send"){
      if(step.deploymentId||step.expectRevert||step.valueWei||(step.sender??0)!==0)
        return unsupported("nontrivial_caller_or_transaction");
      const fn=step.function.split("(")[0];
      if(!/^[A-Za-z_][A-Za-z0-9_]*$/.test(fn)||
        step.args.some(a=>typeof a!=="string"||!/^[0-9]+$/.test(a)))
        return unsupported("nonliteral_financial_action");
      actions.push("target."+fn+"("+step.args.join(",")+");");
    }else if(step.operation==="call"){
      if(step.deploymentId||step.expectPath||(step.sender??0)!==0 ||
        step.args.length>0||typeof step.expect!=="string"||!/^[0-9]+$/.test(step.expect))
        return unsupported("unsupported_readback_relation");
      const fn=step.function.split("(")[0];
      if(!/^[A-Za-z_][A-Za-z0-9_]*$/.test(fn))
        return unsupported("invalid_readback_signature");
      actions.push('require(target.'+fn+'() == '+step.expect+',"PROPERTY_READBACK_MISMATCH");');
    }else return unsupported("unsupported_financial_step");
  }
  if(!actions.some(a=>a.startsWith("require("))||!actions.some(a=>a.startsWith("target.")))
    return unsupported("missing_observable_financial_transition");
  if(!isFoundryAvailable())return {step:{adapter:"foundry",attempted:false,
    reason:"tool_unavailable",status:"unavailable",factsAdded:0,edgesAdded:0,elapsedMs:0},
    facts:[]};
  const basename=snapshot.path.split("/").pop()||"Source.sol";
  const source="// SPDX-License-Identifier: MIT\n"+matchProbePragma(snapshot.content)+"\n"+
    'import "../src/'+basename+'";\n'+
    "contract LotusPreparedFinancialProperty {\n"+
    contractName+" target;\n"+
    "function setUp() public { target=new "+contractName+"(); }\n"+
    "function testSourceBoundFinancialProperty() public {\n"+
    actions.map(a=>"  "+a).join("\n")+"\n}\n}\n";
  const started=Date.now();
  const result=runFoundrySolidityTest({file:snapshot.path,contractSource:snapshot.content,
    contractFileName:basename,allSources,testContractSource:source,fuzzRuns:32,timeoutMs:45000});
  return {step:{adapter:"foundry",attempted:result.status!=="unavailable",
    reason:"source_proven_financial_property",
    status:result.status==="completed"?"executed":result.status==="unavailable"?"unavailable":"error",
    factsAdded:result.facts.length,edgesAdded:0,elapsedMs:Date.now()-started,
    ...(result.error?{detail:result.error.slice(0,300)}:{})},
    facts:result.facts};
}

/**
 * Execute one closed-loop deterministic lead analysis:
 *   evaluate -> escalate to specialized analyzers -> merge facts -> reconsider.
 */
export function runClosedLoopLeadAnalysis(input: ClosedLoopLeadInput): ClosedLoopLeadResult {
  const initialDecision = evaluateAnalysisLead(input.graph, input.lead);
  const enableEscalation =
    input.enableSpecializedEscalation ??
    (process.env.LOTUS_DISABLE_ESCALATION !== "1");

  if (!enableEscalation) {
    return {
      initialDecision,
      finalDecision: initialDecision,
      updatedGraph: input.graph,
      reconsidered: false,
      escalatedAdapters: [],
      addedFacts: [],
      addedEdges: [],
      steps: [],
      fromCache: false,
    };
  }

  const targetSource = input.sources.find((s) => s.path === input.lead.path);
  const cacheKey = `${input.lead.leadId}|${input.lead.path}|${targetSource?.sha256 || ""}`;

  if (input.cache?.has(cacheKey)) {
    const cached = input.cache.get(cacheKey)!;
    const mergedGraph = mergeFactsIntoGraph(input.graph, cached.facts, cached.edges);
    const finalDecision = evaluateAnalysisLead(mergedGraph, input.lead);
    const reconsidered = finalDecision.action !== initialDecision.action;
    if (reconsidered) {
      finalDecision.answer = `${finalDecision.answer} [Reconsidered ${initialDecision.action} -> ${finalDecision.action} from cached escalation]`.slice(0, 680);
    }
    return {
      initialDecision,
      finalDecision,
      updatedGraph: mergedGraph,
      reconsidered,
      escalatedAdapters: cached.steps.filter((s) => s.status === "executed").map((s) => s.adapter),
      addedFacts: cached.facts,
      addedEdges: cached.edges,
      steps: cached.steps,
      fromCache: true,
    };
  }

  const language = detectLanguageFromPath(input.lead.path);
  const fileFacts = input.graph.byFile.get(input.lead.path)?.facts || [];
  const symbolFacts = fileFacts.filter(
    (f) =>
      !f.symbol ||
      f.symbol === input.lead.selector ||
      f.symbol.endsWith("." + input.lead.selector) ||
      input.lead.selector.endsWith("." + f.symbol),
  );
  const recommended = new Set<string>(
    initialDecision.matchedHypotheses.flatMap((h) => h.recommendedAdapters),
  );
  const needsDeeper =
    initialDecision.action === "defer_lead" ||
    initialDecision.matchedHypotheses.some((h) => h.disposition === "needs_deeper_analysis");
  const highPrioritySolidity =
    language === "solidity" &&
    (needsDeeper ||
      initialDecision.action === "assess_lead" ||
      initialDecision.matchedHypotheses.some((h) => h.priority >= 70));
  const fileCacheKey = targetSource ? `${input.lead.path}|${targetSource.sha256}` : "";

  const maxEscalations = Math.max(1, Math.min(input.maxEscalations ?? 3, 5));
  let escalationsRun = 0;
  const addedFacts: ProgramFact[] = [];
  const addedEdges: ProgramEdge[] = [];
  const steps: EscalationStepRecord[] = [];
  const escalatedAdapters: EscalationAdapterName[] = [];

  // 1. Z3 SMT Guard Feasibility — runs whenever numeric comparison guards exist
  //    (can prove UNSAT and flip assess_lead -> defer_lead, or SAT witness).
  const extractedGuards = extractNumericGuardConstraints(
    targetSource?.content || "",
    input.lead.selector,
    language,
    symbolFacts,
    input.lead.sourceExcerpt,
  );
  if (extractedGuards.constraints.length >= 2) {
    if (!input.hooks?.runZ3 && !isZ3Available()) {
      steps.push({
        adapter: "z3",
        attempted: false,
        reason: "tool_unavailable",
        status: "unavailable",
        factsAdded: 0,
        edgesAdded: 0,
        elapsedMs: 0,
        detail: "Z3 SMT solver is unavailable on host; guard feasibility was not evaluated.",
      });
    } else if (escalationsRun >= maxEscalations) {
      steps.push({
        adapter: "z3",
        attempted: false,
        reason: "escalation_budget_exhausted",
        status: "skipped",
        factsAdded: 0,
        edgesAdded: 0,
        elapsedMs: 0,
      });
    } else {
      escalationsRun++;
      const t0 = Date.now();
      try {
        const z3Input = {
          file: input.lead.path,
          line: extractedGuards.line,
          language,
          symbol: input.lead.selector,
          constraints: extractedGuards.constraints,
          variables: extractedGuards.variables,
        };
        const z3Fact = input.hooks?.runZ3
          ? input.hooks.runZ3(z3Input)
          : checkGuardFeasibilityFact(z3Input);
        const elapsedMs = Date.now() - t0;
        if (z3Fact) {
          addedFacts.push({
            ...z3Fact,
            symbol: z3Fact.symbol || input.lead.selector,
          });
          escalatedAdapters.push("z3");
          steps.push({
            adapter: "z3",
            attempted: true,
            reason: `Checked ${extractedGuards.constraints.length} guard constraint(s)`,
            status: "executed",
            factsAdded: 1,
            edgesAdded: 0,
            elapsedMs,
            detail: z3Fact.detail,
          });
        } else {
          steps.push({
            adapter: "z3",
            attempted: true,
            reason: `Checked ${extractedGuards.constraints.length} guard constraint(s)`,
            status: "executed",
            factsAdded: 0,
            edgesAdded: 0,
            elapsedMs,
            detail: "Z3 returned unknown/no new fact",
          });
        }
      } catch (err) {
        steps.push({
          adapter: "z3",
          attempted: true,
          reason: "Z3 guard feasibility check",
          status: "error",
          factsAdded: 0,
          edgesAdded: 0,
          elapsedMs: Date.now() - t0,
          detail: String(err instanceof Error ? err.message : err).slice(0, 200),
        });
      }
    }
  }

  // Stop further positive escalations if Z3 already proved the guard UNSAT
  const provedUnsat = addedFacts.some((f) => f.kind === "smt_unsat_guard");

  // 2. Isolated fast-check (bubblewrap) for JavaScript targets
  if (
    !provedUnsat &&
    language === "javascript" &&
    targetSource &&
    (needsDeeper ||
      recommended.has("fast-check") ||
      symbolFacts.some((f) => f.kind === "sink_html" || f.kind === "sink_path"))
  ) {
    if (!input.hooks?.isolatedJsEvaluator && !isIsolatedJsSandboxAvailable()) {
      steps.push({
        adapter: "fast-check",
        attempted: false,
        reason: "tool_unavailable",
        status: "unavailable",
        factsAdded: 0,
        edgesAdded: 0,
        elapsedMs: 0,
        detail: "Isolated bubblewrap sandbox is unavailable on host; JS property probe was not executed.",
      });
    } else if (escalationsRun >= maxEscalations) {
      steps.push({
        adapter: "fast-check",
        attempted: false,
        reason: "escalation_budget_exhausted",
        status: "skipped",
        factsAdded: 0,
        edgesAdded: 0,
        elapsedMs: 0,
      });
    } else {
      escalationsRun++;
      const t0 = Date.now();
      const property = chooseJsFastCheckProperty(symbolFacts, targetSource.content);
      const res = runFastCheckJsProbe({
        file: input.lead.path,
        symbol: shortSymbolName(input.lead.selector),
        sourceCode: targetSource.content,
        repositoryDir: input.repositoryDir,
        property,
        numRuns: 16,
        seed: 1337,
        timeoutMs: 10_000,
        isolatedEvaluator: input.hooks?.isolatedJsEvaluator,
      });
      const elapsedMs = Date.now() - t0;
      if (res.status === "counterexample_found" || res.status === "property_held") {
        const normalizedFacts = res.fact
          ? [
              {
                ...res.fact,
                file: input.lead.path,
                symbol: input.lead.selector,
              },
            ]
          : [];
        addedFacts.push(...normalizedFacts);
        escalatedAdapters.push("fast-check");
        steps.push({
          adapter: "fast-check",
          attempted: true,
          reason: `Isolated ${res.isolation} property probe (${property})`,
          status: "executed",
          factsAdded: normalizedFacts.length,
          edgesAdded: 0,
          elapsedMs,
          detail: res.counterexample ? `Counterexample: ${res.counterexample.slice(0, 120)}` : res.detail,
        });
      } else {
        const blocked = res.status === "blocked_no_sandbox";
        steps.push({
          adapter: "fast-check",
          attempted: !blocked,
          reason: blocked ? "tool_unavailable" : `Isolated property probe (${property})`,
          status: blocked ? "unavailable" : "error",
          factsAdded: 0,
          edgesAdded: 0,
          elapsedMs,
          detail: res.detail,
        });
      }
    }
  }

  // 3. Joern CPG taint-flow escalation for Java / Python / JavaScript targets
  if (
    !provedUnsat &&
    (language === "java" || language === "python" || language === "javascript") &&
    targetSource &&
    (needsDeeper || recommended.has("joern"))
  ) {
    if (!input.hooks?.runJoern && !isJoernAvailable()) {
      steps.push({
        adapter: "joern",
        attempted: false,
        reason: "tool_unavailable",
        status: "unavailable",
        factsAdded: 0,
        edgesAdded: 0,
        elapsedMs: 0,
        detail: `Joern CLI is unavailable on host; CPG taint/dataflow escalation for ${language} was not executed.`,
      });
    } else if (escalationsRun >= maxEscalations) {
      steps.push({
        adapter: "joern",
        attempted: false,
        reason: "escalation_budget_exhausted",
        status: "skipped",
        factsAdded: 0,
        edgesAdded: 0,
        elapsedMs: 0,
      });
    } else {
      escalationsRun++;
      const t0 = Date.now();
      const joernRes = input.hooks?.runJoern
        ? input.hooks.runJoern({ sources: [targetSource], lead: input.lead })
        : runJoernCpgAnalysis({ sources: [targetSource] }, 45_000);
      const elapsedMs = Date.now() - t0;
      if (joernRes.status === "completed") {
        const normalizedFacts = joernRes.facts.map((f) => ({
          ...f,
          file: f.file || input.lead.path,
          symbol: f.symbol || input.lead.selector,
        }));
        addedFacts.push(...normalizedFacts);
        addedEdges.push(...joernRes.edges);
        escalatedAdapters.push("joern");
        steps.push({
          adapter: "joern",
          attempted: true,
          reason: `CPG taint/dataflow escalation for ${language} lead`,
          status: "executed",
          factsAdded: normalizedFacts.length,
          edgesAdded: joernRes.edges.length,
          elapsedMs,
        });
      } else {
        const unavail = joernRes.status === "unavailable";
        steps.push({
          adapter: "joern",
          attempted: !unavail,
          reason: unavail ? "tool_unavailable" : `CPG taint/dataflow escalation for ${language} lead`,
          status: unavail ? "unavailable" : "error",
          factsAdded: 0,
          edgesAdded: 0,
          elapsedMs,
          detail: joernRes.error,
        });
      }
    }
  }

  // 4. Mythril EVM symbolic escalation for Solidity targets
  if (
    !provedUnsat &&
    language === "solidity" &&
    targetSource &&
    (needsDeeper || recommended.has("mythril") || highPrioritySolidity)
  ) {
    if (!input.hooks?.runMythril && !isMythrilAvailable()) {
      steps.push({
        adapter: "mythril",
        attempted: false,
        reason: "tool_unavailable",
        status: "unavailable",
        factsAdded: 0,
        edgesAdded: 0,
        elapsedMs: 0,
        detail: "Mythril is unavailable on host; EVM symbolic analysis was not executed.",
      });
    } else if (escalationsRun >= maxEscalations) {
      steps.push({
        adapter: "mythril",
        attempted: false,
        reason: "escalation_budget_exhausted",
        status: "skipped",
        factsAdded: 0,
        edgesAdded: 0,
        elapsedMs: 0,
      });
    } else {
      escalationsRun++;
      const t0 = Date.now();
      let mythRes: { status: string; facts: ProgramFact[]; error?: string };
      if (input.hooks?.runMythril) {
        mythRes = input.hooks.runMythril({
          file: input.lead.path,
          contractSource: targetSource.content,
          lead: input.lead,
        });
      } else if (fileCacheKey && mythrilFileCache.has(fileCacheKey)) {
        mythRes = mythrilFileCache.get(fileCacheKey)!;
      } else {
        mythRes = runMythrilSymbolicAnalysis({
          file: input.lead.path,
          contractSource: targetSource.content,
          allSources: input.sources,
          executionTimeoutSec: 12,
          maxDepth: 10,
          timeoutMs: 25_000,
        });
        if (fileCacheKey) mythrilFileCache.set(fileCacheKey, mythRes);
      }
      const elapsedMs = Date.now() - t0;
      if (mythRes.status === "completed") {
        const normalizedFacts = mythRes.facts.map((f) => ({
          ...f,
          file: f.file || input.lead.path,
          symbol: f.symbol || input.lead.selector,
        }));
        addedFacts.push(...normalizedFacts);
        escalatedAdapters.push("mythril");
        steps.push({
          adapter: "mythril",
          attempted: true,
          reason: "EVM symbolic analysis escalation for Solidity lead",
          status: "executed",
          factsAdded: normalizedFacts.length,
          edgesAdded: 0,
          elapsedMs,
        });
      } else {
        const unavail = mythRes.status === "unavailable";
        steps.push({
          adapter: "mythril",
          attempted: !unavail,
          reason: unavail ? "tool_unavailable" : "EVM symbolic analysis escalation for Solidity lead",
          status: unavail ? "unavailable" : "error",
          factsAdded: 0,
          edgesAdded: 0,
          elapsedMs,
          detail: mythRes.error,
        });
      }
    }
  }

  // 5. Foundry stateful fuzzing escalation for Solidity targets
  if (
    !provedUnsat &&
    language === "solidity" &&
    targetSource &&
    (needsDeeper || recommended.has("foundry") || highPrioritySolidity)
  ) {
    if (!input.hooks?.runFoundry && !isFoundryAvailable()) {
      steps.push({
        adapter: "foundry",
        attempted: false,
        reason: "tool_unavailable",
        status: "unavailable",
        factsAdded: 0,
        edgesAdded: 0,
        elapsedMs: 0,
        detail: "Foundry (forge) is unavailable on host; stateful Solidity fuzz escalation was not executed.",
      });
    } else if (escalationsRun >= maxEscalations) {
      steps.push({
        adapter: "foundry",
        attempted: false,
        reason: "escalation_budget_exhausted",
        status: "skipped",
        factsAdded: 0,
        edgesAdded: 0,
        elapsedMs: 0,
      });
    } else if (input.hooks?.runFoundry) {
      escalationsRun++;
      const t0 = Date.now();
      const fRes = input.hooks.runFoundry({
        file: input.lead.path,
        contractSource: targetSource.content,
        lead: input.lead,
      });
      const elapsedMs = Date.now() - t0;
      if (fRes.status === "completed") {
        const normalizedFacts = fRes.facts.map((f) => ({
          ...f,
          file: f.file || input.lead.path,
          symbol: f.symbol || input.lead.selector,
        }));
        addedFacts.push(...normalizedFacts);
        escalatedAdapters.push("foundry");
        steps.push({
          adapter: "foundry",
          attempted: true,
          reason: "Foundry stateful invariant escalation",
          status: "executed",
          factsAdded: normalizedFacts.length,
          edgesAdded: 0,
          elapsedMs,
        });
      } else {
        const unavail = fRes.status === "unavailable";
        steps.push({
          adapter: "foundry",
          attempted: !unavail,
          reason: unavail ? "tool_unavailable" : "Foundry stateful invariant escalation",
          status: unavail ? "unavailable" : "error",
          factsAdded: 0,
          edgesAdded: 0,
          elapsedMs,
          detail: fRes.error,
        });
      }
    } else {
      const synthesized = buildSynthesizedFoundryProbe(
        targetSource.content,
        input.lead.path,
        input.lead.selector,
      );
      if (synthesized) {
        escalationsRun++;
        const t0 = Date.now();
        const fRes = runFoundrySolidityTest({
          file: input.lead.path,
          contractSource: targetSource.content,
          contractFileName: synthesized.contractFileName,
          allSources: input.sources,
          repositoryDir: input.repositoryDir,
          testContractSource: synthesized.testContractSource,
          fuzzRuns: 32,
          timeoutMs: 45_000,
        });
        const elapsedMs = Date.now() - t0;
        if (fRes.status === "completed") {
          const normalizedFacts = fRes.facts.map((f) => ({
            ...f,
            file: input.lead.path,
            symbol: input.lead.selector,
          }));
          addedFacts.push(...normalizedFacts);
          escalatedAdapters.push("foundry");
          steps.push({
            adapter: "foundry",
            attempted: true,
            reason: "Synthesized Foundry unauthorized role-mutation fuzz probe",
            status: "executed",
            factsAdded: normalizedFacts.length,
            edgesAdded: 0,
            elapsedMs,
          });
        } else {
          const unavail = fRes.status === "unavailable";
          steps.push({
            adapter: "foundry",
            attempted: !unavail,
            reason: unavail ? "tool_unavailable" : "Synthesized Foundry probe",
            status: unavail ? "unavailable" : "error",
            factsAdded: 0,
            edgesAdded: 0,
            elapsedMs,
            detail: fRes.error,
          });
        }
      } else {
        steps.push({
          adapter: "foundry",
          attempted: false,
          reason: "no_synthesized_probe",
          status: "skipped",
          factsAdded: 0,
          edgesAdded: 0,
          elapsedMs: 0,
          detail: "No source-grounded Foundry probe template matched this Solidity lead.",
        });
      }
    }
  }

  // 6. Solidity Validation Tools (solc-typed-ast + @openzeppelin/upgrades-core)
  if (!provedUnsat && language === "solidity" && targetSource && isSolidityValidationToolsAvailable()) {
    const t0 = Date.now();
    let cachedVal = fileCacheKey ? solidityValidationFileCache.get(fileCacheKey) : undefined;
    if (!cachedVal) {
      const valRes = inspectSoliditySourceWithValidationTools({
        filePath: input.lead.path,
        sourceContent: targetSource.content,
        allSources: input.sources,
      });
      const valFacts: ProgramFact[] = [];
      for (const rep of valRes.upgradeSafetyReports || []) {
        if (!rep.ok) {
          valFacts.push({
            id: `oz-upgrade-${input.lead.path}-${rep.contract}`,
            kind: "static_finding",
            language: "solidity",
            file: input.lead.path,
            line: 1,
            symbol: rep.contract,
            severity: "high",
            adapter: "solidity-validation-tools",
            detail: `[openzeppelin-upgrades-core] Upgrade safety violation in ${rep.contract}: ${rep.explanation}`,
            metadata: { contract: rep.contract, compilerVersion: valRes.compilerVersion },
          });
        }
      }
      cachedVal = { compiled: Boolean(valRes.compiled), facts: valFacts, error: valRes.error };
      if (fileCacheKey) solidityValidationFileCache.set(fileCacheKey, cachedVal);
    }
    if (cachedVal.facts.length > 0) {
      addedFacts.push(...cachedVal.facts);
      escalatedAdapters.push("solidity-validation-tools");
    }
    steps.push({
      adapter: "solidity-validation-tools",
      attempted: true,
      reason: "Compiler-backed typed AST & OpenZeppelin upgrade-safety check",
      status: cachedVal.compiled ? "executed" : "skipped",
      factsAdded: cachedVal.facts.length,
      edgesAdded: 0,
      elapsedMs: Date.now() - t0,
      detail: cachedVal.error,
    });
  }

  // 7. Cyfrin Aderyn Rust AST static analysis (runs on ALL Solidity leads, cached per file)
  if (!provedUnsat && language === "solidity" && targetSource && (input.hooks?.runAderyn || isAderynAvailable())) {
    const t0 = Date.now();
    let adRes: { status: string; facts: ProgramFact[]; error?: string };
    if (input.hooks?.runAderyn) {
      adRes = input.hooks.runAderyn({ file: input.lead.path, contractSource: targetSource.content, lead: input.lead });
    } else if (fileCacheKey && aderynFileCache.has(fileCacheKey)) {
      adRes = aderynFileCache.get(fileCacheKey)!;
    } else {
      adRes = runAderynSolidityAnalysis({ file: input.lead.path, source: targetSource.content, allSources: input.sources, timeoutMs: 25_000 });
      if (fileCacheKey) aderynFileCache.set(fileCacheKey, adRes);
    }
    if (adRes.status === "completed") {
      const relevant = adRes.facts.filter((f) => f.severity === "high" || f.severity === "medium");
      addedFacts.push(...relevant);
      if (relevant.length > 0) escalatedAdapters.push("aderyn");
      steps.push({ adapter: "aderyn", attempted: true, reason: "Cyfrin Aderyn Rust Solidity AST detector pass", status: "executed", factsAdded: relevant.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
    } else {
      steps.push({ adapter: "aderyn", attempted: adRes.status !== "unavailable", reason: "Cyfrin Aderyn Rust Solidity AST detector pass", status: adRes.status === "unavailable" ? "unavailable" : "error", factsAdded: 0, edgesAdded: 0, elapsedMs: Date.now() - t0, detail: adRes.error });
    }
  }

  // 8. Solhint security linting (runs on ALL Solidity leads, cached per file)
  if (!provedUnsat && language === "solidity" && targetSource && (input.hooks?.runSolhint || isSolhintAvailable())) {
    const t0 = Date.now();
    let shRes: { status: string; facts: ProgramFact[]; error?: string };
    if (input.hooks?.runSolhint) {
      shRes = input.hooks.runSolhint({ file: input.lead.path, contractSource: targetSource.content, lead: input.lead });
    } else if (fileCacheKey && solhintFileCache.has(fileCacheKey)) {
      shRes = solhintFileCache.get(fileCacheKey)!;
    } else {
      shRes = runSolhintSecurityLint({ file: input.lead.path, source: targetSource.content, timeoutMs: 12_000 });
      if (fileCacheKey) solhintFileCache.set(fileCacheKey, shRes);
    }
    if (shRes.status === "completed") {
      addedFacts.push(...shRes.facts);
      if (shRes.facts.length > 0) escalatedAdapters.push("solhint");
      steps.push({ adapter: "solhint", attempted: true, reason: "Solhint security linting pass", status: "executed", factsAdded: shRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
    } else {
      steps.push({ adapter: "solhint", attempted: shRes.status !== "unavailable", reason: "Solhint security linting pass", status: shRes.status === "unavailable" ? "unavailable" : "error", factsAdded: 0, edgesAdded: 0, elapsedMs: Date.now() - t0, detail: shRes.error });
    }
  }

  // 9. a16z Halmos symbolic EVM verification
  if (!provedUnsat && language === "solidity" && targetSource && (needsDeeper || highPrioritySolidity || Boolean(input.hooks?.runHalmos)) && (input.hooks?.runHalmos || isHalmosAvailable())) {
    const t0 = Date.now();
    if (input.hooks?.runHalmos) {
      const hRes = input.hooks.runHalmos({ file: input.lead.path, contractSource: targetSource.content, lead: input.lead });
      if (hRes.status === "completed") {
        addedFacts.push(...hRes.facts);
        if (hRes.facts.length > 0) escalatedAdapters.push("halmos");
        steps.push({ adapter: "halmos", attempted: true, reason: "Halmos symbolic EVM verification", status: "executed", factsAdded: hRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
      }
    } else {
      const synth = buildSynthesizedFoundryProbe(targetSource.content, input.lead.path, input.lead.selector);
      if (synth) {
        const hRes = runHalmosSymbolicTest({
          file: input.lead.path,
          contractSource: targetSource.content,
          testContractSource: synth.testContractSource.replace(/function testFuzz_/g, "function check_"),
          allSources: input.sources,
          timeoutMs: 45_000,
        });
        if (hRes.status === "completed") {
          addedFacts.push(...hRes.facts);
          if (hRes.facts.length > 0) escalatedAdapters.push("halmos");
          steps.push({ adapter: "halmos", attempted: true, reason: `Halmos symbolic proof (${synth.kind})`, status: "executed", factsAdded: hRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
        }
      }
    }
  }

  // 10. Echidna / Medusa stateful property fuzzing
  if (!provedUnsat && language === "solidity" && targetSource && needsDeeper && /\bfunction\s+(?:echidna_|fuzz_|invariant_)/.test(targetSource.content)) {
    if (isMedusaAvailable()) {
      const t0 = Date.now();
      const mRes = runMedusaFuzz({ file: input.lead.path, source: targetSource.content, allSources: input.sources, testLimit: 1000, timeoutMs: 45_000 });
      if (mRes.status === "completed") {
        addedFacts.push(...mRes.facts);
        if (mRes.facts.length > 0) escalatedAdapters.push("medusa");
        steps.push({ adapter: "medusa", attempted: true, reason: "Crytic Medusa stateful property fuzzing", status: "executed", factsAdded: mRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
      }
    } else if (isEchidnaAvailable()) {
      const t0 = Date.now();
      const eRes = runEchidnaFuzz({ file: input.lead.path, source: targetSource.content, allSources: input.sources, testLimit: 1000, timeoutMs: 45_000 });
      if (eRes.status === "completed") {
        addedFacts.push(...eRes.facts);
        if (eRes.facts.length > 0) escalatedAdapters.push("echidna");
        steps.push({ adapter: "echidna", attempted: true, reason: "Trail of Bits Echidna stateful property fuzzing", status: "executed", factsAdded: eRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
      }
    }
  }

  // 11. Scribble specification instrumentation (when Solidity source contains Scribble annotations)
  if (
    !provedUnsat &&
    language === "solidity" &&
    targetSource &&
    /\/\/\/\s*#(?:if_succeeds|invariant|assert|if_updated|if_assigned)\b/.test(targetSource.content) &&
    isSolidityValidationToolsAvailable()
  ) {
    const t0 = Date.now();
    const scRes = instrumentSolidityWithScribble({ sourceContent: targetSource.content, timeoutMs: 25_000 });
    steps.push({
      adapter: "scribble",
      attempted: true,
      reason: "Scribble formal property annotation instrumentation",
      status: scRes.ok ? "executed" : scRes.available ? "error" : "unavailable",
      factsAdded: 0,
      edgesAdded: 0,
      elapsedMs: Date.now() - t0,
      detail: scRes.error,
    });
    if (scRes.ok) escalatedAdapters.push("scribble");
  }

  // 12. Python Bandit & Ruff security SAST escalation
  if (!provedUnsat && language === "python" && targetSource) {
    if (input.hooks?.runBandit || isBanditAvailable()) {
      const t0 = Date.now();
      const bRes = input.hooks?.runBandit
        ? input.hooks.runBandit({ file: input.lead.path, source: targetSource.content, lead: input.lead })
        : runBanditPythonAnalysis({ file: input.lead.path, source: targetSource.content, allSources: input.sources, timeoutMs: 25_000 });
      if (bRes.status === "completed") {
        addedFacts.push(...bRes.facts);
        if (bRes.facts.length > 0) escalatedAdapters.push("bandit");
        steps.push({ adapter: "bandit", attempted: true, reason: "Bandit Python security SAST pass", status: "executed", factsAdded: bRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
      }
    }
    if (input.hooks?.runRuff || isRuffAvailable()) {
      const t0 = Date.now();
      const rRes = input.hooks?.runRuff
        ? input.hooks.runRuff({ file: input.lead.path, source: targetSource.content, lead: input.lead })
        : runRuffPythonSecurityAnalysis({ file: input.lead.path, source: targetSource.content, allSources: input.sources, timeoutMs: 20_000 });
      if (rRes.status === "completed") {
        addedFacts.push(...rRes.facts);
        if (rRes.facts.length > 0) escalatedAdapters.push("ruff");
        steps.push({ adapter: "ruff", attempted: true, reason: "Ruff Python security (S-rules) pass", status: "executed", factsAdded: rRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
      }
    }
  }

  // 13. JavaScript/TypeScript ESLint Security escalation
  if (!provedUnsat && language === "javascript" && targetSource && (input.hooks?.runEslint || isEslintAvailable())) {
    const t0 = Date.now();
    const eRes = input.hooks?.runEslint
      ? input.hooks.runEslint({ file: input.lead.path, source: targetSource.content, lead: input.lead })
      : runEslintSecurityAnalysis({ file: input.lead.path, source: targetSource.content, timeoutMs: 15_000 });
    if (eRes.status === "completed") {
      addedFacts.push(...eRes.facts);
      if (eRes.facts.length > 0) escalatedAdapters.push("eslint-security");
      steps.push({ adapter: "eslint-security", attempted: true, reason: "ESLint JS/TS security linting pass", status: "executed", factsAdded: eRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
    }
  }

  // 14. Java PMD security SAST escalation
  if (!provedUnsat && language === "java" && targetSource && (input.hooks?.runPmd || isPmdAvailable())) {
    const t0 = Date.now();
    const pRes = input.hooks?.runPmd
      ? input.hooks.runPmd({ file: input.lead.path, source: targetSource.content, lead: input.lead })
      : runPmdJavaAnalysis({ file: input.lead.path, source: targetSource.content, allSources: input.sources, timeoutMs: 30_000 });
    if (pRes.status === "completed") {
      addedFacts.push(...pRes.facts);
      if (pRes.facts.length > 0) escalatedAdapters.push("pmd");
      steps.push({ adapter: "pmd", attempted: true, reason: "PMD Java security ruleset pass", status: "executed", factsAdded: pRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
    }
  }

  // 14b. Java SpotBugs + FindSecBugs bytecode security escalation
  if (!provedUnsat && language === "java" && targetSource && (input.hooks?.runSpotBugs || isSpotBugsAvailable())) {
    const t0 = Date.now();
    const sbRes = input.hooks?.runSpotBugs
      ? input.hooks.runSpotBugs({ file: input.lead.path, source: targetSource.content, lead: input.lead })
      : runSpotBugsJavaAnalysis({ file: input.lead.path, source: targetSource.content, allSources: input.sources, timeoutMs: 35_000 });
    if (sbRes.status === "completed") {
      addedFacts.push(...sbRes.facts);
      if (sbRes.facts.length > 0) escalatedAdapters.push("spotbugs");
      steps.push({ adapter: "spotbugs", attempted: true, reason: "SpotBugs + FindSecBugs bytecode security pass", status: "executed", factsAdded: sbRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
    }
  }

  // 15. Go Gosec security SAST escalation
  if (!provedUnsat && language === "go" && targetSource && (input.hooks?.runGosec || isGosecAvailable())) {
    const t0 = Date.now();
    const gRes = input.hooks?.runGosec
      ? input.hooks.runGosec({ file: input.lead.path, source: targetSource.content, lead: input.lead })
      : runGosecGoAnalysis({ file: input.lead.path, source: targetSource.content, allSources: input.sources, timeoutMs: 25_000 });
    if (gRes.status === "completed") {
      addedFacts.push(...gRes.facts);
      if (gRes.facts.length > 0) escalatedAdapters.push("gosec");
      steps.push({ adapter: "gosec", attempted: true, reason: "Gosec Go security AST analysis", status: "executed", factsAdded: gRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
    }
  }

  // 16. Cross-language OSV-Scanner dependency SCA escalation (when repositoryDir is supplied)
  if (!provedUnsat && input.repositoryDir && (input.hooks?.runOsvScanner || isOsvScannerAvailable())) {
    const t0 = Date.now();
    const oRes = input.hooks?.runOsvScanner
      ? input.hooks.runOsvScanner({ repositoryDir: input.repositoryDir, lead: input.lead })
      : runOsvScannerAnalysis(input.repositoryDir, 25_000);
    if (oRes.status === "completed") {
      addedFacts.push(...oRes.facts);
      if (oRes.facts.length > 0) escalatedAdapters.push("osv-scanner");
      steps.push({ adapter: "osv-scanner", attempted: true, reason: "OSV-Scanner offline lockfile SCA pass", status: "executed", factsAdded: oRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
    }
  }

  // 17. Vyper compiler & bytecode dynamic verification
  if (!provedUnsat && language === "vyper" && targetSource && (input.hooks?.runVyperVerifier || isVyperAvailable())) {
    const t0 = Date.now();
    const vRes = input.hooks?.runVyperVerifier
      ? input.hooks.runVyperVerifier({ file: input.lead.path, source: targetSource.content, lead: input.lead })
      : compileVyperContract(input.lead.path, targetSource.content, 20_000);
    if (vRes.status === "completed") {
      addedFacts.push(...vRes.facts);
      if (vRes.facts.length > 0) escalatedAdapters.push("vyper-verifier");
      steps.push({ adapter: "vyper-verifier", attempted: true, reason: "Vyper compiler & EVM bytecode verification", status: "executed", factsAdded: vRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
    }
  }

  // 18. Go offline test verification
  if (!provedUnsat && language === "go" && (input.hooks?.runGoTest || (input.repositoryDir && isGoAvailable()))) {
    const t0 = Date.now();
    const gRes = input.hooks?.runGoTest
      ? input.hooks.runGoTest({ repositoryDir: input.repositoryDir, file: input.lead.path, lead: input.lead })
      : runGoTestVerification({ repositoryDir: input.repositoryDir, file: input.lead.path, timeoutMs: 45_000 });
    if (gRes.status === "completed") {
      addedFacts.push(...gRes.facts);
      if (gRes.facts.length > 0) escalatedAdapters.push("go-test");
      steps.push({ adapter: "go-test", attempted: true, reason: "Go offline dynamic test verification", status: "executed", factsAdded: gRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
    }
  }

  // 19. Rust / Solana / Anchor offline test verification
  if (!provedUnsat && language === "rust" && (input.hooks?.runRustTest || (input.repositoryDir && isCargoAvailable()))) {
    const t0 = Date.now();
    const rRes = input.hooks?.runRustTest
      ? input.hooks.runRustTest({ repositoryDir: input.repositoryDir, file: input.lead.path, lead: input.lead })
      : runRustTestVerification({ repositoryDir: input.repositoryDir, file: input.lead.path, timeoutMs: 60_000 });
    if (rRes.status === "completed") {
      addedFacts.push(...rRes.facts);
      if (rRes.facts.length > 0) escalatedAdapters.push("cargo-test");
      steps.push({ adapter: "cargo-test", attempted: true, reason: "Rust/Anchor offline dynamic test verification", status: "executed", factsAdded: rRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
    }
  }

  // 20. C/C++ AddressSanitizer & UndefinedBehaviorSanitizer dynamic verification
  if (!provedUnsat && language === "c_cpp" && targetSource && (input.hooks?.runCSanitizer || isCSanitizerAvailable())) {
    const t0 = Date.now();
    const cRes = input.hooks?.runCSanitizer
      ? input.hooks.runCSanitizer({ file: input.lead.path, source: targetSource.content, lead: input.lead })
      : runCCppSanitizerVerification({ file: input.lead.path, source: targetSource.content, timeoutMs: 20_000 });
    if (cRes.status === "completed") {
      addedFacts.push(...cRes.facts);
      if (cRes.facts.length > 0) escalatedAdapters.push("c-sanitizer");
      steps.push({ adapter: "c-sanitizer", attempted: true, reason: "C/C++ ASan/UBSan dynamic memory-safety verification", status: "executed", factsAdded: cRes.facts.length, edgesAdded: 0, elapsedMs: Date.now() - t0 });
    }
  }

  // Merge newly discovered facts/edges into the ProgramFactsGraph and RECONSIDER the lead
  const updatedGraph = mergeFactsIntoGraph(input.graph, addedFacts, addedEdges);
  const finalDecision =
    addedFacts.length > 0 || addedEdges.length > 0
      ? evaluateAnalysisLead(updatedGraph, input.lead)
      : initialDecision;

  const reconsidered = finalDecision.action !== initialDecision.action;
  if (reconsidered) {
    finalDecision.answer = `${finalDecision.answer} [Reconsidered ${initialDecision.action} -> ${finalDecision.action} after specialized escalation: ${escalatedAdapters.join(", ")}]`.slice(
      0,
      680,
    );
  }

  if (input.cache) {
    input.cache.set(cacheKey, {
      facts: addedFacts,
      edges: addedEdges,
      steps,
    });
  }

  return {
    initialDecision,
    finalDecision,
    updatedGraph,
    reconsidered,
    escalatedAdapters,
    addedFacts,
    addedEdges,
    steps,
    fromCache: false,
  };
}
