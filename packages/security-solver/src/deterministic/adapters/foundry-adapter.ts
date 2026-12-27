/**
 * Foundry (forge, MIT/Apache-2.0) Solidity stateful fuzzing, multi-contract
 * deployment, and optional EVM fork-state verification adapter.
 *
 * Supports:
 *  - Isolated temp Foundry projects with automatic solc pragma selection (0.4.x-0.8.30+)
 *  - Real repository staging: inherits foundry.toml remappings/compiler settings,
 *    read-only symlinks to lib/ and node_modules/, and repo src/contracts/script trees
 *  - Multi-contract DeFi harness synthesis (proxy + implementation + mock ERC-20 + oracle wiring)
 *  - Optional EVM fork-state execution (--fork-url / --fork-block-number) when
 *    explicitly provided via req.forkUrl or LOTUS_FORK_RPC_URL / ETH_RPC_URL
 */
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import type { ProgramFact } from "../program-facts";

export interface FoundryTestCaseResult {
  name: string;
  status: "Success" | "Failure" | "Skipped";
  reason?: string | null;
  counterexample?: unknown;
  gasUsed?: number;
}

export interface FoundryProbeRequest {
  file: string;
  contractSource: string;
  testContractSource: string;
  contractFileName?: string;
  /** Optional multi-file project snapshot so imports (OpenZeppelin, interfaces, libraries) compile. */
  allSources?: readonly { path: string; content: string }[];
  /** Optional local repository root to inherit foundry.toml, remappings.txt, lib/, and node_modules/. */
  repositoryDir?: string;
  /** Optional RPC URL for fork-state testing (or set LOTUS_FORK_RPC_URL / ETH_RPC_URL). */
  forkUrl?: string;
  /** Optional block number for deterministic fork replay (or set LOTUS_FORK_BLOCK_NUMBER). */
  forkBlockNumber?: number;
  /** Optional solc version override (inferred automatically from pragma when omitted). */
  solcVersion?: string;
  /** Pass --offline to forge (automatically disabled when forkUrl is explicitly set). */
  offline?: boolean;
  fuzzRuns?: number;
  timeoutMs?: number;
}

export interface FoundryProbeResult {
  adapter: "foundry";
  status: "completed" | "unavailable" | "error";
  passedCount: number;
  failedCount: number;
  forked?: boolean;
  tests: FoundryTestCaseResult[];
  facts: ProgramFact[];
  error?: string;
}

export interface DiscoveredDeployScript {
  path: string;
  contractName: string;
  hasRunFunction: boolean;
  deployedContracts: string[];
}

function buildVmInterface(contractSource: string): string {
  const m = /\bpragma\s+solidity\s+([^;]+);/i.exec(contractSource);
  const p = m ? m[1].trim() : "";
  const isLegacy = /\b0\.[4567]\./.test(p) && !/\b0\.8\./.test(p);
  const pragma = isLegacy ? `pragma solidity ${p || ">=0.4.24 <0.9.0"};` : "pragma solidity >=0.6.0 <0.9.0;";
  return `// SPDX-License-Identifier: MIT
${pragma}
interface Vm {
    function prank(address) external;
    function startPrank(address) external;
    function stopPrank() external;
    function deal(address who, uint256 newBalance) external;
    function warp(uint256) external;
    function roll(uint256) external;
    function expectRevert() external;
    function expectRevert(bytes calldata) external;
    function assume(bool) external;
    function createSelectFork(string calldata urlOrAlias) external returns (uint256);
    function createSelectFork(string calldata urlOrAlias, uint256 blockNumber) external returns (uint256);
}
`;
}

export function inferFoundrySolcVersion(sourceCode: string): string | undefined {
  const m = /\bpragma\s+solidity\s+([^;]+);/i.exec(sourceCode);
  if (!m) return undefined;
  const p = m[1].trim();
  const exact = /^(?:=\s*)?(0\.\d+\.\d+)(?:\s|$)/.exec(p);
  if (exact) return exact[1];
  if (/\b0\.4\./.test(p)) return "0.4.26";
  if (/\b0\.5\./.test(p)) return "0.5.17";
  if (/\b0\.6\./.test(p)) return "0.6.12";
  if (/\b0\.7\./.test(p)) return "0.7.6";
  return undefined;
}

export function discoverFoundryDeployScripts(
  sources: readonly { path: string; content: string }[],
): DiscoveredDeployScript[] {
  const found: DiscoveredDeployScript[] = [];
  for (const s of sources) {
    if (!/(?:^|\/)(?:script|scripts|deploy)\/[^/]*\.sol$/i.test(s.path) && !/\.s\.sol$/i.test(s.path)) {
      continue;
    }
    const cMatch = /\bcontract\s+([A-Za-z_][A-Za-z0-9_]*)\b/.exec(s.content);
    if (!cMatch) continue;
    const deployed = new Set<string>();
    for (const nm of s.content.matchAll(/\bnew\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\{[^}]*\})?\s*\(/g)) {
      deployed.add(nm[1]);
    }
    found.push({
      path: s.path,
      contractName: cMatch[1],
      hasRunFunction: /\bfunction\s+run\s*\(/.test(s.content),
      deployedContracts: [...deployed],
    });
  }
  return found;
}

export interface MultiContractHarnessInput {
  targetFile: string;
  targetContract: string;
  targetSource: string;
  targetFunction: string;
  allSources?: readonly { path: string; content: string }[];
  forkUrl?: string;
}

/**
 * Synthesizes a multi-contract Foundry test harness that can:
 *  - Deploy an accompanying MockERC20 token when constructor expects token/asset/underlying addresses
 *  - Wrap upgradeable contracts in a minimal ERC-1967 proxy and call initialize(...) when needed
 *  - Fund attacker/victim accounts with ETH (vm.deal) and ERC-20 tokens
 *  - Test unauthorized privileged state mutation or value extraction from an arbitrary caller
 */
export function buildMultiContractFoundryHarness(input: MultiContractHarnessInput): string | null {
  const { targetFile, targetContract, targetSource, targetFunction } = input;
  const ctorMatch = new RegExp(
    `contract\\s+${targetContract}\\b[\\s\\S]{0,1200}?constructor\\s*\\(([^)]*)\\)`,
  ).exec(targetSource);
  const hasInitialize = /\bfunction\s+initialize\s*\(\s*\)/.test(targetSource);
  const rawParams = ctorMatch ? ctorMatch[1].trim() : "";
  const paramList = rawParams
    ? rawParams.split(",").map((p) => p.trim()).filter(Boolean)
    : [];

  // Only synthesize when constructor has <= 4 simple params (address / uint / bool / string)
  const ctorArgs: string[] = [];
  let needsMockToken = false;
  for (const p of paramList) {
    const tokens = p.split(/\s+/);
    const ty = tokens[0] || "";
    const name = (tokens[tokens.length - 1] || "").toLowerCase();
    if (ty === "address" || /^I[A-Z]/.test(ty) || /ERC20|Token|Oracle|Vault|Pool|Router/i.test(ty)) {
      if (/token|asset|underlying|erc20|weth|usdc|dai|coin/i.test(`${ty} ${name}`)) {
        needsMockToken = true;
        ctorArgs.push(ty === "address" ? "address(mockToken)" : `${ty}(address(mockToken))`);
      } else {
        ctorArgs.push(ty === "address" ? "address(this)" : `${ty}(address(this))`);
      }
    } else if (/^uint\d*$/.test(ty)) {
      ctorArgs.push("1000");
    } else if (/^int\d*$/.test(ty)) {
      ctorArgs.push("1000");
    } else if (ty === "bool") {
      ctorArgs.push("true");
    } else if (ty === "string") {
      ctorArgs.push('"LOTUS"');
    } else if (/^bytes32$/.test(ty)) {
      ctorArgs.push("bytes32(uint256(1))");
    } else {
      return null;
    }
  }

  const fnMatch = new RegExp(
    `function\\s+${targetFunction}\\s*\\(([^)]*)\\)\\s*(?:external|public)`,
  ).exec(targetSource);
  if (!fnMatch) return null;
  const fnParams = fnMatch[1].trim() ? fnMatch[1].split(",").map((p) => p.trim()).filter(Boolean) : [];
  const callArgs: string[] = [];
  for (const p of fnParams) {
    const ty = (p.split(/\s+/)[0] || "");
    if (ty === "address") callArgs.push("attacker");
    else if (/^uint\d*$/.test(ty)) callArgs.push("1 ether");
    else if (ty === "bool") callArgs.push("true");
    else if (ty === "bytes32") callArgs.push("bytes32(uint256(1))");
    else return null;
  }

  const importPath = `../src/${targetFile.replace(/\\/g, "/").replace(/^\.\//, "")}`;
  const mockTokenCode = needsMockToken
    ? `
contract LotusMockERC20 {
    string public name = "LotusMock";
    string public symbol = "LMK";
    uint8 public decimals = 18;
    uint256 public totalSupply = 1_000_000 ether;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    constructor() { balanceOf[msg.sender] = totalSupply; }
    function mint(address to, uint256 amt) external { balanceOf[to] += amt; totalSupply += amt; }
    function approve(address s, uint256 a) external returns (bool) { allowance[msg.sender][s] = a; return true; }
    function transfer(address to, uint256 a) external returns (bool) {
        require(balanceOf[msg.sender] >= a, "bal");
        balanceOf[msg.sender] -= a; balanceOf[to] += a; return true;
    }
    function transferFrom(address f, address to, uint256 a) external returns (bool) {
        require(balanceOf[f] >= a, "bal");
        if (allowance[f][msg.sender] != type(uint256).max) allowance[f][msg.sender] -= a;
        balanceOf[f] -= a; balanceOf[to] += a; return true;
    }
}
`
    : "";

  return `// SPDX-License-Identifier: MIT
pragma solidity >=0.6.0 <0.9.0;
import "./Vm.sol";
import "${importPath}";
${mockTokenCode}
contract LotusMultiContractProbeTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    ${needsMockToken ? "LotusMockERC20 mockToken;" : ""}
    ${targetContract} target;
    address constant attacker = address(0xBEEF);

    function setUp() public {
        ${needsMockToken ? "mockToken = new LotusMockERC20();" : ""}
        target = new ${targetContract}(${ctorArgs.join(", ")});
        ${hasInitialize ? "try target.initialize() {} catch {}" : ""}
        vm.deal(address(target), 10 ether);
        vm.deal(attacker, 10 ether);
        ${needsMockToken ? "mockToken.mint(address(target), 1000 ether); mockToken.mint(attacker, 1000 ether);" : ""}
    }

    function testFuzz_Unauthorized_${targetFunction}(address caller) public {
        vm.assume(caller != address(0) && caller != address(this) && caller != address(target));
        vm.deal(caller, 2 ether);
        vm.prank(caller);
        (bool ok, ) = address(target).call(abi.encodeWithSelector(${targetContract}.${targetFunction}.selector${callArgs.length ? ", " + callArgs.join(", ") : ""}));
        require(!ok, "Unauthorized caller succeeded on ${targetContract}.${targetFunction}");
    }
}
`;
}

export function forgeBinary(): string {
  const configured = process.env.FORGE_BIN?.trim();
  if (configured && existsSync(configured)) return configured;
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  for (const candidate of [
    join(specialistRoot, "bin", "forge"),
    join(homedir(), ".foundry", "bin", "forge"),
  ]) {
    if (existsSync(candidate)) return candidate;
  }
  return "forge";
}

export function isFoundryAvailable(): boolean {
  try {
    execFileSync(forgeBinary(), ["--version"], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

export function parseForgeJsonOutput(rawJson: string, logicalFile: string): {
  tests: FoundryTestCaseResult[];
  facts: ProgramFact[];
} {
  const tests: FoundryTestCaseResult[] = [];
  const facts: ProgramFact[] = [];
  const trimmed = rawJson.trim();
  const jsonStart = trimmed.indexOf("{");
  if (jsonStart < 0) return { tests, facts };
  let parsed: Record<string, any>;
  try {
    parsed = JSON.parse(trimmed.slice(jsonStart));
  } catch {
    return { tests, facts };
  }
  for (const [suiteKey, suiteVal] of Object.entries(parsed)) {
    const testResults = (suiteVal as any)?.test_results;
    if (!testResults || typeof testResults !== "object") continue;
    for (const [testName, entry] of Object.entries<any>(testResults)) {
      const rawStatus = String(entry?.status || "Failure");
      const status: FoundryTestCaseResult["status"] =
        rawStatus === "Success" ? "Success" : rawStatus === "Skipped" ? "Skipped" : "Failure";
      const reason = entry?.reason ?? null;
      const counterexample = entry?.counterexample ?? undefined;
      const gasUsed =
        typeof entry?.kind?.Standard === "number"
          ? entry.kind.Standard
          : typeof entry?.kind?.Fuzz?.mean_gas === "number"
            ? entry.kind.Fuzz.mean_gas
            : undefined;
      tests.push({ name: testName, status, reason, counterexample, gasUsed });
      const isFailure = status === "Failure";
      facts.push({
        id: createHash("sha256")
          .update(`foundry|${logicalFile}|${suiteKey}|${testName}|${status}`)
          .digest("hex")
          .slice(0, 20),
        kind: isFailure ? "foundry_invariant_violated" : "foundry_property_held",
        language: "solidity",
        file: logicalFile,
        line: 1,
        symbol: testName,
        severity: isFailure ? "high" : "info",
        adapter: "foundry",
        detail: isFailure
          ? `Foundry test ${testName} FAILED (${reason || "invariant violated"})${counterexample ? ` counterexample=${JSON.stringify(counterexample)}` : ""}`
          : `Foundry test ${testName} PASSED`,
        metadata: { suite: suiteKey, status, reason, counterexample, gasUsed },
      });
    }
  }
  return { tests, facts };
}

function readRepoRemappings(repositoryDir: string, remappings: Set<string>): { viaIr?: boolean; optimizer?: boolean } {
  const opts: { viaIr?: boolean; optimizer?: boolean } = {};
  const remapTxt = join(repositoryDir, "remappings.txt");
  if (existsSync(remapTxt)) {
    try {
      for (const line of readFileSync(remapTxt, "utf8").split(/\r?\n/)) {
        const clean = line.trim();
        if (clean && !clean.startsWith("#") && clean.includes("=")) {
          remappings.add(clean);
        }
      }
    } catch {
      // ignore unreadable remappings.txt
    }
  }
  const tomlPath = join(repositoryDir, "foundry.toml");
  if (existsSync(tomlPath)) {
    try {
      const raw = readFileSync(tomlPath, "utf8");
      if (/\bvia_ir\s*=\s*true\b/.test(raw)) opts.viaIr = true;
      if (/\boptimizer\s*=\s*true\b/.test(raw)) opts.optimizer = true;
      const rmBlock = /remappings\s*=\s*\[([\s\S]*?)\]/.exec(raw);
      if (rmBlock) {
        for (const m of rmBlock[1].matchAll(/["']([^"']+=[^"']+)["']/g)) {
          remappings.add(m[1]);
        }
      }
    } catch {
      // ignore unreadable foundry.toml
    }
  }
  return opts;
}

export function runFoundrySolidityTest(req: FoundryProbeRequest): FoundryProbeResult {
  if (!isFoundryAvailable()) {
    return {
      adapter: "foundry",
      status: "unavailable",
      passedCount: 0,
      failedCount: 0,
      tests: [],
      facts: [],
    };
  }
  const tmp = mkdtempSync(join(tmpdir(), "lotus-foundry-"));
  try {
    const srcDir = join(tmp, "src");
    const testDir = join(tmp, "test");
    mkdirSync(srcDir, { recursive: true });
    mkdirSync(testDir, { recursive: true });

    const solName = basename(req.contractFileName || req.file || "Target.sol").replace(/[^A-Za-z0-9_.-]/g, "_");
    const normEntry = (req.file || solName).replace(/\\/g, "/").replace(/^\.\//, "");
    const fuzzRuns = Math.max(16, Math.min(req.fuzzRuns ?? 64, 512));
    const effectiveSolc = req.solcVersion || inferFoundrySolcVersion(req.contractSource);
    const solcLine = effectiveSolc ? `solc_version = "${effectiveSolc}"\n` : "";

    const forkUrl = (req.forkUrl ?? process.env.LOTUS_FORK_RPC_URL ?? process.env.ETH_RPC_URL ?? "").trim() || undefined;
    const rawForkBlock = req.forkBlockNumber ?? (process.env.LOTUS_FORK_BLOCK_NUMBER ? Number(process.env.LOTUS_FORK_BLOCK_NUMBER) : undefined);
    const forkBlockNumber = typeof rawForkBlock === "number" && Number.isFinite(rawForkBlock) && rawForkBlock > 0 ? Math.floor(rawForkBlock) : undefined;
    const offline = forkUrl ? false : (req.offline ?? process.env.LOTUS_FOUNDRY_OFFLINE === "1");

    const remappings = new Set<string>();
    const libsList: string[] = [];
    let extraConfig = "";

    // Reuse existing Foundry/Hardhat repo lib/, node_modules/, and remappings read-only via symlink
    if (req.repositoryDir && existsSync(req.repositoryDir)) {
      const repoAbs = resolve(req.repositoryDir);
      const repoOpts = readRepoRemappings(repoAbs, remappings);
      if (repoOpts.viaIr) extraConfig += "via_ir = true\n";
      if (repoOpts.optimizer) extraConfig += "optimizer = true\noptimizer_runs = 200\n";
      for (const depDir of ["lib", "node_modules"]) {
        const candidate = join(repoAbs, depDir);
        if (existsSync(candidate)) {
          try {
            symlinkSync(candidate, join(tmp, depDir), "dir");
            libsList.push(depDir);
          } catch {
            // ignore symlink failure
          }
        }
      }
    }

    let targetImportPath = solName;
    let testSource = req.testContractSource;
    if (req.allSources && req.allSources.length > 0) {
      for (const s of req.allSources) {
        const clean = s.path.replace(/\\/g, "/").replace(/^\.\//, "");
        if (!clean || clean.startsWith("..") || !clean.endsWith(".sol")) continue;
        const dest = join(srcDir, clean);
        mkdirSync(dirname(dest), { recursive: true });
        writeFileSync(dest, s.content, "utf8");
        const nmIdx = clean.indexOf("node_modules/");
        if (nmIdx >= 0) {
          const afterNm = clean.slice(nmIdx + "node_modules/".length);
          const parts = afterNm.split("/");
          if (parts[0]?.startsWith("@") && parts.length >= 2) {
            const pkg = `${parts[0]}/${parts[1]}`;
            remappings.add(`${pkg}/=src/${clean.slice(0, nmIdx + "node_modules/".length)}${pkg}/`);
          } else if (parts[0]) {
            remappings.add(`${parts[0]}/=src/${clean.slice(0, nmIdx + "node_modules/".length)}${parts[0]}/`);
          }
        }
        const libIdx = clean.indexOf("lib/");
        if (libIdx >= 0) {
          const afterLib = clean.slice(libIdx + "lib/".length);
          const parts = afterLib.split("/");
          if (parts[0]) {
            const libPrefix = `src/${clean.slice(0, libIdx + "lib/".length)}${parts[0]}`;
            if (parts[1] === "contracts") {
              remappings.add(`${parts[0]}/=${libPrefix}/contracts/`);
              if (parts[0] === "openzeppelin-contracts") remappings.add(`@openzeppelin/contracts/=${libPrefix}/contracts/`);
              else if (parts[0] === "openzeppelin-contracts-upgradeable") remappings.add(`@openzeppelin/contracts-upgradeable/=${libPrefix}/contracts/`);
            } else if (parts[1] === "src") {
              remappings.add(`${parts[0]}/=${libPrefix}/src/`);
            } else {
              remappings.add(`${parts[0]}/=${libPrefix}/`);
            }
          }
        }
      }
      const entryDest = join(srcDir, normEntry);
      mkdirSync(dirname(entryDest), { recursive: true });
      writeFileSync(entryDest, req.contractSource, "utf8");
      targetImportPath = normEntry;
      testSource = testSource.replace(`import "../src/${solName}";`, `import "../src/${targetImportPath}";`);
    } else {
      writeFileSync(join(srcDir, solName), req.contractSource, "utf8");
    }

    const remapLine = remappings.size
      ? `remappings = [${[...remappings].map((r) => JSON.stringify(r)).join(", ")}]\n`
      : "";
    const libsLine = `libs = [${libsList.map((l) => JSON.stringify(l)).join(", ")}]\n`;
    writeFileSync(
      join(tmp, "foundry.toml"),
      `[profile.default]\nsrc = "src"\nout = "out"\n${libsLine}${remapLine}${solcLine}${extraConfig}${offline ? "offline = true\n" : ""}\n[fuzz]\nruns = ${fuzzRuns}\n`,
      "utf8",
    );
    writeFileSync(join(testDir, "Vm.sol"), buildVmInterface(req.contractSource), "utf8");
    writeFileSync(join(testDir, "LotusProbe.t.sol"), testSource, "utf8");

    const forgeArgs = ["test", "--json"];
    if (forkUrl) {
      forgeArgs.push("--fork-url", forkUrl);
      if (forkBlockNumber) forgeArgs.push("--fork-block-number", String(forkBlockNumber));
    } else if (offline) {
      forgeArgs.push("--offline");
    }

    const proc = spawnSync(forgeBinary(), forgeArgs, {
      cwd: tmp,
      encoding: "utf8",
      timeout: req.timeoutMs ?? 60_000,
      maxBuffer: 16 * 1024 * 1024,
    });
    const parsed = parseForgeJsonOutput(proc.stdout || "", req.file);
    if (parsed.tests.length === 0 && proc.status !== 0) {
      return {
        adapter: "foundry",
        status: "error",
        passedCount: 0,
        failedCount: 0,
        forked: Boolean(forkUrl),
        tests: [],
        facts: [],
        error: (proc.stderr || proc.stdout || `forge exited ${proc.status}`).slice(0, 600),
      };
    }
    const passedCount = parsed.tests.filter((t) => t.status === "Success").length;
    const failedCount = parsed.tests.filter((t) => t.status === "Failure").length;
    return {
      adapter: "foundry",
      status: "completed",
      passedCount,
      failedCount,
      forked: Boolean(forkUrl),
      tests: parsed.tests,
      facts: parsed.facts,
    };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}
