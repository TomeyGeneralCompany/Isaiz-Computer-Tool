/**
 * Foundry (forge, MIT/Apache-2.0) Solidity stateful fuzzing & invariant testing adapter.
 *
 * Synthesizes an isolated temporary Foundry workspace (zero network dependencies —
 * uses Foundry's built-in Vm cheatcode precompile at 0x7109709ECfa91a80626fF3989D68f67F5b1DD12D),
 * executes `forge test --json --fuzz-runs <N>`, and normalizes results into LOTUS ProgramFacts.
 */
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import type { ProgramFact } from "../program-facts";

export interface FoundryProbeRequest {
  file: string;
  contractSource: string;
  contractFileName?: string;
  allSources?: ReadonlyArray<{ path: string; content: string }>;
  testContractSource: string;
  fuzzRuns?: number;
  solcVersion?: string;
  offline?: boolean;
  timeoutMs?: number;
}

export interface FoundryTestCaseResult {
  name: string;
  status: "Success" | "Failure" | "Skipped";
  reason?: string | null;
  counterexample?: unknown;
  gasUsed?: number;
}

export interface FoundryProbeResult {
  adapter: "foundry";
  status: "completed" | "unavailable" | "error";
  passedCount: number;
  failedCount: number;
  tests: FoundryTestCaseResult[];
  facts: ProgramFact[];
  error?: string;
}

function buildVmInterface(sourceCode: string): string {
  const m = /\bpragma\s+solidity\s+([^;]+);/i.exec(sourceCode);
  const pragma = m ? m[1].trim() : "";
  const isLegacy04 = /\b0\.4\./.test(pragma);
  const isLegacy05 = /\b0\.5\./.test(pragma);
  const pragmaLine = isLegacy04
    ? "pragma solidity >=0.4.18 <0.9.0;"
    : isLegacy05
      ? "pragma solidity >=0.5.0 <0.9.0;"
      : "pragma solidity >=0.6.0 <0.9.0;";
  const bytesArg = isLegacy04 ? "bytes" : "bytes calldata";
  return `// SPDX-License-Identifier: MIT
${pragmaLine}

interface Vm {
    function prank(address) external;
    function startPrank(address) external;
    function stopPrank() external;
    function deal(address who, uint256 newBalance) external;
    function warp(uint256) external;
    function roll(uint256) external;
    function expectRevert() external;
    function expectRevert(${bytesArg}) external;
    function assume(bool) external;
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
    const offline = req.offline ?? process.env.LOTUS_FOUNDRY_OFFLINE === "1";

    const remappings = new Set<string>();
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

    writeFileSync(
      join(tmp, "foundry.toml"),
      `[profile.default]\nsrc = "src"\nout = "out"\nlibs = []\n${remapLine}${solcLine}${offline ? "offline = true\n" : ""}\n[fuzz]\nruns = ${fuzzRuns}\n`,
      "utf8",
    );
    writeFileSync(join(testDir, "Vm.sol"), buildVmInterface(req.contractSource), "utf8");
    writeFileSync(join(testDir, "LotusProbe.t.sol"), testSource, "utf8");

    const forgeArgs = ["test", "--json", ...(offline ? ["--offline"] : [])];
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
      tests: parsed.tests,
      facts: parsed.facts,
    };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}
