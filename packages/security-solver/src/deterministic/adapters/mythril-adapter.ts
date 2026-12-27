/**
 * Mythril EVM Symbolic Execution Adapter for LOTUS.
 * Multi-file workspace staging, npm/Foundry remappings (`--solc-json`), and pragma-derived `--solv`.
 */
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { FactSeverity, ProgramFact } from "../program-facts";

export interface MythrilAnalysisRequest {
  file: string;
  contractSource: string;
  allSources?: ReadonlyArray<{ path: string; content: string }>;
  solv?: string;
  executionTimeoutSec?: number;
  maxDepth?: number;
  timeoutMs?: number;
}

export interface MythrilAnalysisResult {
  adapter: "mythril";
  status: "completed" | "unavailable" | "error";
  issuesCount: number;
  facts: ProgramFact[];
  error?: string;
}

function mythBinary(): string {
  const configured = process.env.MYTHRIL_BIN?.trim();
  if (configured && existsSync(configured)) return configured;
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  const pathFile = join(specialistRoot, "mythril-path.txt");
  if (existsSync(pathFile)) {
    try {
      const recorded = readFileSync(pathFile, "utf8").trim();
      if (recorded && existsSync(recorded)) return recorded;
    } catch {}
  }
  const isolated = join(specialistRoot, "mythril", "bin", "myth");
  if (existsSync(isolated)) return isolated;
  return configured || "myth";
}

export function isMythrilAvailable(): boolean {
  try { execFileSync(mythBinary(), ["version"], { stdio: "ignore", timeout: 8000 }); return true; } catch { return false; }
}

export function inferMythrilSolcVersion(source: string): string | undefined {
  const m = /\bpragma\s+solidity\s+([^;]+);/i.exec(source);
  if (!m) return undefined;
  const p = m[1].trim();
  const exact = /^(?:=\s*)?(0\.\d+\.\d+)(?:\s|$)/.exec(p);
  if (exact) return exact[1];
  if (/\b0\.4\./.test(p)) return "0.4.26";
  if (/\b0\.5\./.test(p)) return "0.5.17";
  if (/\b0\.6\./.test(p)) return "0.6.12";
  if (/\b0\.7\./.test(p)) return "0.7.6";
  const m08 = /0\.8\.(\d+)/.exec(p);
  if (m08) {
    const patch = Number(m08[1]);
    if (patch <= 4) return "0.8.4";
    if (patch <= 19) return "0.8.19";
    if (patch <= 23) return "0.8.20";
    return "0.8.24";
  }
  return undefined;
}

function mapMythrilSeverity(raw: unknown): FactSeverity {
  const s = String(raw || "medium").toLowerCase();
  if (s === "high" || s === "critical") return "high";
  if (s === "low") return "low";
  return "medium";
}

export function parseMythrilJsonOutput(rawJson: string, logicalFile: string): ProgramFact[] {
  const facts: ProgramFact[] = [];
  const trimmed = rawJson.trim();
  const idx = trimmed.indexOf("{");
  if (idx < 0) return facts;
  let parsed: any;
  try { parsed = JSON.parse(trimmed.slice(idx)); } catch { return facts; }
  for (const issue of Array.isArray(parsed?.issues) ? parsed.issues : []) {
    const swcId = String(issue["swc-id"] || issue.swcID || "SWC-000");
    const title = String(issue.title || "Mythril symbolic issue");
    const line = Number(issue.lineno || 1);
    const fnName = typeof issue.function === "string" ? issue.function : undefined;
    const contract = typeof issue.contract === "string" ? issue.contract : undefined;
    const symbol = contract && fnName ? `${contract}.${fnName}` : fnName || contract;
    facts.push({
      id: createHash("sha256").update(`mythril|${logicalFile}|${swcId}|${line}|${symbol || ""}|${title}`).digest("hex").slice(0, 20),
      kind: "symbolic_finding",
      language: "solidity",
      file: logicalFile,
      line,
      symbol,
      severity: mapMythrilSeverity(issue.severity),
      adapter: "mythril",
      detail: `Mythril [SWC-${swcId.replace(/^SWC-/i, "")}] ${title}${symbol ? ` in ${symbol}` : ""}`,
      metadata: { swcId: `SWC-${swcId.replace(/^SWC-/i, "")}`, title, contract, function: fnName, address: issue.address, txSequence: issue.tx_sequence },
    });
  }
  return facts;
}

export function runMythrilSymbolicAnalysis(req: MythrilAnalysisRequest): MythrilAnalysisResult {
  if (!isMythrilAvailable()) return { adapter: "mythril", status: "unavailable", issuesCount: 0, facts: [] };
  const tmp = mkdtempSync(join(tmpdir(), "lotus-mythril-"));
  try {
    const normEntry = (req.file || "Target.sol").replace(/\\/g, "/").replace(/^\.\//, "");
    const remappings = new Set<string>();
    if (req.allSources && req.allSources.length > 0) {
      for (const s of req.allSources) {
        const clean = s.path.replace(/\\/g, "/").replace(/^\.\//, "");
        if (!clean || clean.startsWith("..") || !clean.endsWith(".sol")) continue;
        const dest = join(tmp, clean);
        mkdirSync(dirname(dest), { recursive: true });
        writeFileSync(dest, s.content, "utf8");
        const nmIdx = clean.indexOf("node_modules/");
        if (nmIdx >= 0) {
          const parts = clean.slice(nmIdx + "node_modules/".length).split("/");
          if (parts[0]?.startsWith("@") && parts.length >= 2) {
            const pkg = `${parts[0]}/${parts[1]}`;
            remappings.add(`${pkg}/=${join(tmp, clean.slice(0, nmIdx + "node_modules/".length), pkg)}/`);
          } else if (parts[0]) {
            remappings.add(`${parts[0]}/=${join(tmp, clean.slice(0, nmIdx + "node_modules/".length), parts[0])}/`);
          }
        }
        const libIdx = clean.indexOf("lib/");
        if (libIdx >= 0) {
          const parts = clean.slice(libIdx + "lib/".length).split("/");
          if (parts[0]) {
            const baseLib = join(tmp, clean.slice(0, libIdx + "lib/".length), parts[0]);
            if (parts[1] === "contracts") {
              remappings.add(`${parts[0]}/=${join(baseLib, "contracts")}/`);
              if (parts[0] === "openzeppelin-contracts") remappings.add(`@openzeppelin/contracts/=${join(baseLib, "contracts")}/`);
              else if (parts[0] === "openzeppelin-contracts-upgradeable") remappings.add(`@openzeppelin/contracts-upgradeable/=${join(baseLib, "contracts")}/`);
            } else if (parts[1] === "src") {
              remappings.add(`${parts[0]}/=${join(baseLib, "src")}/`);
            } else {
              remappings.add(`${parts[0]}/=${baseLib}/`);
            }
          }
        }
      }
    }
    const solPath = join(tmp, normEntry);
    mkdirSync(dirname(solPath), { recursive: true });
    writeFileSync(solPath, req.contractSource, "utf8");

    const args = [
      "analyze", solPath, "-o", "json",
      "--execution-timeout", String(Math.max(5, Math.min(req.executionTimeoutSec ?? 25, 120))),
      "--max-depth", String(Math.max(4, Math.min(req.maxDepth ?? 16, 64))),
    ];
    const solv = req.solv || inferMythrilSolcVersion(req.contractSource);
    if (solv) args.push("--solv", solv);
    if (remappings.size > 0) {
      const solcJsonPath = join(tmp, "solc-remappings.json");
      writeFileSync(solcJsonPath, JSON.stringify({ remappings: [...remappings] }, null, 2), "utf8");
      args.push("--solc-json", solcJsonPath);
    }

    const proc = spawnSync(mythBinary(), args, { cwd: tmp, encoding: "utf8", timeout: req.timeoutMs ?? 90_000, maxBuffer: 16 * 1024 * 1024 });
    const rawOut = proc.stdout || "";
    const jsonIdx = rawOut.indexOf("{");
    if (jsonIdx >= 0) {
      try {
        const parsedRaw = JSON.parse(rawOut.slice(jsonIdx));
        if (parsedRaw && parsedRaw.success === false && parsedRaw.error) {
          return { adapter: "mythril", status: "error", issuesCount: 0, facts: [], error: String(parsedRaw.error).slice(0, 600) };
        }
      } catch {}
    }
    const facts = parseMythrilJsonOutput(rawOut, req.file);
    if (facts.length === 0 && proc.status !== 0 && !rawOut.includes('"issues"')) {
      return { adapter: "mythril", status: "error", issuesCount: 0, facts: [], error: (proc.stderr || rawOut || `myth exited ${proc.status}`).slice(0, 600) };
    }
    return { adapter: "mythril", status: "completed", issuesCount: facts.length, facts };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}
