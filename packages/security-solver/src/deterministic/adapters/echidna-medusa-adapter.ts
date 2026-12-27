/**
 * Trail of Bits Echidna & Crytic Medusa Stateful EVM Fuzzing Adapter.
 */
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { ProgramFact } from "../program-facts";

export interface StatefulFuzzRequest {
  file: string;
  source: string;
  allSources?: ReadonlyArray<{ path: string; content: string }>;
  contractName?: string;
  testLimit?: number;
  timeoutMs?: number;
}

export interface StatefulPropertyOutcome {
  name: string;
  passed: boolean;
  sequence?: string;
}

export interface StatefulFuzzResult {
  adapter: "echidna" | "medusa";
  status: "completed" | "unavailable" | "error";
  outcomes: StatefulPropertyOutcome[];
  facts: ProgramFact[];
  error?: string;
}

function findToolBinary(envKey: string, binName: string): string {
  const configured = process.env[envKey]?.trim();
  if (configured && existsSync(configured)) return configured;
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  for (const candidate of [
    join(specialistRoot, "bin", binName),
    join(homedir(), ".local", "bin", binName),
    join(homedir(), "go", "bin", binName),
  ]) {
    if (existsSync(candidate)) return candidate;
  }
  return binName;
}

export function echidnaBinary(): string { return findToolBinary("ECHIDNA_BIN", "echidna"); }
export function medusaBinary(): string { return findToolBinary("MEDUSA_BIN", "medusa"); }
export function isEchidnaAvailable(): boolean {
  try { execFileSync(echidnaBinary(), ["--version"], { stdio: "ignore", timeout: 4000 }); return true; } catch { return false; }
}
export function isMedusaAvailable(): boolean {
  try { execFileSync(medusaBinary(), ["--version"], { stdio: "ignore", timeout: 4000 }); return true; } catch { return false; }
}

export function parseEchidnaOutput(
  raw: string,
  logicalFile: string,
): { outcomes: StatefulPropertyOutcome[]; facts: ProgramFact[] } {
  const outcomes: StatefulPropertyOutcome[] = [];
  const facts: ProgramFact[] = [];
  const trimmed = raw.trim();
  const jsonIdx = trimmed.indexOf("{");
  if (jsonIdx >= 0) {
    try {
      const parsed = JSON.parse(trimmed.slice(jsonIdx));
      for (const t of Array.isArray(parsed?.tests) ? parsed.tests : []) {
        const name = String(t.name || "echidna_property");
        const passed = String(t.status || "").toLowerCase() === "passed";
        const seq = Array.isArray(t.transactions)
          ? t.transactions.map((tx: any) => `${tx.function || "call"}(${JSON.stringify(tx.arguments || [])})`).join(" -> ")
          : undefined;
        outcomes.push({ name, passed, sequence: seq });
        facts.push({
          id: createHash("sha256").update(`echidna|${logicalFile}|${name}|${passed}`).digest("hex").slice(0, 20),
          kind: passed ? "foundry_property_held" : "property_counterexample",
          language: "solidity",
          file: logicalFile,
          line: 1,
          symbol: name,
          severity: passed ? "info" : "high",
          adapter: "echidna",
          detail: passed
            ? `Echidna property ${name} HELD`
            : `Echidna falsified ${name}${seq ? ` via sequence: ${seq.slice(0, 220)}` : ""}`,
          metadata: { passed, sequence: seq },
        });
      }
      if (outcomes.length > 0) return { outcomes, facts };
    } catch {}
  }
  for (const line of trimmed.split(/\r?\n/)) {
    const m = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(passing|failed|falsified)/i.exec(line);
    if (!m) continue;
    const name = m[1];
    const passed = m[2].toLowerCase() === "passing";
    outcomes.push({ name, passed });
    facts.push({
      id: createHash("sha256").update(`echidna|${logicalFile}|${name}|${passed}`).digest("hex").slice(0, 20),
      kind: passed ? "foundry_property_held" : "property_counterexample",
      language: "solidity",
      file: logicalFile,
      line: 1,
      symbol: name,
      severity: passed ? "info" : "high",
      adapter: "echidna",
      detail: passed ? `Echidna property ${name} HELD` : `Echidna falsified ${name}`,
      metadata: { passed },
    });
  }
  return { outcomes, facts };
}

export function parseMedusaOutput(
  raw: string,
  logicalFile: string,
): { outcomes: StatefulPropertyOutcome[]; facts: ProgramFact[] } {
  const outcomes: StatefulPropertyOutcome[] = [];
  const facts: ProgramFact[] = [];
  for (const line of String(raw || "").split(/\r?\n/)) {
    const m = /\[(PASS(?:ED)?|FAIL(?:ED)?)\]\s+(?:Test:\s*)?([A-Za-z0-9_.:()]+)/i.exec(line);
    if (!m) continue;
    const passed = m[1].toUpperCase().startsWith("PASS");
    const name = m[2];
    outcomes.push({ name, passed });
    facts.push({
      id: createHash("sha256").update(`medusa|${logicalFile}|${name}|${passed}`).digest("hex").slice(0, 20),
      kind: passed ? "foundry_property_held" : "property_counterexample",
      language: "solidity",
      file: logicalFile,
      line: 1,
      symbol: name,
      severity: passed ? "info" : "high",
      adapter: "medusa",
      detail: passed ? `Medusa property ${name} HELD` : `Medusa falsified ${name}`,
      metadata: { passed },
    });
  }
  return { outcomes, facts };
}

function stageSources(tmp: string, file: string, source: string, allSources?: ReadonlyArray<{ path: string; content: string }>): string {
  const normEntry = (file || "Target.sol").replace(/\\/g, "/").replace(/^\.\//, "");
  const list = allSources && allSources.length > 0 ? allSources : [{ path: normEntry, content: source }];
  for (const s of list) {
    const clean = s.path.replace(/\\/g, "/").replace(/^\.\//, "");
    if (!clean || clean.startsWith("..") || !clean.endsWith(".sol")) continue;
    const dest = join(tmp, clean);
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, s.content, "utf8");
  }
  const entryDest = join(tmp, normEntry);
  mkdirSync(dirname(entryDest), { recursive: true });
  writeFileSync(entryDest, source, "utf8");
  return entryDest;
}

export function runEchidnaFuzz(req: StatefulFuzzRequest): StatefulFuzzResult {
  if (!isEchidnaAvailable()) return { adapter: "echidna", status: "unavailable", outcomes: [], facts: [] };
  const tmp = mkdtempSync(join(tmpdir(), "lotus-echidna-"));
  try {
    const targetPath = stageSources(tmp, req.file, req.source, req.allSources);
    const args = [targetPath, "--format", "json", "--test-limit", String(Math.max(100, Math.min(req.testLimit ?? 2000, 50_000)))];
    if (req.contractName) args.push("--contract", req.contractName);
    const proc = spawnSync(echidnaBinary(), args, { cwd: tmp, encoding: "utf8", timeout: req.timeoutMs ?? 90_000, maxBuffer: 16 * 1024 * 1024 });
    const parsed = parseEchidnaOutput((proc.stdout || "") + "\n" + (proc.stderr || ""), req.file);
    if (parsed.outcomes.length === 0 && proc.status !== 0) {
      return { adapter: "echidna", status: "error", outcomes: [], facts: [], error: (proc.stderr || proc.stdout || `echidna exited ${proc.status}`).slice(0, 500) };
    }
    return { adapter: "echidna", status: "completed", outcomes: parsed.outcomes, facts: parsed.facts };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

export function runMedusaFuzz(req: StatefulFuzzRequest): StatefulFuzzResult {
  if (!isMedusaAvailable()) return { adapter: "medusa", status: "unavailable", outcomes: [], facts: [] };
  const tmp = mkdtempSync(join(tmpdir(), "lotus-medusa-"));
  try {
    stageSources(tmp, req.file, req.source, req.allSources);
    writeFileSync(join(tmp, "medusa.json"), JSON.stringify({
      fuzzing: { workers: 2, testLimit: Math.max(100, Math.min(req.testLimit ?? 2000, 50_000)), targetContracts: req.contractName ? [req.contractName] : [] },
      compilation: { platform: "crytic-compile", platformConfig: { target: "." } },
    }, null, 2), "utf8");
    const proc = spawnSync(medusaBinary(), ["fuzz", "--config", join(tmp, "medusa.json")], { cwd: tmp, encoding: "utf8", timeout: req.timeoutMs ?? 90_000, maxBuffer: 16 * 1024 * 1024 });
    const parsed = parseMedusaOutput((proc.stdout || "") + "\n" + (proc.stderr || ""), req.file);
    if (parsed.outcomes.length === 0 && proc.status !== 0) {
      return { adapter: "medusa", status: "error", outcomes: [], facts: [], error: (proc.stderr || proc.stdout || `medusa exited ${proc.status}`).slice(0, 500) };
    }
    return { adapter: "medusa", status: "completed", outcomes: parsed.outcomes, facts: parsed.facts };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}
