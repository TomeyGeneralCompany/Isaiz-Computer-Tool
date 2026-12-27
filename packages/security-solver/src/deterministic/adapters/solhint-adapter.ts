/**
 * Solhint Solidity Security Linting Adapter.
 */
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { FactSeverity, ProgramFact } from "../program-facts";

export interface SolhintLintRequest {
  file: string;
  source: string;
  timeoutMs?: number;
}

export interface SolhintLintResult {
  adapter: "solhint";
  status: "completed" | "unavailable" | "error";
  facts: ProgramFact[];
  error?: string;
}

const SOLHINT_SECURITY_CONFIG = {
  rules: {
    "reentrancy": "error",
    "avoid-tx-origin": "error",
    "avoid-suicide": "error",
    "avoid-throw": "warn",
    "avoid-sha3": "warn",
    "avoid-low-level-calls": "warn",
    "avoid-call-value": "warn",
    "check-send-result": "error",
    "func-visibility": ["error", { ignoreConstructors: true }],
    "state-visibility": "warn",
    "not-rely-on-time": "warn",
    "not-rely-on-block-hash": "warn",
    "multiple-sends": "warn",
    "no-inline-assembly": "warn",
  },
};

export function solhintBinary(): string {
  const configured = process.env.SOLHINT_BIN?.trim();
  if (configured && existsSync(configured)) return configured;
  const root = process.env.PROJECT_ROOT || process.cwd();
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  for (const candidate of [
    join(root, "node_modules", ".bin", "solhint"),
    join(root, "scripts", "solidity-validation-tools", "node_modules", ".bin", "solhint"),
    join(specialistRoot, "bin", "solhint"),
  ]) {
    if (existsSync(candidate)) return candidate;
  }
  return "solhint";
}

export function isSolhintAvailable(): boolean {
  try { execFileSync(solhintBinary(), ["--version"], { stdio: "ignore", timeout: 4000 }); return true; } catch { return false; }
}

export function parseSolhintJsonOutput(rawJson: string, logicalFile: string): ProgramFact[] {
  const facts: ProgramFact[] = [];
  const trimmed = rawJson.trim();
  const arrStart = trimmed.indexOf("[");
  if (arrStart < 0) return facts;
  let parsed: any[];
  try { parsed = JSON.parse(trimmed.slice(arrStart)); } catch { return facts; }
  if (!Array.isArray(parsed)) return facts;
  for (const item of parsed) {
    if (!item || typeof item !== "object" || !item.ruleId) continue;
    const rule = String(item.ruleId);
    const sevStr = String(item.severity || "Warning").toLowerCase();
    const severity: FactSeverity = sevStr === "error" ? "high" : "medium";
    const line = typeof item.line === "number" && item.line > 0 ? item.line : 1;
    facts.push({
      id: createHash("sha256").update(`solhint|${logicalFile}|${line}|${rule}`).digest("hex").slice(0, 20),
      kind: "static_finding",
      language: "solidity",
      file: logicalFile,
      line,
      severity,
      adapter: "solhint",
      detail: `[solhint:${rule}] ${String(item.message || rule).slice(0, 260)}`,
      metadata: { rule, rawSeverity: item.severity },
    });
  }
  return facts;
}

export function runSolhintSecurityLint(req: SolhintLintRequest): SolhintLintResult {
  if (!isSolhintAvailable()) return { adapter: "solhint", status: "unavailable", facts: [] };
  const tmp = mkdtempSync(join(tmpdir(), "lotus-solhint-"));
  try {
    const cfgPath = join(tmp, ".solhint.json");
    writeFileSync(cfgPath, JSON.stringify(SOLHINT_SECURITY_CONFIG, null, 2), "utf8");
    const normEntry = (req.file || "Target.sol").replace(/\\/g, "/").replace(/^\.\//, "");
    const targetPath = join(tmp, normEntry);
    mkdirSync(dirname(targetPath), { recursive: true });
    writeFileSync(targetPath, req.source, "utf8");
    const proc = spawnSync(solhintBinary(), ["-c", cfgPath, "-f", "json", targetPath], {
      cwd: tmp, encoding: "utf8", timeout: req.timeoutMs ?? 20_000, maxBuffer: 8 * 1024 * 1024,
    });
    const facts = parseSolhintJsonOutput(proc.stdout || "", req.file);
    if (facts.length === 0 && proc.status !== 0 && proc.status !== 1) {
      return { adapter: "solhint", status: "error", facts: [], error: (proc.stderr || proc.stdout || `solhint exited ${proc.status}`).slice(0, 500) };
    }
    return { adapter: "solhint", status: "completed", facts };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}
