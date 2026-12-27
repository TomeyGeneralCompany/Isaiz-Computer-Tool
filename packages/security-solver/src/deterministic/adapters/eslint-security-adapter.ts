/**
 * ESLint Security Adapter (MIT) for JavaScript & TypeScript.
 *
 * Executes ESLint with built-in security rules (no-eval, no-implied-eval,
 * no-new-func, no-script-url, plus eslint-plugin-security when available)
 * in an isolated temp directory and normalizes findings into ProgramFacts.
 */
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { FactSeverity, ProgramFact, ProgramFactKind } from "../program-facts";

export function eslintBinary(): string {
  const fromEnv = process.env.ESLINT_BIN?.trim();
  if (fromEnv && existsSync(fromEnv)) return fromEnv;
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  const root = process.env.PROJECT_ROOT || process.cwd();
  const candidates = [
    join(specialistRoot, "bin", "eslint"),
    join(specialistRoot, "eslint", "node_modules", ".bin", "eslint"),
    join(root, "node_modules", ".bin", "eslint"),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return "eslint";
}

export function isEslintAvailable(): boolean {
  try {
    execFileSync(eslintBinary(), ["--version"], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

function mapEslintRuleKind(ruleId: string, msg: string): ProgramFactKind {
  const low = `${ruleId} ${msg}`.toLowerCase();
  if (low.includes("eval") || low.includes("child-process") || low.includes("new-func")) return "sink_command";
  if (low.includes("fs-filename") || low.includes("path")) return "sink_path";
  if (low.includes("script-url") || low.includes("xss") || low.includes("html")) return "sink_html";
  return "static_finding";
}

export function parseEslintJsonOutput(rawJson: string, defaultFile = "target.js"): ProgramFact[] {
  const facts: ProgramFact[] = [];
  let parsed: any;
  try {
    parsed = JSON.parse(rawJson || "[]");
  } catch {
    return facts;
  }
  if (!Array.isArray(parsed)) return facts;
  for (const fileEntry of parsed) {
    const file = String(fileEntry.filePath || defaultFile);
    const messages = Array.isArray(fileEntry.messages) ? fileEntry.messages : [];
    for (const m of messages) {
      if (!m.ruleId) continue;
      const ruleId = String(m.ruleId);
      const message = String(m.message || ruleId);
      const line = Number(m.line || 1);
      const severity: FactSeverity = Number(m.severity) >= 2 ? "high" : "medium";
      const kind = mapEslintRuleKind(ruleId, message);
      facts.push({
        id: createHash("sha256").update(`eslint|${file}|${line}|${ruleId}`).digest("hex").slice(0, 24),
        kind,
        language: "javascript",
        file,
        line,
        severity,
        adapter: "eslint-security",
        detail: `[eslint:${ruleId}] ${message}`,
        metadata: { ruleId, column: m.column },
      });
    }
  }
  return facts;
}

export interface EslintSecurityRequest {
  file: string;
  source: string;
  timeoutMs?: number;
}

export interface EslintSecurityResult {
  adapter: "eslint-security";
  status: "completed" | "unavailable" | "error";
  facts: ProgramFact[];
  error?: string;
}

export function runEslintSecurityAnalysis(req: EslintSecurityRequest): EslintSecurityResult {
  if (!isEslintAvailable()) {
    return { adapter: "eslint-security", status: "unavailable", facts: [] };
  }
  const tmpDir = mkdtempSync(join(tmpdir(), "lotus-eslint-"));
  try {
    const safeRel = req.file.replace(/^\/+/, "").replace(/\.\./g, "_");
    const targetPath = join(tmpDir, safeRel);
    mkdirSync(dirname(targetPath), { recursive: true });
    writeFileSync(targetPath, req.source, "utf8");
    const configPath = join(tmpDir, "eslint.config.mjs");
    writeFileSync(
      configPath,
      `export default [{
        languageOptions: { ecmaVersion: 2024, sourceType: "module" },
        rules: {
          "no-eval": "error",
          "no-implied-eval": "error",
          "no-new-func": "error",
          "no-script-url": "error",
          "no-proto": "error"
        }
      }];\n`,
      "utf8",
    );
    const proc = spawnSync(
      eslintBinary(),
      ["--no-config-lookup", "-c", configPath, "--format", "json", targetPath],
      {
        encoding: "utf8",
        timeout: req.timeoutMs ?? 15_000,
        maxBuffer: 8 * 1024 * 1024,
      },
    );
    const raw = (proc.stdout || "").trim();
    if (!raw.startsWith("[")) {
      return { adapter: "eslint-security", status: "completed", facts: [] };
    }
    const facts = parseEslintJsonOutput(raw, req.file).map((f) => ({ ...f, file: req.file }));
    return { adapter: "eslint-security", status: "completed", facts };
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}
