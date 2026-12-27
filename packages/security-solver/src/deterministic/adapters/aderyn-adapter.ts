/**
 * Cyfrin Aderyn Solidity Static Analysis Adapter (compilation-independent Rust AST).
 */
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { FactSeverity, ProgramFact } from "../program-facts";

export interface AderynAnalysisRequest {
  file: string;
  source: string;
  allSources?: ReadonlyArray<{ path: string; content: string }>;
  timeoutMs?: number;
}

export interface AderynAnalysisResult {
  adapter: "aderyn";
  status: "completed" | "unavailable" | "error";
  facts: ProgramFact[];
  error?: string;
}

export function aderynBinary(): string {
  const configured = process.env.ADERYN_BIN?.trim();
  if (configured && existsSync(configured)) return configured;
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  for (const candidate of [
    join(specialistRoot, "bin", "aderyn"),
    join(homedir(), ".cyfrin", "bin", "aderyn"),
    join(homedir(), ".cargo", "bin", "aderyn"),
  ]) {
    if (existsSync(candidate)) return candidate;
  }
  return "aderyn";
}

export function isAderynAvailable(): boolean {
  try {
    execFileSync(aderynBinary(), ["--version"], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

export function parseAderynJsonOutput(rawJson: string, fallbackFile: string): ProgramFact[] {
  const facts: ProgramFact[] = [];
  const trimmed = rawJson.trim();
  const jsonStart = trimmed.indexOf("{");
  if (jsonStart < 0) return facts;
  let parsed: any;
  try { parsed = JSON.parse(trimmed.slice(jsonStart)); } catch { return facts; }

  const sections: Array<{ key: string; severity: FactSeverity }> = [
    { key: "high_issues", severity: "high" },
    { key: "medium_issues", severity: "medium" },
    { key: "low_issues", severity: "low" },
    { key: "nc_issues", severity: "info" },
  ];
  for (const { key, severity } of sections) {
    const issues = parsed?.[key]?.issues;
    if (!Array.isArray(issues)) continue;
    for (const issue of issues) {
      const detector = String(issue.detector_name || issue.title || "aderyn-detector");
      const title = String(issue.title || detector);
      const description = String(issue.description || "").slice(0, 260);
      const instances = Array.isArray(issue.instances) ? issue.instances : [];
      for (const inst of instances) {
        const relPath = String(inst.contract_path || fallbackFile).replace(/\\/g, "/").replace(/^src\//, "");
        const line = typeof inst.line_no === "number" && inst.line_no > 0 ? inst.line_no : 1;
        facts.push({
          id: createHash("sha256").update(`aderyn|${relPath}|${line}|${detector}`).digest("hex").slice(0, 20),
          kind: "static_finding",
          language: "solidity",
          file: relPath,
          line,
          severity,
          adapter: "aderyn",
          detail: `[aderyn:${detector}] ${title}${description ? ` — ${description}` : ""}`,
          metadata: { detector, title, section: key, src: inst.src, hint: inst.hint },
        });
      }
    }
  }
  return facts;
}

export function runAderynSolidityAnalysis(req: AderynAnalysisRequest): AderynAnalysisResult {
  if (!isAderynAvailable()) return { adapter: "aderyn", status: "unavailable", facts: [] };
  const tmp = mkdtempSync(join(tmpdir(), "lotus-aderyn-"));
  try {
    const srcDir = join(tmp, "src");
    mkdirSync(srcDir, { recursive: true });
    writeFileSync(join(tmp, "foundry.toml"), '[profile.default]\nsrc = "src"\nout = "out"\nlibs = []\n', "utf8");
    const normEntry = (req.file || "Target.sol").replace(/\\/g, "/").replace(/^\.\//, "");
    const files = req.allSources && req.allSources.length > 0 ? req.allSources : [{ path: normEntry, content: req.source }];
    for (const s of files) {
      const clean = s.path.replace(/\\/g, "/").replace(/^\.\//, "");
      if (!clean || clean.startsWith("..") || !clean.endsWith(".sol")) continue;
      const dest = join(srcDir, clean);
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, s.content, "utf8");
    }
    const entryDest = join(srcDir, normEntry);
    mkdirSync(dirname(entryDest), { recursive: true });
    writeFileSync(entryDest, req.source, "utf8");

    const reportPath = join(tmp, "report.json");
    const proc = spawnSync(aderynBinary(), [tmp, "--output", reportPath, "--no-snippets"], {
      cwd: tmp, encoding: "utf8", timeout: req.timeoutMs ?? 60_000, maxBuffer: 16 * 1024 * 1024,
    });
    if (!existsSync(reportPath)) {
      return { adapter: "aderyn", status: "error", facts: [], error: (proc.stderr || proc.stdout || `aderyn exited ${proc.status}`).slice(0, 500) };
    }
    return { adapter: "aderyn", status: "completed", facts: parseAderynJsonOutput(readFileSync(reportPath, "utf8"), normEntry) };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}
