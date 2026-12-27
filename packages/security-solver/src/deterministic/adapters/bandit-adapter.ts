/**
 * Python Security SAST Adapters: Bandit (Apache-2.0) & Ruff Security Rules (MIT).
 *
 * Runs `bandit -f json -r <dir>` and/or `ruff check --select S --output-format json <dir>`
 * on isolated temp snapshots and normalizes all findings into ProgramFact entries.
 */
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { FactSeverity, ProgramFact, ProgramFactKind } from "../program-facts";

function findPythonToolBin(name: "bandit" | "ruff", envVar: string): string {
  const fromEnv = process.env[envVar]?.trim();
  if (fromEnv && existsSync(fromEnv)) return fromEnv;
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  const candidates = [
    join(specialistRoot, "bin", name),
    join(specialistRoot, "python", "bin", name),
    join(process.env.PROJECT_ROOT || process.cwd(), ".venv-static", "bin", name),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return name;
}

export function banditBinary(): string {
  return findPythonToolBin("bandit", "BANDIT_BIN");
}

export function ruffBinary(): string {
  return findPythonToolBin("ruff", "RUFF_BIN");
}

export function isBanditAvailable(): boolean {
  try {
    execFileSync(banditBinary(), ["--version"], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

export function isRuffAvailable(): boolean {
  try {
    execFileSync(ruffBinary(), ["--version"], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

function mapPythonRuleToFactKind(ruleId: string, msg: string): ProgramFactKind {
  const low = `${ruleId} ${msg}`.toLowerCase();
  if (low.includes("sql") || low.includes("b608") || low.includes("s608")) return "sink_sql";
  if (low.includes("pickle") || low.includes("yaml") || low.includes("marshal") || low.includes("b301") || low.includes("b506") || low.includes("s301") || low.includes("s506")) {
    return "sink_deserialization";
  }
  if (low.includes("subprocess") || low.includes("shell") || low.includes("popen") || low.includes("exec") || low.includes("eval") || low.includes("b602") || low.includes("b605") || low.includes("s602") || low.includes("s605")) {
    return "sink_command";
  }
  if (low.includes("jinja") || low.includes("xss") || low.includes("mark_safe") || low.includes("b701") || low.includes("s701")) {
    return "sink_html";
  }
  if (low.includes("tarfile") || low.includes("extractall") || low.includes("path") || low.includes("b202") || low.includes("s202")) {
    return "sink_path";
  }
  return "static_finding";
}

function mapBanditSeverity(sev: string): FactSeverity {
  const s = sev.toLowerCase();
  if (s === "high" || s === "critical") return "high";
  if (s === "medium") return "medium";
  return "low";
}

export function parseBanditJsonOutput(rawJson: string, defaultFile = "target.py"): ProgramFact[] {
  const facts: ProgramFact[] = [];
  let parsed: any;
  try {
    parsed = JSON.parse(rawJson || "{}");
  } catch {
    return facts;
  }
  const results = Array.isArray(parsed?.results) ? parsed.results : [];
  for (const r of results) {
    const ruleId = String(r.test_id || "B000");
    const testName = String(r.test_name || "");
    const message = String(r.issue_text || testName || "Bandit security finding");
    const file = String(r.filename || defaultFile);
    const line = Number(r.line_number || 1);
    const severity = mapBanditSeverity(String(r.issue_severity || "MEDIUM"));
    const kind = mapPythonRuleToFactKind(ruleId, message);
    facts.push({
      id: createHash("sha256").update(`bandit|${file}|${line}|${ruleId}`).digest("hex").slice(0, 24),
      kind,
      language: "python",
      file,
      line,
      severity,
      adapter: "bandit",
      detail: `[bandit:${ruleId}] ${message}`,
      metadata: {
        ruleId,
        testName,
        confidence: r.issue_confidence,
        cwe: r.issue_cwe?.id,
      },
    });
  }
  return facts;
}

export function parseRuffJsonOutput(rawJson: string, defaultFile = "target.py"): ProgramFact[] {
  const facts: ProgramFact[] = [];
  let parsed: any;
  try {
    parsed = JSON.parse(rawJson || "[]");
  } catch {
    return facts;
  }
  if (!Array.isArray(parsed)) return facts;
  for (const item of parsed) {
    const code = String(item.code || "S000");
    const message = String(item.message || "Ruff security finding");
    const file = String(item.filename || defaultFile);
    const line = Number(item.location?.row || 1);
    const kind = mapPythonRuleToFactKind(code, message);
    const severity: FactSeverity =
      kind === "sink_command" || kind === "sink_deserialization" || kind === "sink_sql" ? "high" : "medium";
    facts.push({
      id: createHash("sha256").update(`ruff|${file}|${line}|${code}`).digest("hex").slice(0, 24),
      kind,
      language: "python",
      file,
      line,
      severity,
      adapter: "ruff",
      detail: `[ruff:${code}] ${message}`,
      metadata: { ruleId: code, url: item.url },
    });
  }
  return facts;
}

export interface PythonSastRequest {
  file: string;
  source: string;
  allSources?: readonly { path: string; content: string }[];
  timeoutMs?: number;
}

export interface PythonSastResult {
  adapter: "bandit" | "ruff";
  status: "completed" | "unavailable" | "error";
  facts: ProgramFact[];
  error?: string;
}

function stagePythonSources(req: PythonSastRequest): { tmpDir: string; relMap: Map<string, string> } {
  const tmpDir = mkdtempSync(join(tmpdir(), "lotus-py-sast-"));
  const relMap = new Map<string, string>();
  const items = (req.allSources && req.allSources.length > 0 ? req.allSources : [{ path: req.file, content: req.source }])
    .filter((s) => /\.py$/i.test(s.path));
  for (const s of items) {
    const safeRel = s.path.replace(/^\/+/, "").replace(/\.\./g, "_");
    const dest = join(tmpDir, safeRel);
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, s.content, "utf8");
    relMap.set(dest, s.path);
  }
  return { tmpDir, relMap };
}

export function runBanditPythonAnalysis(req: PythonSastRequest): PythonSastResult {
  if (!isBanditAvailable()) return { adapter: "bandit", status: "unavailable", facts: [] };
  const { tmpDir, relMap } = stagePythonSources(req);
  try {
    const proc = spawnSync(banditBinary(), ["-f", "json", "-q", "-r", tmpDir], {
      encoding: "utf8",
      timeout: req.timeoutMs ?? 25_000,
      maxBuffer: 16 * 1024 * 1024,
    });
    const raw = (proc.stdout || "").trim();
    if (!raw) {
      return { adapter: "bandit", status: "error", facts: [], error: (proc.stderr || "empty bandit output").slice(0, 400) };
    }
    const facts = parseBanditJsonOutput(raw, req.file).map((f) => ({
      ...f,
      file: relMap.get(f.file) || f.file.replace(tmpDir + "/", ""),
    }));
    return { adapter: "bandit", status: "completed", facts };
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function runRuffPythonSecurityAnalysis(req: PythonSastRequest): PythonSastResult {
  if (!isRuffAvailable()) return { adapter: "ruff", status: "unavailable", facts: [] };
  const { tmpDir, relMap } = stagePythonSources(req);
  try {
    const proc = spawnSync(ruffBinary(), ["check", "--select", "S", "--output-format", "json", "--no-cache", tmpDir], {
      encoding: "utf8",
      timeout: req.timeoutMs ?? 20_000,
      maxBuffer: 16 * 1024 * 1024,
    });
    const raw = (proc.stdout || "").trim();
    if (!raw) return { adapter: "ruff", status: "completed", facts: [] };
    const facts = parseRuffJsonOutput(raw, req.file).map((f) => ({
      ...f,
      file: relMap.get(f.file) || f.file.replace(tmpDir + "/", ""),
    }));
    return { adapter: "ruff", status: "completed", facts };
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}
