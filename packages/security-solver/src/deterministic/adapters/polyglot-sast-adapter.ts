/**
 * Polyglot SAST, SCA & Formal Verification Adapters:
 *  - Gosec (Apache-2.0): Go security static analyzer
 *  - Cargo Audit / Clippy (MIT/Apache-2.0): Rust dependency & lint security analysis
 *  - OSV-Scanner (Apache-2.0): Cross-language lockfile/CVE SCA scanner
 *  - Certora Prover (optional CLI): Solidity CVL formal verification
 */
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { FactLanguage, FactSeverity, ProgramFact, ProgramFactKind } from "../program-facts";

function findSpecialistBin(name: string, envVar: string): string {
  const fromEnv = process.env[envVar]?.trim();
  if (fromEnv && existsSync(fromEnv)) return fromEnv;
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  const candidates = [
    join(specialistRoot, "bin", name),
    join(homedir(), "go", "bin", name),
    join(homedir(), ".cargo", "bin", name),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return name;
}

export function gosecBinary(): string {
  return findSpecialistBin("gosec", "GOSEC_BIN");
}
export function osvScannerBinary(): string {
  return findSpecialistBin("osv-scanner", "OSV_SCANNER_BIN");
}
export function cargoAuditBinary(): string {
  return findSpecialistBin("cargo-audit", "CARGO_AUDIT_BIN");
}
export function certoraBinary(): string {
  return findSpecialistBin("certoraRun", "CERTORA_BIN");
}

export function isGosecAvailable(): boolean {
  try {
    execFileSync(gosecBinary(), ["-version"], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

export function isOsvScannerAvailable(): boolean {
  try {
    execFileSync(osvScannerBinary(), ["--version"], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

export function isCargoAuditAvailable(): boolean {
  try {
    execFileSync(cargoAuditBinary(), ["audit", "--version"], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

export function isCertoraAvailable(): boolean {
  try {
    execFileSync(certoraBinary(), ["--version"], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

export function parseGosecJsonOutput(rawJson: string, defaultFile = "main.go"): ProgramFact[] {
  const facts: ProgramFact[] = [];
  let parsed: any;
  try {
    parsed = JSON.parse(rawJson || "{}");
  } catch {
    return facts;
  }
  const issues = Array.isArray(parsed?.Issues) ? parsed.Issues : [];
  for (const issue of issues) {
    const ruleId = String(issue.rule_id || "G000");
    const details = String(issue.details || ruleId);
    const file = String(issue.file || defaultFile);
    const line = Number(String(issue.line || "1").split("-")[0]) || 1;
    const sevRaw = String(issue.severity || "MEDIUM").toLowerCase();
    const severity: FactSeverity = sevRaw === "high" ? "high" : sevRaw === "low" ? "low" : "medium";
    let kind: ProgramFactKind = "static_finding";
    if (ruleId === "G201" || ruleId === "G202") kind = "sink_sql";
    else if (ruleId === "G204") kind = "sink_command";
    else if (ruleId === "G203") kind = "sink_html";
    else if (ruleId === "G304" || ruleId === "G305") kind = "sink_path";
    facts.push({
      id: createHash("sha256").update(`gosec|${file}|${line}|${ruleId}`).digest("hex").slice(0, 24),
      kind,
      language: "go",
      file,
      line,
      severity,
      adapter: "gosec",
      detail: `[gosec:${ruleId}] ${details}`,
      metadata: { ruleId, cwe: issue.cwe?.id, confidence: issue.confidence },
    });
  }
  return facts;
}

export function parseCargoAuditJsonOutput(rawJson: string, defaultFile = "Cargo.lock"): ProgramFact[] {
  const facts: ProgramFact[] = [];
  let parsed: any;
  try {
    parsed = JSON.parse(rawJson || "{}");
  } catch {
    return facts;
  }
  const list = Array.isArray(parsed?.vulnerabilities?.list) ? parsed.vulnerabilities.list : [];
  for (const entry of list) {
    const adv = entry?.advisory || {};
    const id = String(adv.id || "RUSTSEC");
    const title = String(adv.title || "Rust dependency advisory");
    const pkg = String(adv.package || entry?.package?.name || "crate");
    facts.push({
      id: createHash("sha256").update(`cargo-audit|${defaultFile}|${id}|${pkg}`).digest("hex").slice(0, 24),
      kind: "static_finding",
      language: "rust",
      file: defaultFile,
      line: 1,
      severity: "high",
      adapter: "cargo-audit",
      detail: `[cargo-audit:${id}] ${pkg}: ${title}`,
      metadata: { advisoryId: id, package: pkg, url: adv.url },
    });
  }
  return facts;
}

export function parseOsvScannerJsonOutput(rawJson: string): ProgramFact[] {
  const facts: ProgramFact[] = [];
  let parsed: any;
  try {
    parsed = JSON.parse(rawJson || "{}");
  } catch {
    return facts;
  }
  const results = Array.isArray(parsed?.results) ? parsed.results : [];
  for (const res of results) {
    const sourcePath = String(res?.source?.path || "lockfile");
    const low = sourcePath.toLowerCase();
    const lang: FactLanguage = low.includes("cargo")
      ? "rust"
      : low.includes("go.")
        ? "go"
        : low.includes("pom.xml") || low.includes("gradle")
          ? "java"
          : low.includes("requirements") || low.includes("poetry") || low.includes("pyproject")
            ? "python"
            : "javascript";
    for (const pkgGroup of res?.packages || []) {
      const pkgName = String(pkgGroup?.package?.name || "dependency");
      const pkgVer = String(pkgGroup?.package?.version || "");
      for (const v of pkgGroup?.vulnerabilities || []) {
        const vulnId = String(v.id || "OSV");
        const summary = String(v.summary || v.details || vulnId).slice(0, 180);
        facts.push({
          id: createHash("sha256").update(`osv|${sourcePath}|${pkgName}|${vulnId}`).digest("hex").slice(0, 24),
          kind: "static_finding",
          language: lang,
          file: sourcePath,
          line: 1,
          severity: "high",
          adapter: "osv-scanner",
          detail: `[osv:${vulnId}] ${pkgName}@${pkgVer}: ${summary}`,
          metadata: { vulnId, package: pkgName, version: pkgVer },
        });
      }
    }
  }
  return facts;
}

export function runGosecGoAnalysis(req: {
  file: string;
  source: string;
  allSources?: readonly { path: string; content: string }[];
  timeoutMs?: number;
}): { adapter: "gosec"; status: "completed" | "unavailable" | "error"; facts: ProgramFact[]; error?: string } {
  if (!isGosecAvailable()) return { adapter: "gosec", status: "unavailable", facts: [] };
  const tmpDir = mkdtempSync(join(tmpdir(), "lotus-gosec-"));
  try {
    writeFileSync(join(tmpDir, "go.mod"), "module lotus_target\n\ngo 1.21\n", "utf8");
    const items = (req.allSources && req.allSources.length > 0 ? req.allSources : [{ path: req.file, content: req.source }])
      .filter((s) => /\.go$/i.test(s.path));
    for (const s of items) {
      const safeRel = s.path.replace(/^\/+/, "").replace(/\.\./g, "_");
      const dest = join(tmpDir, safeRel);
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, s.content, "utf8");
    }
    const proc = spawnSync(gosecBinary(), ["-fmt", "json", "-quiet", "./..."], {
      cwd: tmpDir,
      encoding: "utf8",
      timeout: req.timeoutMs ?? 25_000,
      maxBuffer: 16 * 1024 * 1024,
    });
    const raw = (proc.stdout || "").trim();
    if (!raw.startsWith("{")) return { adapter: "gosec", status: "completed", facts: [] };
    const facts = parseGosecJsonOutput(raw, req.file).map((f) => ({
      ...f,
      file: f.file.replace(tmpDir + "/", ""),
    }));
    return { adapter: "gosec", status: "completed", facts };
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function runOsvScannerAnalysis(repositoryDir: string, timeoutMs = 25_000): {
  adapter: "osv-scanner";
  status: "completed" | "unavailable" | "error";
  facts: ProgramFact[];
  error?: string;
} {
  if (!isOsvScannerAvailable() || !existsSync(repositoryDir)) {
    return { adapter: "osv-scanner", status: "unavailable", facts: [] };
  }
  const proc = spawnSync(osvScannerBinary(), ["--format", "json", "--offline", "-r", repositoryDir], {
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 16 * 1024 * 1024,
  });
  const raw = (proc.stdout || "").trim();
  if (!raw.startsWith("{")) return { adapter: "osv-scanner", status: "completed", facts: [] };
  return { adapter: "osv-scanner", status: "completed", facts: parseOsvScannerJsonOutput(raw) };
}
