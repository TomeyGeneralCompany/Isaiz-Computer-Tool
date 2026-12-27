/**
 * a16z Halmos Symbolic EVM Testing Adapter.
 */
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import type { ProgramFact } from "../program-facts";

export interface HalmosSymbolicRequest {
  file: string;
  contractSource: string;
  testContractSource: string;
  allSources?: ReadonlyArray<{ path: string; content: string }>;
  solcVersion?: string;
  loopBound?: number;
  timeoutMs?: number;
}

export interface HalmosCheckResult {
  name: string;
  status: "PASS" | "FAIL" | "UNKNOWN";
  counterexample?: string;
}

export interface HalmosSymbolicResult {
  adapter: "halmos";
  status: "completed" | "unavailable" | "error";
  checks: HalmosCheckResult[];
  facts: ProgramFact[];
  error?: string;
}

export function halmosBinary(): string {
  const configured = process.env.HALMOS_BIN?.trim();
  if (configured && existsSync(configured)) return configured;
  const root = process.env.PROJECT_ROOT || process.cwd();
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  for (const candidate of [
    join(root, ".venv-static", "bin", "halmos"),
    join(specialistRoot, "halmos", "bin", "halmos"),
    join(specialistRoot, "bin", "halmos"),
    join(homedir(), ".local", "bin", "halmos"),
  ]) {
    if (existsSync(candidate)) return candidate;
  }
  return "halmos";
}

export function isHalmosAvailable(): boolean {
  try {
    execFileSync(halmosBinary(), ["--version"], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

export function parseHalmosOutput(
  stdout: string,
  logicalFile: string,
): { checks: HalmosCheckResult[]; facts: ProgramFact[] } {
  const checks: HalmosCheckResult[] = [];
  const facts: ProgramFact[] = [];
  const lines = String(stdout || "").split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const m = /^\[(PASS|FAIL|UNKNOWN)\]\s+([^\s(]+\([^)]*\)|[^\s]+)/i.exec(lines[i].trim());
    if (!m) continue;
    const status = m[1].toUpperCase() as HalmosCheckResult["status"];
    const name = m[2];
    let counterexample: string | undefined;
    if (status === "FAIL") {
      const ceLines: string[] = [];
      for (let j = i + 1; j < Math.min(lines.length, i + 8); j++) {
        const next = lines[j].trim();
        if (/^\[(?:PASS|FAIL|UNKNOWN)\]/i.test(next) || !next) break;
        if (/counterexample|p_|calldata|sender/i.test(next)) ceLines.push(next);
      }
      if (ceLines.length) counterexample = ceLines.join("; ").slice(0, 300);
    }
    checks.push({ name, status, counterexample });
    facts.push({
      id: createHash("sha256").update(`halmos|${logicalFile}|${name}|${status}`).digest("hex").slice(0, 20),
      kind: status === "FAIL" ? "symbolic_finding" : "foundry_property_held",
      language: "solidity",
      file: logicalFile,
      line: 1,
      symbol: name,
      severity: status === "FAIL" ? "high" : "info",
      adapter: "halmos",
      detail: status === "FAIL"
        ? `Halmos symbolic check ${name} FAILED${counterexample ? ` (${counterexample})` : ""}`
        : `Halmos symbolic check ${name} ${status}`,
      metadata: { status, counterexample },
    });
  }
  return { checks, facts };
}

export function runHalmosSymbolicTest(req: HalmosSymbolicRequest): HalmosSymbolicResult {
  if (!isHalmosAvailable()) return { adapter: "halmos", status: "unavailable", checks: [], facts: [] };
  const tmp = mkdtempSync(join(tmpdir(), "lotus-halmos-"));
  try {
    const srcDir = join(tmp, "src");
    const testDir = join(tmp, "test");
    mkdirSync(srcDir, { recursive: true });
    mkdirSync(testDir, { recursive: true });
    const normEntry = (req.file || "Target.sol").replace(/\\/g, "/").replace(/^\.\//, "");
    const solName = basename(normEntry);
    const files = req.allSources && req.allSources.length > 0 ? req.allSources : [{ path: normEntry, content: req.contractSource }];
    for (const s of files) {
      const clean = s.path.replace(/\\/g, "/").replace(/^\.\//, "");
      if (!clean || clean.startsWith("..") || !clean.endsWith(".sol")) continue;
      const dest = join(srcDir, clean);
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, s.content, "utf8");
    }
    const entryDest = join(srcDir, normEntry);
    mkdirSync(dirname(entryDest), { recursive: true });
    writeFileSync(entryDest, req.contractSource, "utf8");

    const solcLine = req.solcVersion ? `solc_version = "${req.solcVersion}"\n` : "";
    writeFileSync(join(tmp, "foundry.toml"), `[profile.default]\nsrc = "src"\nout = "out"\nlibs = []\n${solcLine}`, "utf8");
    writeFileSync(join(testDir, "LotusHalmos.t.sol"), req.testContractSource.replace(`import "../src/${solName}";`, `import "../src/${normEntry}";`), "utf8");

    const proc = spawnSync(
      halmosBinary(),
      ["--root", tmp, "--loop", String(Math.max(1, Math.min(req.loopBound ?? 2, 8))), "--solver-timeout-assertion", "10000"],
      { cwd: tmp, encoding: "utf8", timeout: req.timeoutMs ?? 90_000, maxBuffer: 16 * 1024 * 1024 },
    );
    const parsed = parseHalmosOutput((proc.stdout || "") + "\n" + (proc.stderr || ""), req.file);
    if (parsed.checks.length === 0 && proc.status !== 0) {
      return { adapter: "halmos", status: "error", checks: [], facts: [], error: (proc.stderr || proc.stdout || `halmos exited ${proc.status}`).slice(0, 500) };
    }
    return { adapter: "halmos", status: "completed", checks: parsed.checks, facts: parsed.facts };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}
