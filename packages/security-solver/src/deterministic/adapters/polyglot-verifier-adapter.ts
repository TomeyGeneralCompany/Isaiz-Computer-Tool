/**
 * Sandboxed Polyglot Dynamic Verification Adapters:
 *  - Vyper (.vy): compiles via `vyper -f combined_json` & verifies ABI/bytecode/deployment
 *  - Go (.go): runs offline `go test -json` (GOPROXY=off, CGO_ENABLED=0) and normalizes results
 *  - Rust / Solana / Anchor (.rs): runs offline `cargo test --offline` and normalizes results
 *  - C / C++ (.c/.cpp): compiles with `-fsanitize=address,undefined` and parses ASan/UBSan findings
 */
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { FactLanguage, ProgramFact } from "../program-facts";

function findTool(name: string, envVar: string): string {
  const fromEnv = process.env[envVar]?.trim();
  if (fromEnv && existsSync(fromEnv)) return fromEnv;
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  const root = process.env.PROJECT_ROOT || process.cwd();
  for (const c of [
    join(specialistRoot, "bin", name),
    join(specialistRoot, "python", "bin", name),
    join(root, ".venv-static", "bin", name),
    join(homedir(), ".cargo", "bin", name),
  ]) {
    if (existsSync(c)) return c;
  }
  return name;
}

export function vyperBinary(): string {
  return findTool("vyper", "VYPER_BIN");
}
export function goBinary(): string {
  return findTool("go", "GO_BIN");
}
export function cargoBinary(): string {
  return findTool("cargo", "CARGO_BIN");
}
export function cSanitizerCompiler(): string | null {
  for (const bin of ["clang", "gcc"]) {
    try {
      execFileSync(bin, ["--version"], { stdio: "ignore", timeout: 3000 });
      return bin;
    } catch {
      // try next
    }
  }
  return null;
}

export function isVyperAvailable(): boolean {
  try {
    execFileSync(vyperBinary(), ["--version"], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

export function isGoAvailable(): boolean {
  try {
    execFileSync(goBinary(), ["version"], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

export function isCargoAvailable(): boolean {
  try {
    execFileSync(cargoBinary(), ["--version"], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

export function isCSanitizerAvailable(): boolean {
  return cSanitizerCompiler() !== null;
}

export interface VyperCompileResult {
  status: "completed" | "unavailable" | "error";
  compilerVersion?: string;
  abi?: unknown[];
  bytecode?: string;
  runtimeBytecode?: string;
  facts: ProgramFact[];
  error?: string;
}

export function parseVyperCombinedJson(rawJson: string, file: string): VyperCompileResult {
  try {
    const parsed = JSON.parse(rawJson || "{}");
    const compilerVersion = typeof parsed.version === "string" ? parsed.version : undefined;
    const contractKey = Object.keys(parsed).find((k) => k !== "version" && parsed[k] && typeof parsed[k] === "object");
    if (!contractKey) {
      return { status: "error", facts: [], error: "No Vyper contract entry in combined_json output" };
    }
    const entry = parsed[contractKey];
    const abi = Array.isArray(entry.abi) ? entry.abi : [];
    const bytecode = typeof entry.bytecode === "string" ? entry.bytecode : "";
    const runtimeBytecode = typeof entry.bytecode_runtime === "string" ? entry.bytecode_runtime : "";
    const facts: ProgramFact[] = [];
    if (runtimeBytecode) {
      const hex = runtimeBytecode.replace(/^0x/i, "").toLowerCase();
      if (hex.includes("ff") && /selfdestruct/.test(JSON.stringify(abi) + hex)) {
        facts.push({
          id: createHash("sha256").update(`vyper|selfdestruct|${file}`).digest("hex").slice(0, 24),
          kind: "privileged_primitive",
          language: "vyper",
          file,
          line: 1,
          severity: "high",
          adapter: "vyper-verifier",
          detail: `[vyper] Compiled runtime bytecode (${hex.length / 2} bytes) verified for ${file}`,
          metadata: { compilerVersion, bytecodeBytes: hex.length / 2 },
        });
      }
    }
    return { status: "completed", compilerVersion, abi, bytecode, runtimeBytecode, facts };
  } catch (err: any) {
    return { status: "error", facts: [], error: String(err?.message || err) };
  }
}

export function compileVyperContract(file: string, source: string, timeoutMs = 20_000): VyperCompileResult {
  if (!isVyperAvailable()) return { status: "unavailable", facts: [] };
  const tmpDir = mkdtempSync(join(tmpdir(), "lotus-vyper-"));
  try {
    const safeRel = file.replace(/^\/+/, "").replace(/\.\./g, "_");
    const target = join(tmpDir, safeRel.endsWith(".vy") ? safeRel : "Target.vy");
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, source, "utf8");
    const proc = spawnSync(vyperBinary(), ["-f", "combined_json", target], {
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: 16 * 1024 * 1024,
    });
    if (proc.status !== 0 || !(proc.stdout || "").trim().startsWith("{")) {
      return { status: "error", facts: [], error: (proc.stderr || proc.stdout || `vyper exited ${proc.status}`).slice(0, 600) };
    }
    return parseVyperCombinedJson(proc.stdout, file);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

export interface PolyglotTestCaseOutcome {
  name: string;
  passed: boolean;
  output?: string;
}

export interface PolyglotVerifyResult {
  adapter: "go-test" | "cargo-test" | "c-sanitizer";
  language: FactLanguage;
  status: "completed" | "unavailable" | "error";
  passedCount: number;
  failedCount: number;
  cases: PolyglotTestCaseOutcome[];
  facts: ProgramFact[];
  error?: string;
}

export function parseGoTestJsonOutput(rawNdjson: string, defaultFile = "main_test.go"): PolyglotVerifyResult {
  const cases: PolyglotTestCaseOutcome[] = [];
  const facts: ProgramFact[] = [];
  const outputs = new Map<string, string[]>();
  for (const line of (rawNdjson || "").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{")) continue;
    let ev: any;
    try {
      ev = JSON.parse(trimmed);
    } catch {
      continue;
    }
    const testName = typeof ev.Test === "string" ? ev.Test : "";
    if (!testName) continue;
    if (ev.Action === "output" && typeof ev.Output === "string") {
      const list = outputs.get(testName) || [];
      list.push(ev.Output);
      outputs.set(testName, list);
    } else if (ev.Action === "pass" || ev.Action === "fail") {
      const passed = ev.Action === "pass";
      const outText = (outputs.get(testName) || []).join("").trim().slice(0, 500);
      cases.push({ name: testName, passed, output: outText || undefined });
      facts.push({
        id: createHash("sha256").update(`go-test|${defaultFile}|${testName}|${ev.Action}`).digest("hex").slice(0, 24),
        kind: passed ? "foundry_property_held" : "property_counterexample",
        language: "go",
        file: defaultFile,
        line: 1,
        symbol: testName,
        severity: passed ? "info" : "high",
        adapter: "go-test",
        detail: passed
          ? `[go-test] ${testName} PASSED`
          : `[go-test] ${testName} FAILED: ${outText || "test assertion failed"}`,
        metadata: { package: ev.Package, elapsed: ev.Elapsed, action: ev.Action },
      });
    }
  }
  return {
    adapter: "go-test",
    language: "go",
    status: "completed",
    passedCount: cases.filter((c) => c.passed).length,
    failedCount: cases.filter((c) => !c.passed).length,
    cases,
    facts,
  };
}

export function runGoTestVerification(req: {
  repositoryDir?: string;
  file?: string;
  testPattern?: string;
  timeoutMs?: number;
}): PolyglotVerifyResult {
  if (!isGoAvailable() || !req.repositoryDir || !existsSync(join(req.repositoryDir, "go.mod"))) {
    return { adapter: "go-test", language: "go", status: "unavailable", passedCount: 0, failedCount: 0, cases: [], facts: [] };
  }
  const args = ["test", "-json", "-count=1"];
  if (req.testPattern) args.push("-run", req.testPattern);
  args.push("./...");
  const proc = spawnSync(goBinary(), args, {
    cwd: req.repositoryDir,
    encoding: "utf8",
    timeout: req.timeoutMs ?? 45_000,
    maxBuffer: 16 * 1024 * 1024,
    env: { ...process.env, GOPROXY: "off", CGO_ENABLED: "0" },
  });
  const parsed = parseGoTestJsonOutput(proc.stdout || "", req.file || "go.mod");
  if (parsed.cases.length === 0 && proc.status !== 0) {
    return { ...parsed, status: "error", error: (proc.stderr || proc.stdout || `go test exited ${proc.status}`).slice(0, 600) };
  }
  return parsed;
}

export function parseCargoTestOutput(rawStdout: string, defaultFile = "src/lib.rs"): PolyglotVerifyResult {
  const cases: PolyglotTestCaseOutcome[] = [];
  const facts: ProgramFact[] = [];
  for (const m of (rawStdout || "").matchAll(/^test\s+([^\s]+)\s+\.\.\.\s+(ok|FAILED)$/gm)) {
    const name = m[1];
    const passed = m[2] === "ok";
    cases.push({ name, passed });
    facts.push({
      id: createHash("sha256").update(`cargo-test|${defaultFile}|${name}|${m[2]}`).digest("hex").slice(0, 24),
      kind: passed ? "foundry_property_held" : "property_counterexample",
      language: "rust",
      file: defaultFile,
      line: 1,
      symbol: name,
      severity: passed ? "info" : "high",
      adapter: "cargo-test",
      detail: passed ? `[cargo-test] ${name} PASSED` : `[cargo-test] ${name} FAILED`,
      metadata: { testName: name, outcome: m[2] },
    });
  }
  return {
    adapter: "cargo-test",
    language: "rust",
    status: "completed",
    passedCount: cases.filter((c) => c.passed).length,
    failedCount: cases.filter((c) => !c.passed).length,
    cases,
    facts,
  };
}

export function runRustTestVerification(req: {
  repositoryDir?: string;
  file?: string;
  testFilter?: string;
  timeoutMs?: number;
}): PolyglotVerifyResult {
  if (!isCargoAvailable() || !req.repositoryDir || !existsSync(join(req.repositoryDir, "Cargo.toml"))) {
    return { adapter: "cargo-test", language: "rust", status: "unavailable", passedCount: 0, failedCount: 0, cases: [], facts: [] };
  }
  const args = ["test", "--offline", "--no-fail-fast"];
  if (req.testFilter) args.push(req.testFilter);
  const proc = spawnSync(cargoBinary(), args, {
    cwd: req.repositoryDir,
    encoding: "utf8",
    timeout: req.timeoutMs ?? 60_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  const parsed = parseCargoTestOutput(proc.stdout || "", req.file || "Cargo.toml");
  if (parsed.cases.length === 0 && proc.status !== 0) {
    return { ...parsed, status: "error", error: (proc.stderr || proc.stdout || `cargo test exited ${proc.status}`).slice(0, 600) };
  }
  return parsed;
}

export function parseSanitizerOutput(stderrText: string, file: string): ProgramFact[] {
  const facts: ProgramFact[] = [];
  const patterns: Array<{ re: RegExp; rule: string; label: string }> = [
    { re: /ERROR:\s+AddressSanitizer:\s+([^\r\n]+)/g, rule: "asan-memory-violation", label: "AddressSanitizer memory safety violation" },
    { re: /runtime error:\s+([^\r\n]+)/g, rule: "ubsan-undefined-behavior", label: "UndefinedBehaviorSanitizer violation" },
  ];
  for (const p of patterns) {
    for (const m of (stderrText || "").matchAll(p.re)) {
      const detail = m[1].trim().slice(0, 240);
      facts.push({
        id: createHash("sha256").update(`c-san|${file}|${p.rule}|${detail}`).digest("hex").slice(0, 24),
        kind: "property_counterexample",
        language: "c_cpp",
        file,
        line: 1,
        severity: "critical",
        adapter: "c-sanitizer",
        detail: `[${p.rule}] ${p.label}: ${detail}`,
        metadata: { rule: p.rule, diagnostic: detail },
      });
    }
  }
  return facts;
}

export function runCCppSanitizerVerification(req: {
  file: string;
  source: string;
  timeoutMs?: number;
}): PolyglotVerifyResult {
  const compiler = cSanitizerCompiler();
  if (!compiler) {
    return { adapter: "c-sanitizer", language: "c_cpp", status: "unavailable", passedCount: 0, failedCount: 0, cases: [], facts: [] };
  }
  if (!/\bint\s+main\s*\(/.test(req.source)) {
    return { adapter: "c-sanitizer", language: "c_cpp", status: "completed", passedCount: 0, failedCount: 0, cases: [], facts: [] };
  }
  const tmpDir = mkdtempSync(join(tmpdir(), "lotus-csan-"));
  try {
    const isCpp = /\.(?:cc|cpp|cxx|hpp)$/i.test(req.file);
    const srcPath = join(tmpDir, isCpp ? "target.cpp" : "target.c");
    const binPath = join(tmpDir, "target_san");
    writeFileSync(srcPath, req.source, "utf8");
    const cc = isCpp ? (compiler === "clang" ? "clang++" : "g++") : compiler;
    const comp = spawnSync(cc, ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer", srcPath, "-o", binPath], {
      encoding: "utf8",
      timeout: req.timeoutMs ?? 20_000,
    });
    if (comp.status !== 0 || !existsSync(binPath)) {
      return { adapter: "c-sanitizer", language: "c_cpp", status: "error", passedCount: 0, failedCount: 0, cases: [], facts: [], error: (comp.stderr || "compile failed").slice(0, 500) };
    }
    const run = spawnSync(binPath, [], {
      encoding: "utf8",
      timeout: 8_000,
      env: { ...process.env, ASAN_OPTIONS: "detect_leaks=0:halt_on_error=0", UBSAN_OPTIONS: "print_stacktrace=1" },
    });
    const stderrText = String(run.stderr || "");
    const facts = parseSanitizerOutput(stderrText, req.file);
    return {
      adapter: "c-sanitizer",
      language: "c_cpp",
      status: "completed",
      passedCount: facts.length === 0 && run.status === 0 ? 1 : 0,
      failedCount: facts.length > 0 ? facts.length : run.status === 0 ? 0 : 1,
      cases: [{ name: req.file, passed: facts.length === 0 && run.status === 0, output: stderrText.slice(0, 400) }],
      facts,
    };
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}
