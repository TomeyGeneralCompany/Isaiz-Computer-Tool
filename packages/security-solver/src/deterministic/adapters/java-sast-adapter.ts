/**
 * Java Security SAST Adapters: PMD (BSD) & SpotBugs/FindSecBugs (LGPL).
 *
 * Runs PMD security rulesets (`category/java/security.xml`) or SpotBugs XML analysis
 * and normalizes findings into ProgramFacts.
 */
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import type { FactSeverity, ProgramFact, ProgramFactKind } from "../program-facts";

function findJavaToolBin(name: "pmd" | "spotbugs", envVar: string): string {
  const fromEnv = process.env[envVar]?.trim();
  if (fromEnv && existsSync(fromEnv)) return fromEnv;
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  const candidates = [
    join(specialistRoot, "bin", name),
    join(specialistRoot, name, "bin", name),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return name;
}

export function pmdBinary(): string {
  return findJavaToolBin("pmd", "PMD_BIN");
}

export function spotbugsBinary(): string {
  return findJavaToolBin("spotbugs", "SPOTBUGS_BIN");
}

export function isPmdAvailable(): boolean {
  try {
    execFileSync(pmdBinary(), ["--version"], { stdio: "ignore", timeout: 5000 });
    return true;
  } catch {
    return false;
  }
}

export function isSpotBugsAvailable(): boolean {
  try {
    execFileSync(spotbugsBinary(), ["-version"], { stdio: "ignore", timeout: 5000 });
    return true;
  } catch {
    return false;
  }
}

function mapJavaRuleKind(rule: string, msg: string): ProgramFactKind {
  const low = `${rule} ${msg}`.toLowerCase();
  if (low.includes("sql")) return "sink_sql";
  if (low.includes("deserial") || low.includes("objectinput") || low.includes("xmldecoder")) return "sink_deserialization";
  if (low.includes("command") || low.includes("runtime") || low.includes("exec")) return "sink_command";
  if (low.includes("path") || low.includes("traversal") || low.includes("zip")) return "sink_path";
  if (low.includes("xss") || low.includes("html")) return "sink_html";
  return "static_finding";
}

export function parsePmdJsonOutput(rawJson: string, defaultFile = "Target.java"): ProgramFact[] {
  const facts: ProgramFact[] = [];
  let parsed: any;
  try {
    parsed = JSON.parse(rawJson || "{}");
  } catch {
    return facts;
  }
  const files = Array.isArray(parsed?.files) ? parsed.files : [];
  for (const f of files) {
    const file = String(f.filename || defaultFile);
    const violations = Array.isArray(f.violations) ? f.violations : [];
    for (const v of violations) {
      const rule = String(v.rule || "PMD");
      const desc = String(v.description || rule);
      const line = Number(v.beginline || 1);
      const prio = Number(v.priority || 3);
      const severity: FactSeverity = prio <= 1 ? "critical" : prio === 2 ? "high" : prio === 3 ? "medium" : "low";
      facts.push({
        id: createHash("sha256").update(`pmd|${file}|${line}|${rule}`).digest("hex").slice(0, 24),
        kind: mapJavaRuleKind(rule, desc),
        language: "java",
        file,
        line,
        severity,
        adapter: "pmd",
        detail: `[pmd:${rule}] ${desc}`,
        metadata: { rule, ruleset: v.ruleset, priority: prio },
      });
    }
  }
  return facts;
}

export function parseSpotBugsXmlOutput(rawXml: string, defaultFile = "Target.java"): ProgramFact[] {
  const facts: ProgramFact[] = [];
  const bugRe = /<BugInstance\b([^>]*)>([\s\S]*?)<\/BugInstance>/g;
  for (const m of rawXml.matchAll(bugRe)) {
    const attrs = m[1];
    const body = m[2];
    const typeM = attrs.match(/\btype="([^"]+)"/);
    const prioM = attrs.match(/\bpriority="(\d+)"/);
    const catM = attrs.match(/\bcategory="([^"]+)"/);
    const rule = typeM ? typeM[1] : "SPOTBUGS";
    const prio = prioM ? Number(prioM[1]) : 2;
    const msgM = body.match(/<LongMessage>([\s\S]*?)<\/LongMessage>/) || body.match(/<ShortMessage>([\s\S]*?)<\/ShortMessage>/);
    const message = (msgM ? msgM[1] : rule).replace(/<[^>]+>/g, "").trim();
    const srcM = body.match(/<SourceLine\b[^>]*sourcepath="([^"]+)"[^>]*start="(\d+)"/);
    const file = srcM ? srcM[1] : defaultFile;
    const line = srcM ? Number(srcM[2]) : 1;
    const severity: FactSeverity = prio <= 1 ? "high" : prio === 2 ? "medium" : "low";
    facts.push({
      id: createHash("sha256").update(`spotbugs|${file}|${line}|${rule}`).digest("hex").slice(0, 24),
      kind: mapJavaRuleKind(rule, message),
      language: "java",
      file,
      line,
      severity,
      adapter: "spotbugs",
      detail: `[spotbugs:${rule}] ${message}`,
      metadata: { rule, category: catM ? catM[1] : undefined, priority: prio },
    });
  }
  return facts;
}

export interface JavaSastRequest {
  file: string;
  source: string;
  allSources?: readonly { path: string; content: string }[];
  timeoutMs?: number;
}

export interface JavaSastResult {
  adapter: "pmd" | "spotbugs";
  status: "completed" | "unavailable" | "error";
  facts: ProgramFact[];
  error?: string;
}

export function runPmdJavaAnalysis(req: JavaSastRequest): JavaSastResult {
  if (!isPmdAvailable()) return { adapter: "pmd", status: "unavailable", facts: [] };
  const tmpDir = mkdtempSync(join(tmpdir(), "lotus-pmd-"));
  const relMap = new Map<string, string>();
  try {
    const items = (req.allSources && req.allSources.length > 0 ? req.allSources : [{ path: req.file, content: req.source }])
      .filter((s) => /\.java$/i.test(s.path));
    for (const s of items) {
      const safeRel = s.path.replace(/^\/+/, "").replace(/\.\./g, "_");
      const dest = join(tmpDir, safeRel);
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, s.content, "utf8");
      relMap.set(dest, s.path);
    }
    const proc = spawnSync(
      pmdBinary(),
      ["check", "-d", tmpDir, "-R", "category/java/security.xml", "-f", "json", "--no-cache"],
      { encoding: "utf8", timeout: req.timeoutMs ?? 30_000, maxBuffer: 16 * 1024 * 1024 },
    );
    const raw = (proc.stdout || "").trim();
    if (!raw) return { adapter: "pmd", status: "completed", facts: [] };
    const facts = parsePmdJsonOutput(raw, req.file).map((f) => ({
      ...f,
      file: relMap.get(f.file) || f.file.replace(tmpDir + "/", ""),
    }));
    return { adapter: "pmd", status: "completed", facts };
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function findSecBugsPluginJar(): string | null {
  const fromEnv = process.env.FINDSECBUGS_PLUGIN?.trim();
  if (fromEnv && existsSync(fromEnv)) return fromEnv;
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  const hintFile = join(specialistRoot, "findsecbugs-path.txt");
  if (existsSync(hintFile)) {
    try {
      const recorded = readFileSync(hintFile, "utf8").trim();
      if (recorded && existsSync(recorded)) return recorded;
    } catch {}
  }
  const pluginDir = join(specialistRoot, "spotbugs", "plugin");
  if (existsSync(pluginDir)) {
    try {
      const match = readdirSync(pluginDir).find((f) => /^findsecbugs-plugin-.*\.jar$/i.test(f));
      if (match) return join(pluginDir, match);
    } catch {}
  }
  return null;
}

export function findLotusJavaLibsDir(): string | null {
  const fromEnv = process.env.LOTUS_JAVA_LIBS?.trim();
  if (fromEnv && existsSync(fromEnv)) return fromEnv;
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  const hintFile = join(specialistRoot, "java-libs-path.txt");
  if (existsSync(hintFile)) {
    try {
      const recorded = readFileSync(hintFile, "utf8").trim();
      if (recorded && existsSync(recorded)) return recorded;
    } catch {}
  }
  const def = join(specialistRoot, "java-libs");
  return existsSync(def) ? def : null;
}

export function runSpotBugsJavaAnalysis(req: JavaSastRequest): JavaSastResult {
  if (!isSpotBugsAvailable()) return { adapter: "spotbugs", status: "unavailable", facts: [] };
  const tmpDir = mkdtempSync(join(tmpdir(), "lotus-spotbugs-"));
  const srcDir = join(tmpDir, "src");
  const classesDir = join(tmpDir, "classes");
  mkdirSync(srcDir, { recursive: true });
  mkdirSync(classesDir, { recursive: true });
  try {
    const items = (req.allSources && req.allSources.length > 0 ? req.allSources : [{ path: req.file, content: req.source }])
      .filter((s) => /\.java$/i.test(s.path))
      .slice(0, 64);
    const writtenFiles: string[] = [];
    for (const item of items) {
      const safeRel = item.path.replace(/^\/+/, "").replace(/\.\./g, "_");
      const dest = join(srcDir, safeRel);
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, item.content, "utf8");
      writtenFiles.push(dest);
    }
    if (writtenFiles.length === 0) return { adapter: "spotbugs", status: "completed", facts: [] };
    const libDir = findLotusJavaLibsDir();
    const libJars: string[] = [];
    if (libDir) {
      try {
        for (const f of readdirSync(libDir)) if (f.endsWith(".jar")) libJars.push(join(libDir, f));
      } catch {}
    }
    const cpArgs = libJars.length > 0 ? ["-cp", libJars.join(delimiter)] : [];
    const compileProc = spawnSync(
      "javac",
      ["-proc:none", "-encoding", "UTF-8", ...cpArgs, "-d", classesDir, ...writtenFiles],
      { encoding: "utf8", timeout: Math.min(req.timeoutMs ?? 30_000, 30_000), maxBuffer: 8 * 1024 * 1024 },
    );
    const hasCompiledClasses = (() => {
      const stack = [classesDir];
      while (stack.length > 0) {
        const cur = stack.pop()!;
        for (const entry of readdirSync(cur, { withFileTypes: true })) {
          const full = join(cur, entry.name);
          if (entry.isDirectory()) stack.push(full);
          else if (entry.name.endsWith(".class")) return true;
        }
      }
      return false;
    })();
    if (compileProc.status !== 0 && !hasCompiledClasses) {
      return { adapter: "spotbugs", status: "completed", facts: [], error: (compileProc.stderr || "javac compilation skipped").slice(0, 400) };
    }
    const sbArgs = ["-textui", "-xml:withMessages", "-effort:default", "-low"];
    const fsbJar = findSecBugsPluginJar();
    if (fsbJar) sbArgs.push("-pluginList", fsbJar);
    if (libJars.length > 0) sbArgs.push("-auxclasspath", libJars.join(delimiter));
    sbArgs.push(classesDir);
    const sbProc = spawnSync(spotbugsBinary(), sbArgs, { encoding: "utf8", timeout: req.timeoutMs ?? 40_000, maxBuffer: 16 * 1024 * 1024 });
    const rawXml = (sbProc.stdout || "").trim();
    if (!rawXml || !rawXml.includes("<BugCollection")) return { adapter: "spotbugs", status: "completed", facts: [] };
    return { adapter: "spotbugs", status: "completed", facts: parseSpotBugsXmlOutput(rawXml, req.file) };
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}
