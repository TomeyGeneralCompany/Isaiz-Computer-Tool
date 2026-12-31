/**
 * ESLint Security Adapter (MIT) for JavaScript & TypeScript security linting.
 *
 * Runs ESLint v9 flat-config security analysis with eslint-plugin-security,
 * eslint-plugin-no-unsanitized, and @typescript-eslint/parser (when installed
 * under LOTUS_ESLINT_DIR / ~/.lotus-tools/eslint / node_modules) and normalizes
 * findings into ProgramFacts.
 */
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import type { FactSeverity, ProgramFact, ProgramFactKind } from "../program-facts";

function eslintModuleRoots(): string[] {
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  return [
    process.env.LOTUS_ESLINT_DIR?.trim() ? join(process.env.LOTUS_ESLINT_DIR.trim(), "node_modules") : "",
    join(specialistRoot, "eslint", "node_modules"),
    join(process.cwd(), "node_modules"),
  ].filter((x) => Boolean(x) && existsSync(x));
}

function resolveEslintPackageEntry(pkgName: string): string | null {
  for (const root of eslintModuleRoots()) {
    const pkgDir = join(root, ...pkgName.split("/"));
    const pkgJson = join(pkgDir, "package.json");
    if (!existsSync(pkgJson)) continue;
    try {
      const pkg = JSON.parse(readFileSync(pkgJson, "utf8")) as Record<string, any>;
      let exportsEntry: string | undefined;
      if (typeof pkg.exports === "string") exportsEntry = pkg.exports;
      else if (pkg.exports && typeof pkg.exports === "object") {
        const dot = pkg.exports["."];
        if (typeof dot === "string") exportsEntry = dot;
        else if (dot && typeof dot === "object") {
          exportsEntry = dot.import || dot.default || dot.require;
          if (exportsEntry && typeof exportsEntry === "object") {
            exportsEntry = (exportsEntry as any).default || (exportsEntry as any).import;
          }
        }
      }
      const rel = (typeof exportsEntry === "string" ? exportsEntry : undefined) || pkg.module || pkg.main || "index.js";
      const abs = join(pkgDir, rel);
      if (existsSync(abs)) return abs;
    } catch {
      const fallback = join(pkgDir, "index.js");
      if (existsSync(fallback)) return fallback;
    }
  }
  return null;
}

export function eslintBinary(): string {
  const fromEnv = process.env.ESLINT_BIN?.trim();
  if (fromEnv && existsSync(fromEnv)) return fromEnv;
  const specialistRoot = process.env.LOTUS_SPECIALIST_ROOT?.trim() || join(homedir(), ".lotus-tools");
  const candidates = [
    join(specialistRoot, "bin", "eslint"),
    join(specialistRoot, "eslint", "node_modules", ".bin", "eslint"),
    join(process.cwd(), "node_modules", ".bin", "eslint"),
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
  if (
    low.includes("eval") ||
    low.includes("child-process") ||
    low.includes("new-func") ||
    low.includes("non-literal-require")
  ) {
    return "sink_command";
  }
  if (low.includes("fs-filename") || low.includes("path")) return "sink_path";
  if (low.includes("innerhtml") || low.includes("unsanitized") || low.includes("xss") || low.includes("script-url")) {
    return "sink_html";
  }
  if (low.includes("object-injection") || low.includes("proto")) return "sink_deserialization";
  return "static_finding";
}

export function parseEslintJsonOutput(rawJson: string, defaultFile = "index.js"): ProgramFact[] {
  const facts: ProgramFact[] = [];
  let parsed: any[];
  try {
    parsed = JSON.parse(rawJson || "[]");
  } catch {
    return facts;
  }
  if (!Array.isArray(parsed)) return facts;
  for (const entry of parsed) {
    const file = String(entry?.filePath || defaultFile);
    const messages = Array.isArray(entry?.messages) ? entry.messages : [];
    for (const m of messages) {
      if (!m?.ruleId) continue;
      const ruleId = String(m.ruleId);
      const message = String(m.message || ruleId);
      const line = Number(m.line || 1);
      const sev: FactSeverity = m.severity === 2 ? "high" : "medium";
      facts.push({
        id: createHash("sha256").update(`eslint|${file}|${line}|${ruleId}`).digest("hex").slice(0, 24),
        kind: mapEslintRuleKind(ruleId, message),
        language: "javascript",
        file,
        line,
        severity: sev,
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

function buildFlatEslintConfig(isTypeScript: boolean, isJsx: boolean): string {
  const secPath = resolveEslintPackageEntry("eslint-plugin-security");
  const unsanPath = resolveEslintPackageEntry("eslint-plugin-no-unsanitized");
  const tsParserPath = isTypeScript ? resolveEslintPackageEntry("@typescript-eslint/parser") : null;

  const imports: string[] = [];
  const pluginsEntries: string[] = [];
  const rulesEntries: string[] = [
    `"no-eval": "error"`,
    `"no-implied-eval": "error"`,
    `"no-new-func": "error"`,
    `"no-script-url": "error"`,
  ];

  if (secPath) {
    imports.push(`import securityPlugin from ${JSON.stringify(pathToFileURL(secPath).href)};`);
    pluginsEntries.push(`security: securityPlugin.default || securityPlugin`);
    rulesEntries.push(
      `"security/detect-eval-with-expression": "error"`,
      `"security/detect-child-process": "error"`,
      `"security/detect-non-literal-fs-filename": "warn"`,
      `"security/detect-non-literal-require": "warn"`,
      `"security/detect-non-literal-regexp": "warn"`,
      `"security/detect-object-injection": "warn"`,
      `"security/detect-unsafe-regex": "warn"`,
      `"security/detect-buffer-noassert": "error"`,
      `"security/detect-disable-mustache-escape": "error"`,
      `"security/detect-no-csrf-before-method-override": "error"`,
      `"security/detect-possible-timing-attacks": "warn"`,
      `"security/detect-pseudoRandomBytes": "warn"`,
      `"security/detect-bidi-characters": "error"`,
    );
  }
  if (unsanPath) {
    imports.push(`import noUnsanitized from ${JSON.stringify(pathToFileURL(unsanPath).href)};`);
    pluginsEntries.push(`"no-unsanitized": noUnsanitized.default || noUnsanitized`);
    rulesEntries.push(
      `"no-unsanitized/method": "error"`,
      `"no-unsanitized/property": "error"`,
    );
  }
  if (tsParserPath) {
    imports.push(`import tsParser from ${JSON.stringify(pathToFileURL(tsParserPath).href)};`);
  }

  const languageOptionsLines: string[] = [
    `ecmaVersion: "latest"`,
    `sourceType: "module"`,
    `parserOptions: { ecmaFeatures: { jsx: ${isJsx ? "true" : "false"} } }`,
  ];
  if (tsParserPath) {
    languageOptionsLines.push(`parser: tsParser.default || tsParser`);
  }

  return `${imports.join("\n")}
export default [{
  files: ["**/*.{js,mjs,cjs,jsx,ts,mts,cts,tsx}"],
  languageOptions: {
    ${languageOptionsLines.join(",\n    ")}
  },
  ${pluginsEntries.length > 0 ? `plugins: { ${pluginsEntries.join(", ")} },` : ""}
  rules: {
    ${rulesEntries.join(",\n    ")}
  }
}];
`;
}

export function runEslintSecurityAnalysis(req: EslintSecurityRequest): EslintSecurityResult {
  if (!isEslintAvailable()) {
    return { adapter: "eslint-security", status: "unavailable", facts: [] };
  }
  const tmpDir = mkdtempSync(join(tmpdir(), "lotus-eslint-"));
  try {
    const extMatch = req.file.match(/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i);
    const ext = extMatch ? extMatch[0].toLowerCase() : ".js";
    const isTs = /\.(?:[cm]?ts|tsx)$/.test(ext);
    const isJsx = /\.(?:jsx|tsx)$/.test(ext);
    const targetPath = join(tmpDir, `target${ext}`);
    mkdirSync(dirname(targetPath), { recursive: true });
    writeFileSync(targetPath, req.source, "utf8");
    const cfgPath = join(tmpDir, "eslint.config.mjs");
    writeFileSync(cfgPath, buildFlatEslintConfig(isTs, isJsx), "utf8");
    const proc = spawnSync(
      eslintBinary(),
      ["--no-config-lookup", "-c", cfgPath, "-f", "json", targetPath],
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
