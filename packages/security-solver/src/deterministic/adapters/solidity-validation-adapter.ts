/**
 * Solidity Validation Tools Adapter.
 *
 * Bridges LOTUS's deterministic analyzer to the pinned local validation libraries
 * provisioned under `scripts/solidity-validation-tools/`:
 *   - `solc-typed-ast`: compiler-backed typed AST reader
 *   - `solidity-ast`: AST traversal & declaration dereferencing
 *   - `@openzeppelin/upgrades-core`: storage-layout & upgrade-safety validation
 *   - `eth-scribble`: source-level property specification instrumentation
 *
 * Strictly source-grounded: compiles only acquired repository sources, never
 * fabricates mocks or performs network requests, and degrades gracefully when
 * optional local dependencies are unavailable.
 */

import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, posix as pathPosix, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { SolidityProbeDeclaration } from "../../solidity-probe-inputs";

export interface CompilerDeclarationSummary {
  sourceName: string;
  name: string;
  id: number;
  functions: string[];
}

export interface UpgradeSafetyReport {
  contract: string;
  ok: boolean;
  explanation: string;
}

export interface SolidityValidationInspectionResult {
  available: boolean;
  compiled: boolean;
  compilerVersion?: string;
  typedFunctionCount: number;
  declarations: CompilerDeclarationSummary[];
  upgradeSafetyReports: UpgradeSafetyReport[];
  error?: string;
}

export interface SolidityOverloadResolutionResult {
  available: boolean;
  compiled: boolean;
  expandedSelectors: string[];
  overloadsDisambiguated: number;
  compilerDisambiguated: number;
  astDisambiguated: number;
  upgradeSafetyReports: UpgradeSafetyReport[];
}

export interface ScribbleInstrumentationResult {
  available: boolean;
  ok: boolean;
  instrumentedSource?: string;
  error?: string;
}

interface SourceEntry {
  path: string;
  content: string;
}

const inspectionCache = new Map<string, SolidityValidationInspectionResult>();
const MAX_INSPECTION_CACHE = 256;

const UPGRADEABLE_HINT_RE =
  /\b(?:Initializable|Upgradeable|UUPSUpgradeable|TransparentUpgradeableProxy|ERC1967Upgrade)\b|function\s+initialize\s*\(/;

function candidateRoots(projectRoot?: string): string[] {
  const roots: string[] = [];
  if (projectRoot) roots.push(resolve(projectRoot));
  if (process.env.PROJECT_ROOT) roots.push(resolve(process.env.PROJECT_ROOT));
  roots.push(resolve(process.cwd()));
  try {
    const here = dirname(fileURLToPath(import.meta.url));
    roots.push(resolve(here, "../../../../.."));
  } catch {
    // ignore if import.meta.url is unavailable
  }
  return [...new Set(roots)];
}

export function findSolidityValidationToolsDir(projectRoot?: string): string | null {
  for (const root of candidateRoots(projectRoot)) {
    const dir = join(root, "scripts", "solidity-validation-tools");
    if (existsSync(join(dir, "compiler-validation.cjs"))) {
      return dir;
    }
  }
  return null;
}

function findReproductionRuntimeDir(projectRoot?: string): string | null {
  for (const root of candidateRoots(projectRoot)) {
    const dir = join(root, "scripts", "reproduction-runtime");
    if (existsSync(join(dir, "package.json"))) {
      return dir;
    }
  }
  return null;
}

export function isSolidityValidationToolsAvailable(projectRoot?: string): boolean {
  const dir = findSolidityValidationToolsDir(projectRoot);
  if (!dir) return false;
  const nm = join(dir, "node_modules");
  return (
    existsSync(join(nm, "solc-typed-ast", "package.json")) &&
    existsSync(join(nm, "solidity-ast", "package.json")) &&
    existsSync(join(nm, "@openzeppelin", "upgrades-core", "package.json")) &&
    existsSync(join(nm, "eth-scribble", "package.json"))
  );
}

function selectPinnedSolc(
  sourceContent: string,
  toolsDir: string,
  projectRoot?: string,
): { solc: any; version: string } | null {
  const pragmaMatch = /pragma\s+solidity\s+([^;]+);/i.exec(sourceContent);
  const pragma = pragmaMatch ? pragmaMatch[1] : "";
  const versionHints: string[] = [];
  if (/\b0\.5\./.test(pragma)) versionHints.push("solc_0_5", "solc_0_6", "solc");
  else if (/\b0\.6\./.test(pragma)) versionHints.push("solc_0_6", "solc_0_7", "solc");
  else if (/\b0\.7\./.test(pragma)) versionHints.push("solc_0_7", "solc_0_8_4", "solc");
  else if (/\b0\.8\.(?:[0-4])\b/.test(pragma)) versionHints.push("solc_0_8_4", "solc");
  else versionHints.push("solc", "solc_0_8_4", "solc_0_7", "solc_0_6", "solc_0_5");

  const reproDir = findReproductionRuntimeDir(projectRoot);
  if (reproDir && existsSync(join(reproDir, "node_modules"))) {
    const reproRequire = createRequire(join(reproDir, "package.json"));
    for (const pkg of versionHints) {
      try {
        const mod = reproRequire(pkg);
        if (mod && typeof mod.compile === "function") {
          const ver = typeof mod.version === "function" ? String(mod.version()).split("+")[0] : "0.8.4";
          return { solc: mod, version: ver };
        }
      } catch {
        // try next pinned compiler
      }
    }
  }

  try {
    const toolsRequire = createRequire(join(toolsDir, "package.json"));
    const mod = toolsRequire("solc");
    if (mod && typeof mod.compile === "function") {
      const ver = typeof mod.version === "function" ? String(mod.version()).split("+")[0] : "0.8.4";
      return { solc: mod, version: ver };
    }
  } catch {
    // solc not installed in tools dir
  }
  return null;
}

function buildImportResolver(
  entryPath: string,
  allSources: readonly SourceEntry[],
  resolvedSources?: Record<string, { content: string }>,
): (importPath: string) => { contents: string } | { error: string } {
  const normalizedByPath = new Map<string, string>();
  const allEntries: Array<{ norm: string; content: string }> = [];
  for (const s of allSources) {
    const norm = s.path.replace(/\\/g, "/").replace(/^\.\//, "");
    normalizedByPath.set(norm, s.content);
    allEntries.push({ norm, content: s.content });
  }
  const entryNorm = entryPath.replace(/\\/g, "/").replace(/^\.\//, "");
  const entryDir = pathPosix.dirname(entryNorm);
  const entryPrefix = entryNorm.includes("/") ? entryNorm.split("/")[0] + "/" : "";

  const record = (importPath: string, contents: string) => {
    if (resolvedSources) resolvedSources[importPath] = { content: contents };
    return { contents };
  };

  return (importPath: string) => {
    const clean = importPath.replace(/\\/g, "/").replace(/^\.\//, "");
    if (normalizedByPath.has(clean)) {
      return record(importPath, normalizedByPath.get(clean)!);
    }
    const rel = pathPosix.normalize(pathPosix.join(entryDir, importPath)).replace(/^\.\//, "");
    if (normalizedByPath.has(rel)) {
      return record(importPath, normalizedByPath.get(rel)!);
    }
    if (entryPrefix) {
      for (const candidate of [
        entryPrefix + clean,
        entryPrefix + "node_modules/" + clean,
        entryPrefix + "contracts/" + clean,
      ]) {
        if (normalizedByPath.has(candidate)) {
          return record(importPath, normalizedByPath.get(candidate)!);
        }
      }
    }
    // Match acquired sources by clean suffix (e.g. @openzeppelin/contracts/... or contracts/...)
    const suffixTarget = "/" + clean;
    const sameRepoMatches = entryPrefix
      ? allEntries.filter(
          (e) => e.norm.startsWith(entryPrefix) && (e.norm === clean || e.norm.endsWith(suffixTarget)),
        )
      : [];
    if (sameRepoMatches.length === 1) {
      return record(importPath, sameRepoMatches[0].content);
    }
    const suffixMatches = allEntries.filter(
      (e) => e.norm === clean || e.norm.endsWith(suffixTarget),
    );
    if (suffixMatches.length === 1) {
      return record(importPath, suffixMatches[0].content);
    }
    if (suffixMatches.length > 1 && suffixMatches.every((e) => e.content === suffixMatches[0].content)) {
      return record(importPath, suffixMatches[0].content);
    }
    return { error: `Acquired source not found for import: ${importPath}` };
  };
}

/**
 * Compile an acquired Solidity source against acquired repository imports and
 * inspect it with `solc-typed-ast`, `solidity-ast`, and `@openzeppelin/upgrades-core`.
 */
export function inspectSoliditySourceWithValidationTools(input: {
  filePath: string;
  sourceContent: string;
  allSources?: readonly SourceEntry[];
  projectRoot?: string;
}): SolidityValidationInspectionResult {
  const sha = createHash("sha256").update(input.sourceContent).digest("hex");
  const sourceCountKey = input.allSources ? input.allSources.length : 1;
  const cacheKey = `${input.filePath}:${sha}:${sourceCountKey}`;
  const cached = inspectionCache.get(cacheKey);
  if (cached) return cached;

  const toolsDir = findSolidityValidationToolsDir(input.projectRoot);
  if (!toolsDir || !isSolidityValidationToolsAvailable(input.projectRoot)) {
    return {
      available: false,
      compiled: false,
      typedFunctionCount: 0,
      declarations: [],
      upgradeSafetyReports: [],
      error: "solidity_validation_tools_not_installed",
    };
  }

  const selected = selectPinnedSolc(input.sourceContent, toolsDir, input.projectRoot);
  if (!selected) {
    return {
      available: true,
      compiled: false,
      typedFunctionCount: 0,
      declarations: [],
      upgradeSafetyReports: [],
      error: "solc_compiler_unavailable",
    };
  }

  const normalizedEntry = input.filePath.replace(/\\/g, "/").replace(/^\.\//, "");
  const allSources = input.allSources || [{ path: normalizedEntry, content: input.sourceContent }];
  const stdInput = {
    language: "Solidity",
    sources: {
      [normalizedEntry]: { content: input.sourceContent },
    },
    settings: {
      outputSelection: {
        "*": {
          "": ["ast"],
          "*": ["abi", "storageLayout", "evm.bytecode", "evm.deployedBytecode", "evm.methodIdentifiers"],
        },
      },
    },
  };

  const resolvedSources: Record<string, { content: string }> = {};
  let output: any;
  try {
    const raw = selected.solc.compile(JSON.stringify(stdInput), {
      import: buildImportResolver(normalizedEntry, allSources, resolvedSources),
    });
    output = JSON.parse(raw);
  } catch (err) {
    const res: SolidityValidationInspectionResult = {
      available: true,
      compiled: false,
      compilerVersion: selected.version,
      typedFunctionCount: 0,
      declarations: [],
      upgradeSafetyReports: [],
      error: err instanceof Error ? err.message : String(err),
    };
    cacheResult(cacheKey, res);
    return res;
  }

  const fatalErrors = (output?.errors || []).filter((e: any) => e?.severity === "error");
  if (fatalErrors.length > 0 || !output?.sources || !output?.contracts) {
    const res: SolidityValidationInspectionResult = {
      available: true,
      compiled: false,
      compilerVersion: selected.version,
      typedFunctionCount: 0,
      declarations: [],
      upgradeSafetyReports: [],
      error: fatalErrors
        .slice(0, 2)
        .map((e: any) => String(e.formattedMessage || e.message || "compile_error").slice(0, 180))
        .join(" | "),
    };
    cacheResult(cacheKey, res);
    return res;
  }

  const toolsRequire = createRequire(join(toolsDir, "package.json"));
  let inspected: { typedFunctionCount: number; declarations: CompilerDeclarationSummary[] };
  try {
    const { inspectCompilerOutput } = toolsRequire(join(toolsDir, "compiler-validation.cjs"));
    inspected = inspectCompilerOutput(output);
  } catch (err) {
    const res: SolidityValidationInspectionResult = {
      available: true,
      compiled: true,
      compilerVersion: selected.version,
      typedFunctionCount: 0,
      declarations: [],
      upgradeSafetyReports: [],
      error: err instanceof Error ? err.message : String(err),
    };
    cacheResult(cacheKey, res);
    return res;
  }

  const upgradeSafetyReports: UpgradeSafetyReport[] = [];
  if (UPGRADEABLE_HINT_RE.test(input.sourceContent)) {
    try {
      const { UpgradeableContract } = toolsRequire("@openzeppelin/upgrades-core");
      const entryDecls = inspected.declarations.filter((d) => d.sourceName === normalizedEntry);
      for (const decl of entryDecls) {
        const artifact = output.contracts?.[normalizedEntry]?.[decl.name];
        if (!artifact?.storageLayout) continue;
        try {
          const fullName = `${normalizedEntry}:${decl.name}`;
          const upgradeStdInput = {
            ...stdInput,
            sources: { ...stdInput.sources, ...resolvedSources },
          };
          const uc = new UpgradeableContract(
            fullName,
            upgradeStdInput,
            output,
            { kind: "transparent" },
            selected.version,
          );
          const report = uc.getErrorReport();
          upgradeSafetyReports.push({
            contract: decl.name,
            ok: Boolean(report?.ok),
            explanation: report?.ok ? "" : String(report.explain(false) || "").slice(0, 400),
          });
        } catch {
          // Non-upgradeable helper/interface/library in same file — skip cleanly
        }
      }
    } catch {
      // upgrades-core unavailable or incompatible with compiler output
    }
  }

  const res: SolidityValidationInspectionResult = {
    available: true,
    compiled: true,
    compilerVersion: selected.version,
    typedFunctionCount: inspected.typedFunctionCount,
    declarations: inspected.declarations,
    upgradeSafetyReports,
  };
  cacheResult(cacheKey, res);
  return res;
}

function cacheResult(key: string, value: SolidityValidationInspectionResult): void {
  if (inspectionCache.size >= MAX_INSPECTION_CACHE) {
    const oldest = inspectionCache.keys().next().value;
    if (oldest !== undefined) inspectionCache.delete(oldest);
  }
  inspectionCache.set(key, value);
}

/**
 * Disambiguate overloaded Solidity `send` selectors using compiler-derived ABI
 * signatures from `solc-typed-ast` + `solidity-ast` when compilation succeeds,
 * falling back cleanly to AST-resolved declaration inputs so overloaded core
 * entrypoints (e.g. `DInterest.deposit`) become distinct, unblocked candidates.
 */
export function resolveOverloadedSelectorsForSource(input: {
  filePath: string;
  sourceContent: string;
  selectors: readonly string[];
  menu: readonly SolidityProbeDeclaration[];
  allSources?: readonly SourceEntry[];
  projectRoot?: string;
}): SolidityOverloadResolutionResult {
  const sendEntriesByBare = new Map<string, SolidityProbeDeclaration[]>();
  for (const entry of input.menu) {
    if (entry.operation !== "send") continue;
    const list = sendEntriesByBare.get(entry.selector) || [];
    list.push(entry);
    sendEntriesByBare.set(entry.selector, list);
  }

  const overloadedBares = new Set<string>();
  for (const sel of input.selectors) {
    if (sel.includes("(")) continue;
    const matches = sendEntriesByBare.get(sel) || [];
    if (matches.length > 1) overloadedBares.add(sel);
  }

  const needsUpgradeCheck = UPGRADEABLE_HINT_RE.test(input.sourceContent);
  const available = isSolidityValidationToolsAvailable(input.projectRoot);
  let inspection: SolidityValidationInspectionResult | null = null;
  if (available && (overloadedBares.size > 0 || needsUpgradeCheck)) {
    inspection = inspectSoliditySourceWithValidationTools({
      filePath: input.filePath,
      sourceContent: input.sourceContent,
      allSources: input.allSources,
      projectRoot: input.projectRoot,
    });
  }

  const normalizedEntry = input.filePath.replace(/\\/g, "/").replace(/^\.\//, "");
  const compilerMethodsByContract = new Map<string, string[]>();
  if (inspection?.compiled) {
    for (const decl of inspection.declarations) {
      if (decl.sourceName === normalizedEntry || decl.sourceName.endsWith("/" + normalizedEntry)) {
        compilerMethodsByContract.set(decl.name, decl.functions);
      }
    }
  }

  const expanded: string[] = [];
  const seen = new Set<string>();
  let overloadsDisambiguated = 0;
  let compilerDisambiguated = 0;
  let astDisambiguated = 0;

  for (const sel of input.selectors) {
    if (!overloadedBares.has(sel)) {
      if (!seen.has(sel)) {
        seen.add(sel);
        expanded.push(sel);
      }
      continue;
    }
    const dot = sel.lastIndexOf(".");
    const contractName = dot > 0 ? sel.slice(0, dot) : "";
    const methodName = dot > 0 ? sel.slice(dot + 1) : sel;

    // 1. Prefer compiler-verified ABI methodIdentifiers from solc-typed-ast + solidity-ast
    const compilerFns = (compilerMethodsByContract.get(contractName) || []).filter((sig) =>
      sig.startsWith(methodName + "("),
    );
    if (compilerFns.length >= 2) {
      overloadsDisambiguated++;
      compilerDisambiguated += compilerFns.length;
      for (const sig of compilerFns) {
        const fullSel = `${contractName}.${sig}`;
        if (!seen.has(fullSel)) {
          seen.add(fullSel);
          expanded.push(fullSel);
        }
      }
      continue;
    }

    // 2. Fallback: exact AST-resolved signatures from probeMenu declarations
    const astEntries = sendEntriesByBare.get(sel) || [];
    const astResolved = astEntries
      .filter((e) => !e.inputs.includes("?"))
      .map((e) => `${e.selector}(${e.inputs.join(",")})`);
    const uniqueAst = [...new Set(astResolved)];
    if (uniqueAst.length >= 2) {
      overloadsDisambiguated++;
      astDisambiguated += uniqueAst.length;
      for (const fullSel of uniqueAst) {
        if (!seen.has(fullSel)) {
          seen.add(fullSel);
          expanded.push(fullSel);
        }
      }
      continue;
    }

    // 3. Could not safely disambiguate — keep bare selector so queue explicitly blocks it
    if (!seen.has(sel)) {
      seen.add(sel);
      expanded.push(sel);
    }
  }

  return {
    available,
    compiled: Boolean(inspection?.compiled),
    expandedSelectors: expanded,
    overloadsDisambiguated,
    compilerDisambiguated,
    astDisambiguated,
    upgradeSafetyReports: inspection?.upgradeSafetyReports || [],
  };
}

/**
 * Instrument a Solidity source containing Scribble annotations
 * (`/// #if_succeeds`, `/// #invariant`, `/// #if_updated`) using local `eth-scribble`.
 */
export function instrumentSolidityWithScribble(input: {
  sourceContent: string;
  compilerVersion?: string;
  timeoutMs?: number;
  projectRoot?: string;
}): ScribbleInstrumentationResult {
  const toolsDir = findSolidityValidationToolsDir(input.projectRoot);
  if (!toolsDir || !isSolidityValidationToolsAvailable(input.projectRoot)) {
    return { available: false, ok: false, error: "solidity_validation_tools_not_installed" };
  }
  const scribbleBin = join(toolsDir, "node_modules", ".bin", "scribble");
  if (!existsSync(scribbleBin)) {
    return { available: false, ok: false, error: "scribble_binary_missing" };
  }
  const version = input.compilerVersion || "0.8.4";
  const dir = mkdtempSync(join(tmpdir(), "lotus-scribble-"));
  try {
    writeFileSync(join(dir, "package.json"), '{"name":"lotus-scribble-run","private":true}\n');
    const srcFile = join(dir, "Target.sol");
    const outFile = join(dir, "Target.instrumented.sol");
    writeFileSync(srcFile, input.sourceContent, "utf8");
    execFileSync(
      scribbleBin,
      [
        srcFile,
        "--compiler-version",
        version,
        "--compiler-kind",
        "wasm",
        "--output-mode",
        "flat",
        "--output",
        outFile,
      ],
      {
        cwd: dir,
        timeout: input.timeoutMs ?? 60_000,
        stdio: "pipe",
      },
    );
    const instrumentedSource = readFileSync(outFile, "utf8");
    return { available: true, ok: true, instrumentedSource };
  } catch (err: any) {
    const stderr = err?.stderr ? String(err.stderr).slice(0, 300) : "";
    return {
      available: true,
      ok: false,
      error: stderr || (err instanceof Error ? err.message : String(err)),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
