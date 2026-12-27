/**
 * Tree-sitter (MIT) multi-language CST structural facts adapter.
 *
 * Bridges to scripts/adapters/treesitter_facts.py (tree-sitter grammars +
 * structural fallbacks) for error-tolerant multi-language symbol, sink, guard,
 * and call extraction across Solidity, Vyper, JavaScript/TypeScript, Python,
 * Java, Go, Rust, and C/C++.
 */
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { pythonRuntimeCommand } from "./python-runtime";
import type {
  AdapterExtractionInput,
  AdapterExtractionResult,
  FactLanguage,
  FactSeverity,
  ProgramEdge,
  ProgramFact,
  ProgramFactKind,
  ProgramFactsAdapter,
  ProgramSymbol,
  ProgramSymbolKind,
} from "../program-facts";

function findScriptPath(): string | null {
  const candidates = [
    process.env.PROJECT_ROOT ? join(process.env.PROJECT_ROOT, "scripts/adapters/treesitter_facts.py") : "",
    join(process.cwd(), "scripts/adapters/treesitter_facts.py"),
    resolve(process.cwd(), "../../scripts/adapters/treesitter_facts.py"),
  ].filter(Boolean);
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return null;
}

const SUPPORTED_EXTENSIONS_RE =
  /\.(?:sol|vy|py|[cm]?js|jsx|[cm]?ts|tsx|java|go|rs|c|h|cc|cpp|cxx|hpp|hh)$/i;

function mapSymbolKind(rawKind: unknown): ProgramSymbolKind {
  switch (String(rawKind || "")) {
    case "contract":
      return "contract";
    case "library":
      return "library";
    case "interface":
      return "interface";
    case "modifier":
      return "modifier";
    case "class":
      return "class";
    case "method":
      return "method";
    case "state_var":
      return "state_var";
    default:
      return "function";
  }
}

function mapTreeSitterFact(rawKind: string, detail: string): { kind: ProgramFactKind; severity: FactSeverity } {
  if (rawKind === "entry_point") return { kind: "entry_point", severity: "info" };
  if (rawKind === "auth_guard") return { kind: "auth_guard", severity: "info" };
  const low = detail.toLowerCase();
  if (
    low.includes("delegatecall") ||
    low.includes("callcode") ||
    low.includes("selfdestruct") ||
    low.includes("suicide") ||
    low.includes("sstore") ||
    low.includes("tstore") ||
    low.includes("create2") ||
    low.includes("raw_call") ||
    low.includes("unsafe ") ||
    low.includes("invoke_signed")
  ) {
    return { kind: "privileged_primitive", severity: "high" };
  }
  if (low.includes("tx.origin") || low.includes("ecrecover")) {
    return { kind: "static_finding", severity: "high" };
  }
  if (
    low.includes("innerhtml") ||
    low.includes("dangerouslysetinnerhtml") ||
    low.includes("mark_safe") ||
    low.includes("render_template_string") ||
    low.includes("document.write") ||
    low.includes("template.html")
  ) {
    return { kind: "sink_html", severity: "high" };
  }
  if (
    low.includes("executequery") ||
    low.includes("executeupdate") ||
    low.includes("createstatement") ||
    low.includes("db.query") ||
    low.includes("sql")
  ) {
    return { kind: "sink_sql", severity: "high" };
  }
  if (
    low.includes("readobject") ||
    low.includes("pickle") ||
    low.includes("yaml.load") ||
    low.includes("xmldecoder") ||
    low.includes("marshal")
  ) {
    return { kind: "sink_deserialization", severity: "critical" };
  }
  if (
    low.includes("readfile") ||
    low.includes("readstring") ||
    low.includes("send_file") ||
    low.includes("extractall") ||
    low.includes("zipentry") ||
    low.includes("filepath.join")
  ) {
    return { kind: "sink_path", severity: "high" };
  }
  return { kind: "sink_command", severity: "high" };
}

export function isTreeSitterAvailable(): boolean {
  try {
    execFileSync(pythonRuntimeCommand(), ["-c", "import tree_sitter"], { stdio: "ignore", timeout: 4000 });
    return true;
  } catch {
    return false;
  }
}

export const treeSitterFactsAdapter: ProgramFactsAdapter = {
  name: "tree-sitter",
  languages: ["solidity", "vyper", "python", "javascript", "java", "go", "rust", "c_cpp"],
  license: "MIT",
  role: "Error-tolerant multi-language CST/structural symbol, guard, and sink extraction via Tree-sitter",
  extract(input: AdapterExtractionInput): AdapterExtractionResult {
    const supported = input.sources.filter((s) => SUPPORTED_EXTENSIONS_RE.test(s.path));
    if (supported.length === 0) return { symbols: [], facts: [], edges: [] };
    const script = findScriptPath();
    if (!script) return { symbols: [], facts: [], edges: [] };
    try {
      const stdout = execFileSync(pythonRuntimeCommand(), [script], {
        input: JSON.stringify({ sources: supported.map((s) => ({ path: s.path, content: s.content })) }),
        encoding: "utf8",
        timeout: 15_000,
        maxBuffer: 16 * 1024 * 1024,
        stdio: ["pipe", "pipe", "ignore"],
      });
      const parsed = JSON.parse(stdout || "{}");
      const symbols: ProgramSymbol[] = (parsed.symbols || []).map((s: any) => ({
        id: String(s.id),
        language: (s.language || "unknown") as FactLanguage,
        file: String(s.file),
        line: Number(s.line || 1),
        endLine: s.endLine ? Number(s.endLine) : undefined,
        kind: mapSymbolKind(s.kind),
        name: String(s.name),
        qualifiedName: String(s.qualifiedName || s.name),
        modifiers: Array.isArray(s.modifiers) ? s.modifiers.map(String) : [],
        params: [],
      }));
      const facts: ProgramFact[] = (parsed.facts || []).map((f: any) => {
        const detail = String(f.summary || f.detail || "");
        const mapped = mapTreeSitterFact(String(f.kind || ""), detail);
        const lang = (f.attributes?.language || "unknown") as FactLanguage;
        return {
          id: String(f.id),
          kind: mapped.kind,
          language: lang,
          file: String(f.file),
          line: Number(f.line || 1),
          symbol: f.symbol ? String(f.symbol) : undefined,
          severity: mapped.severity,
          adapter: "tree-sitter",
          detail,
          metadata: f.attributes && typeof f.attributes === "object" ? f.attributes : undefined,
        };
      });
      const edges: ProgramEdge[] = (parsed.edges || []).map((e: any) => ({
        from: String(e.from),
        to: String(e.to),
        kind: "calls",
        file: String(e.file),
        line: Number(e.line || 1),
      }));
      return { symbols, facts, edges };
    } catch {
      return { symbols: [], facts: [], edges: [] };
    }
  },
};
