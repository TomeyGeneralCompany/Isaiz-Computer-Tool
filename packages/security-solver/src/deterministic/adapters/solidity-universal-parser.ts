/**
 * Universal Solidity Parser (0.1.x through 0.8.30+).
 *
 * Wraps `@solidity-parser/parser` with:
 *   1. Exact-length, line-preserving pre-normalization for both ancient
 *      Solidity (0.1.x - 0.4.x: `throw;`, `var`, `years`, `constant` functions)
 *      and bleeding-edge Solidity (0.8.24+: `transient` storage location,
 *      `0.8.29+` `layout at <expr>` custom storage layouts) so AST `range` and
 *      `loc` offsets stay 1-to-1 with original source text.
 *   2. Resilient structural fallback AST builder so ZERO `.sol` files are ever
 *      silently dropped from ProgramFactsGraph or SoliditySourceIndex.
 */

import { parse as parseSolidityRaw } from "@solidity-parser/parser";

export type UniversalParseMode = "raw" | "normalized" | "fallback";

export interface UniversalSolidityParseResult {
  ast: any;
  mode: UniversalParseMode;
  normalizedChanges: string[];
  detectedEra: string;
}

export function detectSolidityEra(source: string): string {
  const m = /\bpragma\s+solidity\s+([^;]+);/i.exec(source);
  if (m) {
    const p = m[1].trim();
    if (/0\.[123]\./.test(p)) return "0.1-0.3-frontier-homestead";
    if (/0\.4\./.test(p)) return "0.4-byzantium";
    if (/0\.5\./.test(p)) return "0.5-petersburg";
    if (/0\.6\./.test(p)) return "0.6-istanbul";
    if (/0\.7\./.test(p)) return "0.7-berlin";
    if (/0\.8\.(?:2[4-9]|[3-9]\d)/.test(p)) return "0.8.24+-cancun-prague";
    if (/0\.8\.2[0-3]\b/.test(p)) return "0.8.20-shanghai";
    if (/0\.8\./.test(p)) return "0.8.x-modern";
    return p.slice(0, 32);
  }
  if (/\b(?:throw\s*;|suicide\s*\(|sha3\s*\(|\bvar\s+[A-Za-z_])/.test(source)) {
    return "0.1-0.4-legacy-no-pragma";
  }
  if (/\btransient\b|\blayout\s+at\b/.test(source)) {
    return "0.8.24+-cancun-prague";
  }
  return "unspecified";
}

function sameLenSpaces(text: string): string {
  return text.replace(/[^\r\n]/g, " ");
}

export function normalizeSolidityPreservingOffsets(source: string): {
  text: string;
  changes: string[];
} {
  let out = source;
  const changes: string[] = [];

  out = out.replace(/\bthrow(\s*);/g, (_m, ws) => {
    changes.push("legacy_throw");
    return "     " + ws + ";";
  });
  out = out.replace(/\bvar(?=\s+[A-Za-z_])/g, () => {
    changes.push("legacy_var");
    return "int";
  });
  out = out.replace(/(?<=\d\s+)years\b/g, () => {
    changes.push("legacy_years");
    return "days ";
  });
  out = out.replace(
    /(\b(?:uint\d*|int\d*|address|bool|bytes\d*|string|mapping\s*\([^)]*\)|[A-Z][A-Za-z0-9_]*)\b[^;\n{]*?)\btransient\b/g,
    (_m, prefix) => {
      changes.push("cancun_transient");
      return prefix + "         ";
    },
  );
  out = out.replace(
    /(\b(?:abstract\s+)?contract\s+[A-Za-z_][A-Za-z0-9_]*(?:\s+is\s+[^{]+?)?)\s+(layout\s+at\s+[^{]+?)(?=\s*\{)/g,
    (_m, head, layoutClause) => {
      changes.push("custom_storage_layout");
      return head + " " + sameLenSpaces(layoutClause);
    },
  );
  out = out.replace(
    /(\breturns\s*\([^)]*\)\s+)\bconstant\b/g,
    (_m, head) => {
      changes.push("legacy_constant_after_returns");
      return head + "view    ";
    },
  );
  out = out.replace(
    /(\bfunction\b[^{;\n]*?)\bconstant\b(?=[^{;\n]*(?:\breturns\b|\{|;))/g,
    (_m, head) => {
      changes.push("legacy_function_constant");
      return head + "view    ";
    },
  );

  return { text: out, changes: [...new Set(changes)] };
}

function buildLineStarts(source: string): number[] {
  const starts = [0];
  for (let i = 0; i < source.length; i++) {
    if (source.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function offsetToLoc(lineStarts: number[], offset: number): { line: number; column: number } {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  const idx = Math.max(0, hi);
  return { line: idx + 1, column: offset - lineStarts[idx] };
}

function findMatchingBrace(source: string, openIndex: number): number {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inLineComment = false;
  let inBlockComment = false;
  for (let i = openIndex; i < source.length; i++) {
    const ch = source[i];
    const next = source[i + 1];
    if (inLineComment) { if (ch === "\n") inLineComment = false; continue; }
    if (inBlockComment) { if (ch === "*" && next === "/") { inBlockComment = false; i++; } continue; }
    if (inSingle) { if (ch === "\\") { i++; continue; } if (ch === "'") inSingle = false; continue; }
    if (inDouble) { if (ch === "\\") { i++; continue; } if (ch === '"') inDouble = false; continue; }
    if (ch === "/" && next === "/") { inLineComment = true; i++; continue; }
    if (ch === "/" && next === "*") { inBlockComment = true; i++; continue; }
    if (ch === "'") { inSingle = true; continue; }
    if (ch === '"') { inDouble = true; continue; }
    if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return source.length - 1;
}

function parseParamList(raw: string): any[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const params: any[] = [];
  for (const part of trimmed.split(",")) {
    const p = part.trim();
    if (!p) continue;
    const tokens = p.split(/\s+/).filter((t) => !["memory", "calldata", "storage"].includes(t));
    if (tokens.length === 0) continue;
    params.push({
      type: "VariableDeclaration",
      name: tokens.length > 1 ? tokens[tokens.length - 1] : null,
      typeName: { type: "ElementaryTypeName", name: tokens[0] },
    });
  }
  return params;
}

export function buildStructuralFallbackAst(source: string): any {
  const lineStarts = buildLineStarts(source);
  const children: any[] = [];

  for (const m of source.matchAll(/\bpragma\s+([A-Za-z_]+)\s+([^;]+);/g)) {
    const start = m.index ?? 0;
    const end = start + m[0].length - 1;
    children.push({
      type: "PragmaDirective",
      name: m[1],
      value: m[2].trim(),
      range: [start, end],
      loc: { start: offsetToLoc(lineStarts, start), end: offsetToLoc(lineStarts, end) },
    });
  }
  for (const m of source.matchAll(/\bimport\s+(?:[^"';]*?\s+from\s+)?["']([^"']+)["']\s*;/g)) {
    const start = m.index ?? 0;
    const end = start + m[0].length - 1;
    children.push({
      type: "ImportDirective",
      path: m[1],
      range: [start, end],
      loc: { start: offsetToLoc(lineStarts, start), end: offsetToLoc(lineStarts, end) },
    });
  }

  const contractRe =
    /\b(?:abstract\s+)?(contract|interface|library)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+is\s+([^{]+?))?(?:\s+layout\s+at\s+[^{]+?)?\s*\{/g;
  for (const m of source.matchAll(contractRe)) {
    const start = m.index ?? 0;
    const kind = m[1];
    const name = m[2];
    const basesRaw = m[3] || "";
    const openBrace = start + m[0].lastIndexOf("{");
    const closeBrace = findMatchingBrace(source, openBrace);
    const body = source.slice(openBrace + 1, closeBrace);
    const bodyBaseOffset = openBrace + 1;

    const baseContracts = basesRaw
      .split(",")
      .map((b) => b.trim().replace(/\(.*$/, "").trim())
      .filter(Boolean)
      .map((baseName) => ({
        type: "InheritanceSpecifier",
        baseName: { type: "UserDefinedTypeName", namePath: baseName },
        loc: { start: offsetToLoc(lineStarts, start), end: offsetToLoc(lineStarts, openBrace) },
      }));

    const subNodes: any[] = [];
    for (const mm of body.matchAll(/\bmodifier\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*\{/g)) {
      const mStart = bodyBaseOffset + (mm.index ?? 0);
      const mOpen = mStart + mm[0].lastIndexOf("{");
      const mClose = findMatchingBrace(source, mOpen);
      subNodes.push({
        type: "ModifierDefinition",
        name: mm[1],
        parameters: parseParamList(mm[2] || ""),
        range: [mStart, mClose],
        loc: { start: offsetToLoc(lineStarts, mStart), end: offsetToLoc(lineStarts, mClose) },
      });
    }

    const fnRe =
      /\b(function\s*([A-Za-z_][A-Za-z0-9_]*)?|constructor|receive|fallback)\s*\(([^)]*)\)([^{;]*?)(\{|;)/g;
    for (const fm of body.matchAll(fnRe)) {
      const head = fm[1];
      const isConstructor = head === "constructor" || (Boolean(fm[2]) && fm[2] === name);
      const isReceive = head === "receive";
      const isFallback = head === "fallback" || (head.startsWith("function") && !fm[2]);
      const fnName = isConstructor || isReceive || isFallback ? null : fm[2] || null;
      const tail = fm[4] || "";
      const fStart = bodyBaseOffset + (fm.index ?? 0);
      const fEnd =
        fm[5] === "{"
          ? findMatchingBrace(source, fStart + fm[0].length - 1)
          : fStart + fm[0].length - 1;
      const visMatch = /\b(external|public|internal|private)\b/.exec(tail);
      const mutMatch = /\b(payable|view|pure|constant)\b/.exec(tail);
      const modifiers: any[] = [];
      const cleanedTail = tail
        .replace(/\breturns\s*\([^)]*\)/g, "")
        .replace(/\b(?:external|public|internal|private|payable|view|pure|constant|virtual|override)\b/g, "");
      for (const modM of cleanedTail.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
        modifiers.push({ type: "ModifierInvocation", name: modM[1] });
      }
      subNodes.push({
        type: "FunctionDefinition",
        name: fnName,
        isConstructor,
        isFallback,
        isReceiveEther: isReceive,
        visibility: visMatch ? visMatch[1] : isConstructor ? "public" : "default",
        stateMutability: mutMatch ? (mutMatch[1] === "constant" ? "view" : mutMatch[1]) : null,
        parameters: parseParamList(fm[3] || ""),
        modifiers,
        body: fm[5] === "{" ? { type: "Block", statements: [] } : null,
        range: [fStart, fEnd],
        loc: { start: offsetToLoc(lineStarts, fStart), end: offsetToLoc(lineStarts, fEnd) },
      });
    }

    let depth = 0;
    const lines = body.split("\n");
    let runningOffset = bodyBaseOffset;
    for (const line of lines) {
      if (depth === 0) {
        const sv =
          /^\s*(mapping\s*\([^)]+\)|(?:uint\d*|int\d*|address|bool|bytes\d*|string|[A-Z][A-Za-z0-9_]*)(?:\[\d*\])*)\s+(?:(public|private|internal|constant|immutable|transient|override)\s+)*([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;)/.exec(
            line,
          );
        if (sv && !/^\s*(?:return|event|error|struct|enum|modifier|function|using|type)\b/.test(line)) {
          const vis = /\b(public|private|internal)\b/.exec(line)?.[1] || "internal";
          subNodes.push({
            type: "StateVariableDeclaration",
            variables: [
              {
                type: "VariableDeclaration",
                name: sv[3],
                visibility: vis,
                isConstant: /\bconstant\b/.test(line),
                isImmutable: /\bimmutable\b/.test(line),
                typeName: { type: "ElementaryTypeName", name: sv[1].trim() },
              },
            ],
            range: [runningOffset, runningOffset + line.length],
            loc: {
              start: offsetToLoc(lineStarts, runningOffset),
              end: offsetToLoc(lineStarts, runningOffset + line.length),
            },
          });
        }
      }
      for (const ch of line) {
        if (ch === "{") depth++;
        else if (ch === "}") depth = Math.max(0, depth - 1);
      }
      runningOffset += line.length + 1;
    }

    children.push({
      type: "ContractDefinition",
      name,
      kind,
      baseContracts,
      subNodes,
      range: [start, closeBrace],
      loc: { start: offsetToLoc(lineStarts, start), end: offsetToLoc(lineStarts, closeBrace) },
    });
  }

  return {
    type: "SourceUnit",
    children,
    range: [0, Math.max(0, source.length - 1)],
    loc: {
      start: { line: 1, column: 0 },
      end: offsetToLoc(lineStarts, Math.max(0, source.length - 1)),
    },
  };
}

export function parseSolidityUniversal(
  source: string,
  options?: { strict?: boolean },
): UniversalSolidityParseResult {
  const strict = Boolean(options?.strict);
  const detectedEra = detectSolidityEra(source);
  const hasContractToken = /\b(?:contract|interface|library)\s+[A-Za-z_]/.test(source);
  let lastErr: unknown = null;

  try {
    const ast: any = parseSolidityRaw(source, { loc: true, range: true, tolerant: !strict });
    const hasParsedContracts = (ast?.children || []).some((c: any) => c.type === "ContractDefinition");
    if (!hasContractToken || hasParsedContracts) {
      return { ast, mode: "raw", normalizedChanges: [], detectedEra };
    }
  } catch (err) {
    lastErr = err;
  }

  const normalized = normalizeSolidityPreservingOffsets(source);
  if (normalized.changes.length > 0) {
    try {
      const ast: any = parseSolidityRaw(normalized.text, { loc: true, range: true, tolerant: !strict });
      const hasParsedContracts = (ast?.children || []).some((c: any) => c.type === "ContractDefinition");
      if (!hasContractToken || hasParsedContracts) {
        return {
          ast,
          mode: "normalized",
          normalizedChanges: normalized.changes,
          detectedEra,
        };
      }
    } catch (err) {
      lastErr = err;
    }
  }

  if (strict) {
    throw lastErr instanceof Error ? lastErr : new Error("Solidity syntax error");
  }

  return {
    ast: buildStructuralFallbackAst(source),
    mode: "fallback",
    normalizedChanges: normalized.changes,
    detectedEra,
  };
}
