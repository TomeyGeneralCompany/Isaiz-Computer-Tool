/**
 * Built-In EVM Bytecode Disassembler, Storage-Slot Layout Verifier, and
 * Multi-Era Solidity Deep Analyzer (0.1.x through 0.8.30+).
 *
 * 100% offline, zero external binary dependencies required.
 */

import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type {
  AdapterExtractionInput,
  AdapterExtractionResult,
  FactSeverity,
  ProgramFact,
  ProgramFactsAdapter,
} from "../program-facts";

export interface DisassembledInstruction {
  pc: number;
  opcode: number;
  mnemonic: string;
  operand?: string;
}

export interface EvmBytecodeDisassemblyResult {
  byteLength: number;
  instructionCount: number;
  selectors: string[];
  dangerousOpcodes: Array<{ pc: number; mnemonic: string }>;
  hasSelfdestruct: boolean;
  hasDelegatecall: boolean;
  hasCallcode: boolean;
  hasOrigin: boolean;
  hasTstore: boolean;
  hasTload: boolean;
  hasCreate2: boolean;
  hasPush0: boolean;
  instructions: DisassembledInstruction[];
}

export interface StorageSlotEntry {
  name: string;
  type: string;
  slot: number;
  offset: number;
  byteSize: number;
  line: number;
}

export interface ContractStorageLayoutReport {
  contractName: string;
  slots: StorageSlotEntry[];
  totalSlots: number;
  isUpgradeable: boolean;
  hasStorageGap: boolean;
  hasInlineInitializerWrite: boolean;
  hasConstructorWrite: boolean;
}

const OPCODE_NAMES: Record<number, string> = {
  0x00: "STOP", 0x01: "ADD", 0x02: "MUL", 0x03: "SUB", 0x04: "DIV", 0x05: "SDIV",
  0x06: "MOD", 0x07: "SMOD", 0x08: "ADDMOD", 0x09: "MULMOD", 0x0a: "EXP", 0x0b: "SIGNEXTEND",
  0x10: "LT", 0x11: "GT", 0x12: "SLT", 0x13: "SGT", 0x14: "EQ", 0x15: "ISZERO",
  0x16: "AND", 0x17: "OR", 0x18: "XOR", 0x19: "NOT", 0x1a: "BYTE", 0x1b: "SHL",
  0x1c: "SHR", 0x1d: "SAR", 0x20: "KECCAK256",
  0x30: "ADDRESS", 0x31: "BALANCE", 0x32: "ORIGIN", 0x33: "CALLER", 0x34: "CALLVALUE",
  0x35: "CALLDATALOAD", 0x36: "CALLDATASIZE", 0x37: "CALLDATACOPY", 0x38: "CODESIZE",
  0x39: "CODECOPY", 0x3a: "GASPRICE", 0x3b: "EXTCODESIZE", 0x3c: "EXTCODECOPY",
  0x3d: "RETURNDATASIZE", 0x3e: "RETURNDATACOPY", 0x3f: "EXTCODEHASH",
  0x40: "BLOCKHASH", 0x41: "COINBASE", 0x42: "TIMESTAMP", 0x43: "NUMBER",
  0x44: "PREVRANDAO", 0x45: "GASLIMIT", 0x46: "CHAINID", 0x47: "SELFBALANCE",
  0x48: "BASEFEE", 0x49: "BLOBHASH", 0x4a: "BLOBBASEFEE",
  0x50: "POP", 0x51: "MLOAD", 0x52: "MSTORE", 0x53: "MSTORE8", 0x54: "SLOAD",
  0x55: "SSTORE", 0x56: "JUMP", 0x57: "JUMPI", 0x58: "PC", 0x59: "MSIZE",
  0x5a: "GAS", 0x5b: "JUMPDEST", 0x5c: "TLOAD", 0x5d: "TSTORE", 0x5e: "MCOPY", 0x5f: "PUSH0",
  0xa0: "LOG0", 0xa1: "LOG1", 0xa2: "LOG2", 0xa3: "LOG3", 0xa4: "LOG4",
  0xf0: "CREATE", 0xf1: "CALL", 0xf2: "CALLCODE", 0xf3: "RETURN", 0xf4: "DELEGATECALL",
  0xf5: "CREATE2", 0xfa: "STATICCALL", 0xfd: "REVERT", 0xfe: "INVALID", 0xff: "SELFDESTRUCT",
};

const DANGEROUS_OPCODES = new Set([
  "SELFDESTRUCT", "DELEGATECALL", "CALLCODE", "ORIGIN", "CREATE2", "TSTORE",
]);

function opcodeMnemonic(op: number): string {
  if (op >= 0x60 && op <= 0x7f) return `PUSH${op - 0x5f}`;
  if (op >= 0x80 && op <= 0x8f) return `DUP${op - 0x7f}`;
  if (op >= 0x90 && op <= 0x9f) return `SWAP${op - 0x8f}`;
  return OPCODE_NAMES[op] || `UNKNOWN_0x${op.toString(16).padStart(2, "0")}`;
}

export function disassembleEvmBytecode(rawHex: string): EvmBytecodeDisassemblyResult {
  const clean = String(rawHex || "").replace(/^0x/i, "").replace(/[^0-9a-fA-F]/g, "");
  const bytes = Buffer.from(clean, "hex");
  const instructions: DisassembledInstruction[] = [];
  const dangerousOpcodes: Array<{ pc: number; mnemonic: string }> = [];
  const selectorSet = new Set<string>();

  let hasSelfdestruct = false;
  let hasDelegatecall = false;
  let hasCallcode = false;
  let hasOrigin = false;
  let hasTstore = false;
  let hasTload = false;
  let hasCreate2 = false;
  let hasPush0 = false;

  let pc = 0;
  while (pc < bytes.length) {
    const op = bytes[pc];
    const mnemonic = opcodeMnemonic(op);
    if (op >= 0x60 && op <= 0x7f) {
      const pushLen = op - 0x5f;
      const operand = bytes.subarray(pc + 1, Math.min(bytes.length, pc + 1 + pushLen)).toString("hex");
      instructions.push({ pc, opcode: op, mnemonic, operand: "0x" + operand });
      if (pushLen === 4 && operand.length === 8) {
        const nextPc = pc + 1 + 4;
        if (
          nextPc < bytes.length &&
          (bytes[nextPc] === 0x14 || (nextPc + 1 < bytes.length && bytes[nextPc + 1] === 0x14))
        ) {
          selectorSet.add("0x" + operand.toLowerCase());
        }
      }
      pc += 1 + pushLen;
      continue;
    }

    instructions.push({ pc, opcode: op, mnemonic });
    if (DANGEROUS_OPCODES.has(mnemonic)) dangerousOpcodes.push({ pc, mnemonic });
    if (mnemonic === "SELFDESTRUCT") hasSelfdestruct = true;
    else if (mnemonic === "DELEGATECALL") hasDelegatecall = true;
    else if (mnemonic === "CALLCODE") hasCallcode = true;
    else if (mnemonic === "ORIGIN") hasOrigin = true;
    else if (mnemonic === "TSTORE") hasTstore = true;
    else if (mnemonic === "TLOAD") hasTload = true;
    else if (mnemonic === "CREATE2") hasCreate2 = true;
    else if (mnemonic === "PUSH0") hasPush0 = true;
    pc += 1;
  }

  return {
    byteLength: bytes.length,
    instructionCount: instructions.length,
    selectors: [...selectorSet],
    dangerousOpcodes,
    hasSelfdestruct,
    hasDelegatecall,
    hasCallcode,
    hasOrigin,
    hasTstore,
    hasTload,
    hasCreate2,
    hasPush0,
    instructions,
  };
}

function estimateSolidityTypeBytes(typeStr: string): number {
  const t = typeStr.trim();
  if (t === "bool") return 1;
  if (t === "address" || t === "address payable") return 20;
  const u = /^u?int(\d+)?$/.exec(t);
  if (u) return Math.max(1, Math.min(32, Math.ceil((u[1] ? Number(u[1]) : 256) / 8)));
  const b = /^bytes(\d+)$/.exec(t);
  if (b) return Math.max(1, Math.min(32, Number(b[1])));
  return 32;
}

export function computeContractStorageLayouts(source: string): ContractStorageLayoutReport[] {
  const reports: ContractStorageLayoutReport[] = [];
  const contractRe =
    /\b(?:abstract\s+)?contract\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+is\s+([^{]+?))?(?:\s+layout\s+at\s+[^{]+?)?\s*\{/g;

  for (const m of source.matchAll(contractRe)) {
    const contractName = m[1];
    const bases = m[2] || "";
    const openIdx = (m.index ?? 0) + m[0].lastIndexOf("{");
    let depth = 0;
    let closeIdx = source.length - 1;
    for (let i = openIdx; i < source.length; i++) {
      if (source[i] === "{") depth++;
      else if (source[i] === "}") { depth--; if (depth === 0) { closeIdx = i; break; } }
    }
    const body = source.slice(openIdx + 1, closeIdx);
    const bodyStartLine = source.slice(0, openIdx + 1).split("\n").length;
    const isUpgradeable =
      /(?:Initializable|Upgradeable|UUPSUpgradeable|TransparentUpgradeableProxy|ERC1967)/.test(
        contractName + " " + bases + "\n" + body,
      ) || /\bfunction\s+initialize\s*\(/.test(body);

    const slots: StorageSlotEntry[] = [];
    let currentSlot = 0;
    let currentOffset = 0;
    let hasStorageGap = false;
    let hasInlineInitializerWrite = false;
    let hasConstructorWrite = false;

    const ctorMatch = /\bconstructor\s*\([^)]*\)[^{]*\{([^}]*)\}/.exec(body);
    if (ctorMatch && /[A-Za-z_][A-Za-z0-9_]*\s*=(?!=)/.test(ctorMatch[1])) {
      if (!/_disableInitializers\s*\(\s*\)/.test(ctorMatch[1])) hasConstructorWrite = true;
    }

    let braceDepth = 0;
    const lines = body.split("\n");
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      if (braceDepth === 0) {
        const sv =
          /^\s*(mapping\s*\([^)]+\)|(?:uint\d*|int\d*|address(?:\s+payable)?|bool|bytes\d*|string|[A-Z][A-Za-z0-9_]*)(?:\[\d*\])*)\s+(?:(public|private|internal|constant|immutable|transient|override)\s+)*([A-Za-z_][A-Za-z0-9_]*)\s*(=|;)/.exec(
            line,
          );
        if (sv && !/^\s*(?:return|event|error|struct|enum|modifier|function|using|type)\b/.test(line)) {
          const typeStr = sv[1].trim();
          const varName = sv[3];
          if (!/\b(?:constant|immutable|transient)\b/.test(line)) {
            if (/^__gap\b/.test(varName)) hasStorageGap = true;
            if (sv[4] === "=") hasInlineInitializerWrite = true;
            const byteSize = estimateSolidityTypeBytes(typeStr);
            const fixedArray = /\[(\d+)\]$/.exec(typeStr);
            if (fixedArray) {
              if (currentOffset > 0) { currentSlot++; currentOffset = 0; }
              slots.push({ name: varName, type: typeStr, slot: currentSlot, offset: 0, byteSize: 32, line: bodyStartLine + idx });
              currentSlot += Math.max(1, Number(fixedArray[1]));
            } else {
              if (currentOffset + byteSize > 32) { currentSlot++; currentOffset = 0; }
              slots.push({ name: varName, type: typeStr, slot: currentSlot, offset: currentOffset, byteSize, line: bodyStartLine + idx });
              currentOffset += byteSize;
              if (currentOffset >= 32) { currentSlot++; currentOffset = 0; }
            }
          }
        }
      }
      for (const ch of line) {
        if (ch === "{") braceDepth++;
        else if (ch === "}") braceDepth = Math.max(0, braceDepth - 1);
      }
    }

    reports.push({
      contractName,
      slots,
      totalSlots: currentOffset > 0 ? currentSlot + 1 : currentSlot,
      isUpgradeable,
      hasStorageGap,
      hasInlineInitializerWrite,
      hasConstructorWrite,
    });
  }
  return reports;
}

function stableId(parts: Array<string | number>): string {
  return createHash("sha256").update(parts.join("|")).digest("hex").slice(0, 16);
}

function parsePragmaMinor(source: string): { major: number; minor: number; patch: number } | null {
  const m = /\bpragma\s+solidity\s+[^;]*?(\d+)\.(\d+)(?:\.(\d+))?/i.exec(source);
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]), patch: m[3] ? Number(m[3]) : 0 };
}

function lineNumberAt(source: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < source.length; i++) {
    if (source.charCodeAt(i) === 10) line++;
  }
  return line;
}

function tryCompileForBytecode(
  filePath: string,
  sourceContent: string,
): Record<string, { deployedBytecode: string; methodIdentifiers: Record<string, string> }> | null {
  try {
    const here = dirname(fileURLToPath(import.meta.url));
    const rootCandidates = [process.env.PROJECT_ROOT || "", process.cwd(), resolve(here, "../../../../..")].filter(Boolean);
    let reproDir: string | null = null;
    for (const root of rootCandidates) {
      const cand = join(root, "scripts", "reproduction-runtime");
      if (existsSync(join(cand, "solidity-version-resolver.cjs")) && existsSync(join(cand, "node_modules"))) {
        reproDir = cand;
        break;
      }
    }
    if (!reproDir || /\bimport\s+["'][^"']+["']/.test(sourceContent)) return null;
    const req = createRequire(join(reproDir, "package.json"));
    const resolver = req(join(reproDir, "solidity-version-resolver.cjs"));
    const selected = resolver.resolveSolcModule(sourceContent, [reproDir, join(reproDir, "node_modules")]);
    const stdInput = {
      language: "Solidity",
      sources: { [filePath]: { content: sourceContent } },
      settings: {
        evmVersion: selected.evmVersion,
        outputSelection: { "*": { "*": ["evm.deployedBytecode.object", "evm.methodIdentifiers"] } },
      },
    };
    const out = JSON.parse(resolver.compileStandardSafe(selected.solc, stdInput));
    if ((out.errors || []).some((e: any) => e.severity === "error") || !out.contracts?.[filePath]) return null;
    const result: Record<string, { deployedBytecode: string; methodIdentifiers: Record<string, string> }> = {};
    for (const [cName, art] of Object.entries<any>(out.contracts[filePath])) {
      const bin = art?.evm?.deployedBytecode?.object || "";
      if (bin) result[cName] = { deployedBytecode: bin, methodIdentifiers: art?.evm?.methodIdentifiers || {} };
    }
    return Object.keys(result).length > 0 ? result : null;
  } catch {
    return null;
  }
}

function addFact(
  facts: ProgramFact[],
  file: string,
  line: number,
  severity: FactSeverity,
  rule: string,
  detail: string,
  metadata?: Record<string, unknown>,
  symbol?: string,
): void {
  facts.push({
    id: stableId(["evm-deep", file, line, rule]),
    kind: "static_finding",
    language: "solidity",
    file,
    line,
    symbol,
    severity,
    adapter: "evm-bytecode-analyzer",
    detail: `[${rule}] ${detail}`,
    metadata: { rule, engine: "evm-bytecode-analyzer", ...metadata },
  });
}

export function analyzeSolidityFileDeep(file: string, source: string): ProgramFact[] {
  const facts: ProgramFact[] = [];
  const ver = parsePragmaMinor(source);
  const isPre08 = ver !== null && ver.major === 0 && ver.minor < 8;
  const isPre05 = ver !== null && ver.major === 0 && ver.minor < 5;
  const usesSafeMath = /\busing\s+SafeMath\s+for\b|\bSafeMath\./.test(source);

  // 1. Pre-0.4.22 misspelled legacy constructor
  if (isPre05 || !ver) {
    for (const cm of source.matchAll(/\bcontract\s+([A-Za-z_][A-Za-z0-9_]*)\b[^{]*\{/g)) {
      const cName = cm[1];
      const openIdx = (cm.index ?? 0) + cm[0].lastIndexOf("{");
      let depth = 0, closeIdx = source.length - 1;
      for (let i = openIdx; i < source.length; i++) {
        if (source[i] === "{") depth++;
        else if (source[i] === "}") { depth--; if (depth === 0) { closeIdx = i; break; } }
      }
      const cBody = source.slice(openIdx, closeIdx);
      for (const fm of cBody.matchAll(/\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)) {
        const fName = fm[1];
        if (fName !== cName && fName.toLowerCase() === cName.toLowerCase()) {
          addFact(
            facts, file, lineNumberAt(source, openIdx + (fm.index ?? 0)), "critical",
            "legacy-misspelled-constructor",
            `Function '${fName}' differs only in casing from contract '${cName}' (pre-0.4.22 callable constructor vulnerability)`,
            { contract: cName, function: fName }, `${cName}.${fName}`,
          );
        }
      }
    }
  }

  // 2. Pre-0.8.0 unchecked arithmetic without SafeMath
  if (isPre08 && !usesSafeMath) {
    for (const am of source.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?)\s*(\+=|-=|\*=)\s*[^;]+;/g)) {
      addFact(
        facts, file, lineNumberAt(source, am.index ?? 0), "high",
        "pre08-unchecked-arithmetic",
        `Solidity ${ver!.major}.${ver!.minor}.x arithmetic '${am[0].trim().slice(0, 80)}' without SafeMath is vulnerable to integer overflow/underflow`,
        { version: `${ver!.major}.${ver!.minor}.${ver!.patch}` },
      );
      break;
    }
  }

  // 3. Inline Yul assembly sinks
  for (const ym of source.matchAll(/\bassembly\s*(?:"evmasm"\s*)?(?:\([^)]*\)\s*)?\{/g)) {
    const start = ym.index ?? 0;
    const openIdx = start + ym[0].lastIndexOf("{");
    let depth = 0, closeIdx = source.length - 1;
    for (let i = openIdx; i < source.length; i++) {
      if (source[i] === "{") depth++;
      else if (source[i] === "}") { depth--; if (depth === 0) { closeIdx = i; break; } }
    }
    const yulBody = source.slice(openIdx, closeIdx + 1);
    const yulLine = lineNumberAt(source, start);
    if (/\bdelegatecall\s*\(/.test(yulBody)) addFact(facts, file, yulLine, "high", "yul-assembly-delegatecall", "Inline Yul assembly invokes low-level delegatecall()", { opcode: "DELEGATECALL" });
    if (/\bcallcode\s*\(/.test(yulBody)) addFact(facts, file, yulLine, "high", "yul-assembly-callcode", "Inline Yul assembly invokes deprecated callcode()", { opcode: "CALLCODE" });
    if (/\bselfdestruct\s*\(/.test(yulBody)) addFact(facts, file, yulLine, "high", "yul-assembly-selfdestruct", "Inline Yul assembly invokes selfdestruct()", { opcode: "SELFDESTRUCT" });
    if (/\bsstore\s*\(/.test(yulBody)) addFact(facts, file, yulLine, "medium", "yul-assembly-sstore", "Inline Yul assembly performs raw sstore() bypassing Solidity storage layout checks", { opcode: "SSTORE" });
    if (/\btstore\s*\(/.test(yulBody)) addFact(facts, file, yulLine, "medium", "yul-assembly-tstore", "Inline Yul assembly writes EIP-1153 transient storage via tstore()", { opcode: "TSTORE" });
  }

  // 4. CEI Reentrancy
  for (const fm of source.matchAll(/\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)([^{;]*)\{/g)) {
    const fnName = fm[1];
    if (/\b(?:nonReentrant|reentrancyGuard|lock|mutex)\b/i.test(fm[2] || "")) continue;
    const openIdx = (fm.index ?? 0) + fm[0].lastIndexOf("{");
    let depth = 0, closeIdx = source.length - 1;
    for (let i = openIdx; i < source.length; i++) {
      if (source[i] === "{") depth++;
      else if (source[i] === "}") { depth--; if (depth === 0) { closeIdx = i; break; } }
    }
    const fnBody = source.slice(openIdx + 1, closeIdx);
    const extCall = /\.call\s*(?:\{[^}]*\}|\.value\s*\([^)]*\))?\s*\(/.exec(fnBody);
    if (extCall) {
      const afterCall = fnBody.slice(extCall.index + extCall[0].length);
      if (
        /\b[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])+\s*(?:=|\+=|-=)/.test(afterCall) ||
        /\b(?:balance|balances|deposited|shares|credit|debt|owed|withdrawn|claimed|totalSupply|totalAssets)\w*\s*(?:\[[^\]]+\])?\s*(?:=|\+=|-=)/.test(afterCall)
      ) {
        addFact(
          facts, file, lineNumberAt(source, openIdx + 1 + extCall.index), "critical",
          "cei-reentrancy-state-after-call",
          `Function '${fnName}' updates state after external low-level call without a reentrancy guard (CEI violation)`,
          { function: fnName },
        );
      }
    }
  }

  // 5. Storage layout & upgradeable proxy checks
  for (const layout of computeContractStorageLayouts(source)) {
    if (layout.isUpgradeable) {
      if (layout.hasConstructorWrite) {
        addFact(facts, file, 1, "high", "upgradeable-constructor-state-write",
          `Upgradeable contract '${layout.contractName}' mutates state in constructor instead of initializer`, { contract: layout.contractName });
      }
      if (layout.hasInlineInitializerWrite) {
        addFact(facts, file, layout.slots[0]?.line || 1, "medium", "upgradeable-inline-state-initializer",
          `Upgradeable contract '${layout.contractName}' initializes state variables inline`, { contract: layout.contractName });
      }
      if (!layout.hasStorageGap && layout.slots.length > 0) {
        addFact(facts, file, layout.slots[layout.slots.length - 1]?.line || 1, "low", "upgradeable-missing-storage-gap",
          `Upgradeable contract '${layout.contractName}' has ${layout.totalSlots} storage slots without a __gap reservation`,
          { contract: layout.contractName, totalSlots: layout.totalSlots });
      }
    }
  }

  // 6. Signature replay
  for (const em of source.matchAll(/\becrecover\s*\(/g)) {
    const missingNonce = !/\b(?:nonce|nonces|usedHash|usedSignatures|executed|replay)\b/i.test(source);
    const missingChainId = !/\b(?:chainid|chainId|DOMAIN_SEPARATOR)\b/.test(source);
    if (missingNonce || missingChainId) {
      addFact(facts, file, lineNumberAt(source, em.index ?? 0), "high", "ecrecover-signature-replay",
        `ecrecover() detected without ${[missingNonce ? "nonce/replay tracking" : "", missingChainId ? "chainId/EIP-712 domain separation" : ""].filter(Boolean).join(" and ")}`);
    }
  }

  // 7. Spot-price oracle manipulation
  for (const om of source.matchAll(/\.(?:getReserves|slot0)\s*\(\s*\)/g)) {
    if (!/\b(?:observe|twap|consult|latestRoundData)\b/i.test(source)) {
      addFact(facts, file, lineNumberAt(source, om.index ?? 0), "high", "spot-price-oracle-manipulation",
        `AMM spot-price read '${om[0]}' used without TWAP/oracle protection`);
    }
  }

  // 8. Unchecked ERC-20 return value
  if (!/\bSafeERC20\b|\bsafeTransfer(?:From)?\b/.test(source)) {
    for (const tm of source.matchAll(/(?:^|[;\n{])\s*[A-Za-z_][A-Za-z0-9_.\[\]()]*\.(transfer|transferFrom)\s*\([^;]+\);/gm)) {
      if (/\b(?:require|assert|if)\s*\(|=\s*[^=]/.test(tm[0])) continue;
      addFact(facts, file, lineNumberAt(source, tm.index ?? 0), "medium", "unchecked-erc20-return",
        `ERC-20 '${tm[1]}()' return value is ignored without SafeERC20`);
    }
  }

  // 9. Arbitrary `from` in `transferFrom`
  for (const af of source.matchAll(/\.transferFrom\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,/g)) {
    const fromArg = af[1];
    if (fromArg !== "address" && !/^(?:msg|this|owner|treasury|vault)$/i.test(fromArg)) {
      if (new RegExp(`\\bfunction\\b[^{]*\\baddress\\s+${fromArg}\\b`).test(source)) {
        addFact(facts, file, lineNumberAt(source, af.index ?? 0), "high", "arbitrary-from-in-transferFrom",
          `transferFrom() uses caller-controlled address parameter '${fromArg}' as the source`);
      }
    }
  }

  // 10. Division before multiplication
  for (const dm of source.matchAll(/\b[A-Za-z_][A-Za-z0-9_]*\s*\/\s*[A-Za-z0-9_().]+\s*\*\s*[A-Za-z0-9_().]+/g)) {
    addFact(facts, file, lineNumberAt(source, dm.index ?? 0), "medium", "divide-before-multiply",
      `Integer division before multiplication '${dm[0].slice(0, 64)}' can truncate precision to zero`);
  }

  // 11. Weak randomness
  for (const rm of source.matchAll(/keccak256\s*\([^;]*\b(?:block\.timestamp|block\.difficulty|block\.prevrandao|blockhash|now)\b/g)) {
    addFact(facts, file, lineNumberAt(source, rm.index ?? 0), "medium", "weak-prng-block-values",
      "Predictable block attributes used as randomness source inside keccak256()");
  }

  // 12. tx.origin auth
  for (const txm of source.matchAll(/\b(?:require|if)\s*\([^)]*\btx\.origin\b/g)) {
    addFact(facts, file, lineNumberAt(source, txm.index ?? 0), "high", "tx-origin-auth",
      "Authorization check relies on tx.origin instead of msg.sender");
  }

  // 12b. ERC-4626 first-depositor / share-inflation attack
  if (/\b(?:deposit|mint)\s*\([^)]*\)[\s\S]{0,600}\btotalSupply\b/.test(source) &&
      /\bbalanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)/.test(source) &&
      !/_decimalsOffset|virtualShares|MINIMUM_LIQUIDITY|1e3|DEAD_SHARES/.test(source)) {
    const m = source.match(/\btotalSupply\b/);
    addFact(facts, file, lineNumberAt(source, m?.index ?? 0), "high", "erc4626-first-depositor-inflation",
      "Vault share calculation uses live balanceOf(address(this)) without virtual-shares/dead-shares offset (ERC-4626 inflation attack risk)");
  }

  // 12c. Fee-on-transfer token accounting mismatch
  for (const fot of source.matchAll(/\.safeTransferFrom\s*\(\s*msg\.sender\s*,\s*address\s*\(\s*this\s*\)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)|\.transferFrom\s*\(\s*msg\.sender\s*,\s*address\s*\(\s*this\s*\)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)/g)) {
    const idx = fot.index ?? 0;
    const windowText = source.slice(Math.max(0, idx - 250), Math.min(source.length, idx + 350));
    if (!/balanceBefore|beforeBalance|balBefore|balanceAfter\s*-/.test(windowText)) {
      addFact(facts, file, lineNumberAt(source, idx), "medium", "fee-on-transfer-accounting",
        `Token deposit transferFrom('${fot[1] || fot[2]}') credits nominal amount without measuring balanceAfter - balanceBefore`);
    }
  }

  // 12d. Flash-loan callback missing pool/initiator validation
  for (const fl of source.matchAll(/\bfunction\s+(executeOperation|onFlashLoan|uniswapV2Call|uniswapV3FlashCallback|pancakeCall|receiveFlashLoan)\s*\(/g)) {
    const idx = fl.index ?? 0;
    const body = source.slice(idx, Math.min(source.length, idx + 700));
    if (!/msg\.sender\s*==|onlyPool|onlyLendingPool|onlyVault/.test(body) || !/initiator\s*==|sender\s*==\s*address\s*\(\s*this\s*\)/.test(body)) {
      addFact(facts, file, lineNumberAt(source, idx), "critical", "flashloan-callback-unauthenticated",
        `Flash-loan callback '${fl[1]}()' appears to lack strict msg.sender pool or initiator == address(this) authentication`,
        { callback: fl[1] }, fl[1]);
    }
  }

  // 12e. Read-only reentrancy risk (external ETH transfer + public view share/price getter without lock check)
  if (/\.call\{[^}]*value\s*:/.test(source) && /\bfunction\s+(?:getPrice|getVirtualPrice|exchangeRate|sharePrice|convertToAssets)\b[^{]*\bview\b/.test(source)) {
    const m = source.match(/\bfunction\s+(getPrice|getVirtualPrice|exchangeRate|sharePrice|convertToAssets)\b/);
    if (m && !/locked|reentrancyGuard|_status/.test(source.slice(m.index ?? 0, (m.index ?? 0) + 320))) {
      addFact(facts, file, lineNumberAt(source, m.index ?? 0), "high", "read-only-reentrancy-oracle",
        `View pricing getter '${m[1]}()' in contract with external ETH call does not check reentrancy lock state (read-only reentrancy risk)`,
        { getter: m[1] }, m[1]);
    }
  }

  // 12f. EIP-2612 permit front-running DoS (bare .permit() without try/catch)
  for (const pm of source.matchAll(/\.permit\s*\(/g)) {
    const idx = pm.index ?? 0;
    const before = source.slice(Math.max(0, idx - 60), idx);
    if (!/\btry\b/.test(before)) {
      addFact(facts, file, lineNumberAt(source, idx), "medium", "eip2612-permit-frontrun-dos",
        "Bare .permit() call without try/catch can be griefed/front-run to revert the outer transaction");
    }
  }

  // 12g. Swap missing slippage or deadline protection
  for (const sw of source.matchAll(/\b(?:swapExactTokensForTokens|swapExactETHForTokens|exactInputSingle|exactInput)\s*\([^;]{0,280}\)/g)) {
    const call = sw[0];
    if (/,\s*0\s*,|amountOutMinimum\s*:\s*0\b|deadline\s*:\s*block\.timestamp\b/.test(call)) {
      addFact(facts, file, lineNumberAt(source, sw.index ?? 0), "high", "swap-zero-slippage-or-deadline",
        "DEX swap call specifies zero minimum output or block.timestamp deadline (sandwich/MEV extraction risk)");
    }
  }

  // 13. Compiled EVM bytecode disassembly & selector collision check
  const compiledContracts = tryCompileForBytecode(file, source);
  if (compiledContracts) {
    for (const [contractName, art] of Object.entries(compiledContracts)) {
      const dis = disassembleEvmBytecode(art.deployedBytecode);
      if (dis.hasSelfdestruct) {
        addFact(facts, file, 1, "high", "evm-bytecode-selfdestruct",
          `Compiled bytecode for '${contractName}' contains SELFDESTRUCT opcode (${dis.byteLength} bytes)`,
          { contract: contractName, byteLength: dis.byteLength, selectors: dis.selectors }, contractName);
      }
      if (dis.hasCallcode) {
        addFact(facts, file, 1, "high", "evm-bytecode-callcode",
          `Compiled bytecode for '${contractName}' contains deprecated CALLCODE opcode`,
          { contract: contractName }, contractName);
      }
      const byHash = new Map<string, string[]>();
      for (const [sig, hash] of Object.entries(art.methodIdentifiers || {})) {
        const list = byHash.get(hash) || [];
        list.push(sig);
        byHash.set(hash, list);
      }
      for (const [hash, sigs] of byHash) {
        if (sigs.length > 1) {
          addFact(facts, file, 1, "critical", "evm-selector-collision",
            `4-byte selector collision 0x${hash} in '${contractName}': ${sigs.join(" vs ")}`,
            { contract: contractName, selector: "0x" + hash, signatures: sigs }, contractName);
        }
      }
    }
  }
  return facts;
}

export const evmBytecodeFactsAdapter: ProgramFactsAdapter = {
  name: "evm-bytecode-analyzer",
  languages: ["solidity"],
  license: "MIT",
  role: "Always-on EVM bytecode disassembly, storage-slot layout, Yul assembly & multi-era DeFi security analysis",
  extract(input: AdapterExtractionInput): AdapterExtractionResult {
    const facts: ProgramFact[] = [];
    for (const src of input.sources) {
      if (!src.path.endsWith(".sol")) continue;
      facts.push(...analyzeSolidityFileDeep(src.path, src.content));
    }
    return { symbols: [], facts, edges: [] };
  },
};
