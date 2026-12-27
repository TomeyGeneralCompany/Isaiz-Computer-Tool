'use strict';
const path = require('node:path');

/**
 * Unified 10-era Solidity compiler matrix (0.1.x - 0.8.30+).
 * Ordered oldest -> newest so semver pragma matching can pick the highest
 * compatible compiler while exact/legacy pins resolve deterministically.
 */
const COMPILER_CATALOG = [
  { pkg: 'solc_0_4_18', version: '0.4.18', major: 0, minor: 4, patch: 18, evmVersion: 'byzantium',  supportsStorageLayout: false },
  { pkg: 'solc_0_4',    version: '0.4.26', major: 0, minor: 4, patch: 26, evmVersion: 'byzantium',  supportsStorageLayout: false },
  { pkg: 'solc_0_5',    version: '0.5.17', major: 0, minor: 5, patch: 17, evmVersion: 'petersburg', supportsStorageLayout: false },
  { pkg: 'solc_0_6',    version: '0.6.12', major: 0, minor: 6, patch: 12, evmVersion: 'istanbul',   supportsStorageLayout: true },
  { pkg: 'solc_0_7',    version: '0.7.6',  major: 0, minor: 7, patch: 6,  evmVersion: 'berlin',     supportsStorageLayout: true },
  { pkg: 'solc_0_8_4',  version: '0.8.4',  major: 0, minor: 8, patch: 4,  evmVersion: 'berlin',     supportsStorageLayout: true },
  { pkg: 'solc_0_8_19', version: '0.8.19', major: 0, minor: 8, patch: 19, evmVersion: 'paris',      supportsStorageLayout: true },
  { pkg: 'solc_0_8_20', version: '0.8.20', major: 0, minor: 8, patch: 20, evmVersion: 'shanghai',   supportsStorageLayout: true },
  { pkg: 'solc_0_8_24', version: '0.8.24', major: 0, minor: 8, patch: 24, evmVersion: 'cancun',     supportsStorageLayout: true },
  { pkg: 'solc',        version: '0.8.30', major: 0, minor: 8, patch: 30, evmVersion: 'shanghai',   supportsStorageLayout: true },
];

function cmpVer(a, b) {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  return a.patch - b.patch;
}

function parseSemverTuple(raw) {
  const m = /(\d+)\.(\d+)(?:\.(\d+))?/.exec(String(raw || ''));
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]), patch: m[3] !== undefined ? Number(m[3]) : 0 };
}

function satisfiesClause(ver, clause) {
  const c = clause.trim();
  if (!c) return true;
  let m = /^\^\s*(\d+)\.(\d+)(?:\.(\d+))?$/.exec(c);
  if (m) {
    const t = { major: Number(m[1]), minor: Number(m[2]), patch: m[3] !== undefined ? Number(m[3]) : 0 };
    if (cmpVer(ver, t) < 0) return false;
    return t.major === 0 ? (ver.major === 0 && ver.minor === t.minor) : ver.major === t.major;
  }
  m = /^~\s*(\d+)\.(\d+)(?:\.(\d+))?$/.exec(c);
  if (m) {
    const t = { major: Number(m[1]), minor: Number(m[2]), patch: m[3] !== undefined ? Number(m[3]) : 0 };
    return ver.major === t.major && ver.minor === t.minor && ver.patch >= t.patch;
  }
  m = /^(>=|<=|>|<|=)\s*(\d+)\.(\d+)(?:\.(\d+))?$/.exec(c);
  if (m) {
    const op = m[1];
    const t = { major: Number(m[2]), minor: Number(m[3]), patch: m[4] !== undefined ? Number(m[4]) : 0 };
    const d = cmpVer(ver, t);
    if (op === '>=') return d >= 0;
    if (op === '<=') return d <= 0;
    if (op === '>') return d > 0;
    if (op === '<') return d < 0;
    return d === 0;
  }
  m = /^(\d+)\.(\d+)\.(\d+)$/.exec(c);
  if (m) {
    const t = { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]) };
    return cmpVer(ver, t) === 0;
  }
  return true;
}

function satisfiesPragma(ver, pragmaExpr) {
  const orBranches = String(pragmaExpr || '').split('||').map((s) => s.trim()).filter(Boolean);
  if (orBranches.length === 0) return true;
  for (const branch of orBranches) {
    const tokens = branch.match(/(?:>=|<=|>|<|\^|~|=)?\s*\d+\.\d+(?:\.\d+)?/g) || [];
    if (tokens.length === 0) continue;
    if (tokens.every((tok) => satisfiesClause(ver, tok))) return true;
  }
  return false;
}

function extractPragma(sourceText) {
  const m = /\bpragma\s+solidity\s+([^;]+);/i.exec(String(sourceText || ''));
  return m ? m[1].trim() : '';
}

function selectCompilerSpec(sourceText) {
  const pragma = extractPragma(sourceText);
  if (!pragma) {
    if (/\b(?:throw\s*;|suicide\s*\(|sha3\s*\(|\bconstant\s+returns\b|\bfunction\s*\(\s*\)\s*(?:payable)?\s*\{)/.test(String(sourceText || ''))) {
      return COMPILER_CATALOG[1]; // 0.4.26
    }
    return COMPILER_CATALOG[COMPILER_CATALOG.length - 1]; // 0.8.30
  }
  const matching = COMPILER_CATALOG.filter((entry) => satisfiesPragma(entry, pragma));
  if (matching.length > 0) {
    const picked = { ...matching[matching.length - 1] };
    if (picked.major === 0 && picked.minor === 8 && picked.patch >= 24 && /\b(?:transient|tstore|tload|mcopy)\b/.test(String(sourceText || ''))) {
      picked.evmVersion = 'cancun';
    }
    return picked;
  }
  const firstTuple = parseSemverTuple(pragma);
  if (firstTuple) {
    if (firstTuple.major === 0 && firstTuple.minor <= 3) {
      return COMPILER_CATALOG[0]; // 0.4.18 closest to 0.1-0.3
    }
    const sameMinor = COMPILER_CATALOG.filter((e) => e.major === firstTuple.major && e.minor === firstTuple.minor);
    if (sameMinor.length > 0) {
      const ge = sameMinor.find((e) => e.patch >= firstTuple.patch);
      return ge || sameMinor[sameMinor.length - 1];
    }
  }
  return COMPILER_CATALOG[COMPILER_CATALOG.length - 1];
}

function compileStandardSafe(solcMod, stdInputObj, importCallback) {
  const verStr = typeof solcMod.version === 'function' ? String(solcMod.version()) : '0.8.30';
  const vt = parseSemverTuple(verStr) || { major: 0, minor: 8, patch: 30 };
  const inputClone = JSON.parse(JSON.stringify(stdInputObj));

  if (vt.major === 0 && (vt.minor < 6 || (vt.minor === 6 && vt.patch < 5))) {
    const outSel = inputClone?.settings?.outputSelection;
    if (outSel && typeof outSel === 'object') {
      for (const fileSel of Object.values(outSel)) {
        if (!fileSel || typeof fileSel !== 'object') continue;
        for (const [k, arr] of Object.entries(fileSel)) {
          if (Array.isArray(arr)) {
            fileSel[k] = arr.filter((x) => x !== 'storageLayout');
          }
        }
      }
    }
  }
  if (vt.major === 0 && vt.minor <= 4 && inputClone?.settings?.evmVersion) {
    const allowed04 = new Set(['homestead', 'tangerineWhistle', 'spuriousDragon', 'byzantium']);
    if (!allowed04.has(inputClone.settings.evmVersion)) {
      inputClone.settings.evmVersion = 'byzantium';
    }
  }
  if (vt.major === 0 && vt.minor === 4 && vt.patch <= 20 && inputClone?.settings?.evmVersion) {
    delete inputClone.settings.evmVersion;
  }

  const serialized = JSON.stringify(inputClone);
  const cbObj = typeof importCallback === 'function' ? { import: importCallback } : undefined;
  if (vt.major === 0 && vt.minor <= 4) {
    if (typeof solcMod.compileStandardWrapper === 'function') {
      return solcMod.compileStandardWrapper(serialized, importCallback);
    }
    if (typeof solcMod.compileStandard === 'function') {
      return solcMod.compileStandard(serialized, importCallback);
    }
  }
  return solcMod.compile(serialized, cbObj);
}

function resolveSolcModule(sourceText, searchPaths) {
  const spec = selectCompilerSpec(sourceText);
  const paths = searchPaths || [__dirname, path.join(__dirname, 'node_modules'), '/runtime-node-modules'];
  const order = [spec, ...COMPILER_CATALOG.filter((c) => c.pkg !== spec.pkg).reverse()];
  for (const cand of order) {
    try {
      const resolved = require.resolve(cand.pkg, { paths });
      return {
        solc: require(resolved),
        pkg: cand.pkg,
        version: cand.version,
        evmVersion: cand.evmVersion,
        supportsStorageLayout: cand.supportsStorageLayout,
      };
    } catch {
      // try next installed compiler
    }
  }
  throw new Error('No solc compiler package available in reproduction-runtime');
}

module.exports = {
  COMPILER_CATALOG,
  extractPragma,
  selectCompilerSpec,
  satisfiesPragma,
  compileStandardSafe,
  resolveSolcModule,
};
