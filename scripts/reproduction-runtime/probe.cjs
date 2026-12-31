'use strict';
// Fixed harness: never evaluates model-supplied JavaScript or Solidity snippets.
const fs = require('node:fs');
const path = require('node:path');
const {createHash}=require('node:crypto');
const { pathToFileURL } = require('node:url');
const spec = JSON.parse(fs.readFileSync('/spec.json', 'utf8'));
const control = 'TOMEY_CONTROL_' + spec.nonce;
const attack = ['html_reflection', 'entry_html_reflection'].includes(spec.kind)
  ? '<em data-tomey="' + spec.nonce + '">TOMEY_PROBE</em>'
  : spec.kind === 'sql_construction'
    ? "TOMEY_SQL_' OR '1'='1_" + spec.nonce
    : spec.kind === 'command_construction'
      ? 'TOMEY_CMD_$(id)_' + spec.nonce + ';echo'
      : '../../TOMEY_ESCAPE_' + spec.nonce;
const output = process.stdout.write.bind(process.stdout);
process.stdout.write = () => true; // Target logging must not corrupt the protocol.
function emitError(error) {
  process.stderr.write('\nTOMEY_ERROR ' + JSON.stringify({
    detail: String(error && error.stack ? error.stack : error).slice(0, 2000),
    missingImports: (error && error.missingImports) || [],
    phase:error?.phase||null,
    classification:error?.classification||null,
    diagnostics:error?.diagnostics||null
  }));
  process.exitCode = 1;
}
process.on('uncaughtException', (error) => { emitError(error); process.exit(1); });
process.on('unhandledRejection', (error) => { emitError(error); process.exit(1); });
function sourceFile(name) {
  const file = fs.realpathSync(path.resolve('/repo', name));
  if (!file.startsWith('/repo/')) throw new Error('Source outside repository');
  if (fs.statSync(file).size > 256000) throw new Error('Source too large');
  return file;
}
let cachedTs = undefined;
function loadTypeScriptCompiler() {
  if (cachedTs !== undefined) return cachedTs;
  for (const base of [__dirname, path.join(__dirname, "node_modules"), "/runtime/node_modules"]) {
    try {
      const resolved = require.resolve("typescript", { paths: [base] });
      cachedTs = require(resolved);
      return cachedTs;
    } catch {}
  }
  cachedTs = null;
  return null;
}

const transpiledCache = new Map();
function resolveLocalModuleFile(fromAbsFile, specPath) {
  const dir = path.dirname(fromAbsFile);
  const rawTarget = path.resolve(dir, specPath);
  const candidates = [
    rawTarget, rawTarget + ".ts", rawTarget + ".tsx", rawTarget + ".jsx",
    rawTarget + ".mjs", rawTarget + ".js", rawTarget + ".cjs",
    path.join(rawTarget, "index.ts"), path.join(rawTarget, "index.tsx"),
    path.join(rawTarget, "index.js"), path.join(rawTarget, "index.mjs"),
  ];
  for (const cand of candidates) {
    try {
      const real = fs.realpathSync(cand);
      if (real.startsWith("/repo/") && fs.statSync(real).isFile() && fs.statSync(real).size <= 256000) return real;
    } catch {}
  }
  return null;
}

function transpileTsFile(absFile, depth = 0) {
  if (transpiledCache.has(absFile)) return transpiledCache.get(absFile);
  if (depth > 4 || transpiledCache.size >= 16) return absFile;
  const raw = fs.readFileSync(absFile, "utf8");
  const outPath = path.join("/tmp", "lotus_ts_" + createHash("sha256").update(absFile).digest("hex").slice(0, 12) + ".mjs");
  transpiledCache.set(absFile, outPath);
  let transpiled = raw;
  const ts = loadTypeScriptCompiler();
  if (ts && typeof ts.transpileModule === "function") {
    transpiled = ts.transpileModule(raw, {
      fileName: absFile,
      compilerOptions: {
        module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022,
        jsx: ts.JsxEmit.React, experimentalDecorators: true, esModuleInterop: true, allowJs: true,
      },
    }).outputText;
  } else {
    const nodeMod = require("node:module");
    if (typeof nodeMod.stripTypeScriptTypes === "function") transpiled = nodeMod.stripTypeScriptTypes(raw, { mode: "transform" });
  }
  transpiled = transpiled.replace(
    /(\b(?:import|export)\b[^"';\n]*?\bfrom\s*|\bimport\s*\(\s*)(["'])(\.{1,2}\/[^"']+)\2/g,
    (full, prefix, quote, relSpec) => {
      const target = resolveLocalModuleFile(absFile, relSpec);
      if (!target) return full;
      const resolvedOut = /\.(?:ts|tsx|jsx)$/i.test(target) ? transpileTsFile(target, depth + 1) : target;
      return prefix + quote + pathToFileURL(resolvedOut).href + quote;
    }
  );
  fs.writeFileSync(outPath, transpiled, "utf8");
  return outPath;
}

async function loadJsOrTsModule(relFile) {
  const absFile = sourceFile(relFile);
  if (/\.(?:ts|tsx|jsx)$/i.test(absFile)) {
    return await import(pathToFileURL(transpileTsFile(absFile, 0)).href);
  }
  return await import(pathToFileURL(absFile).href);
}

function extractJsEntryParam(source) {
  const found = new Set();
  const patterns = [
    /\.searchParams\.get\s*\(\s*["']([A-Za-z_][A-Za-z0-9_-]{0,63})["']\s*\)/g,
    /\b(?:req|request|ctx)\.(?:query|params|body)\.([A-Za-z_][A-Za-z0-9_-]{0,63})\b/g,
    /\b(?:req|request|ctx)\.(?:query|params|body)\[\s*["']([A-Za-z_][A-Za-z0-9_-]{0,63})["']\s*\]/g,
    /(?:const|let|var)\s*\{\s*([A-Za-z_][A-Za-z0-9_-]{0,63})\s*\}\s*=\s*(?:req|request|ctx)\.(?:query|params|body)\b/g,
  ];
  for (const re of patterns) {
    for (const match of source.matchAll(re)) if (match[1]) found.add(match[1]);
  }
  if (found.size !== 1) throw new Error("Unsupported or ambiguous JavaScript request-parameter extraction");
  return [...found][0];
}

function createIsolatedHttpPair(param, value, url) {
  const headers = { host: "localhost", "user-agent": "tomey-probe/1.0", "content-type": "application/json", [param.toLowerCase()]: value };
  const query = { [param]: value }, params = { [param]: value }, body = { [param]: value }, cookies = { [param]: value };
  const parsedUrl = new URL(url);
  const req = {
    method: "GET", url: parsedUrl.pathname + parsedUrl.search, originalUrl: parsedUrl.pathname + parsedUrl.search,
    path: parsedUrl.pathname, baseUrl: "", hostname: "localhost", protocol: "http", secure: false, ip: "127.0.0.1", ips: [],
    query, params, body, cookies, headers, session: {}, user: null, nextUrl: parsedUrl, searchParams: parsedUrl.searchParams,
    get(n) { return headers[String(n || "").toLowerCase()]; },
    header(n) { return headers[String(n || "").toLowerCase()]; },
    param(n) { return params[n] ?? body[n] ?? query[n]; },
  };
  const chunks = [];
  const resHeaders = {};
  const res = {
    statusCode: 200, headersSent: false, locals: {},
    status(c) { this.statusCode = c; return this; },
    code(c) { this.statusCode = c; return this; },
    set(k, v) { resHeaders[String(k).toLowerCase()] = v; return this; },
    setHeader(k, v) { resHeaders[String(k).toLowerCase()] = v; return this; },
    header(k, v) { resHeaders[String(k).toLowerCase()] = v; return this; },
    type(ct) { resHeaders["content-type"] = ct; return this; },
    getHeader(k) { return resHeaders[String(k).toLowerCase()]; },
    get(k) { return resHeaders[String(k).toLowerCase()]; },
    cookie() { return this; }, clearCookie() { return this; },
    write(chunk) { if (chunk !== undefined && chunk !== null) chunks.push(String(chunk)); return true; },
    send(payload) { if (payload !== undefined && payload !== null) chunks.push(typeof payload === "string" ? payload : JSON.stringify(payload)); this.headersSent = true; return this; },
    end(payload) { if (payload !== undefined && payload !== null) chunks.push(typeof payload === "string" ? payload : JSON.stringify(payload)); this.headersSent = true; return this; },
    json(payload) { chunks.push(JSON.stringify(payload)); this.headersSent = true; return this; },
    redirect(a, b) { const loc = typeof b === "string" ? b : String(a); resHeaders.location = loc; chunks.push(loc); this.headersSent = true; return this; },
    render(view, locals) { chunks.push(String(view) + " " + JSON.stringify(locals || {})); this.headersSent = true; return this; },
    sendFile(filePath) { chunks.push(String(filePath)); this.headersSent = true; return this; },
    _output() { return chunks.join(""); },
  };
  const ctx = {
    request: req, response: res, req, res, method: "GET", url: req.url, originalUrl: req.originalUrl, path: req.path,
    query, params, headers, status: 200, body: "", state: {},
    set(k, v) { res.set(k, v); }, get(k) { return req.get(k); }, redirect(loc) { res.redirect(loc); },
    throw(st, msg) { const e = new Error(String(msg || st)); e.status = st; throw e; },
  };
  let webReq = null;
  if (typeof globalThis.Request === "function") {
    webReq = new globalThis.Request(url, { method: "GET", headers: { host: "localhost" } });
    try { Object.defineProperty(webReq, "nextUrl", { value: parsedUrl, configurable: true }); } catch {}
  } else {
    webReq = { url, nextUrl: parsedUrl, headers: { get: (k) => req.get(k) }, json: async () => body, text: async () => value };
  }
  return { req, res, ctx, webReq };
}

async function normalizeHandlerOutput(ret, res, ctx) {
  if (ret && typeof ret === "object" && typeof ret.text === "function") return await ret.text();
  if (typeof ret === "string") return ret;
  if (ctx && typeof ctx.body === "string" && ctx.body.length > 0) return ctx.body;
  const buffered = res ? res._output() : "";
  if (buffered.length > 0) return buffered;
  if (ret !== undefined && ret !== null && typeof ret === "object") {
    if (typeof ret.body === "string") return ret.body;
    try { return JSON.stringify(ret); } catch {}
  }
  return ret;
}

async function invokeJsEntryHandler(fn, source, param, value, url) {
  const isKoa = /\bctx\.(?:query|params|body|request|response)\b/.test(source);
  const isExpressOrFastify =
    fn.length >= 2 ||
    /\b(?:res|reply)\.(?:send|json|end|write|render|redirect|sendFile|status|code|setHeader)\b/.test(source) ||
    /\b(?:req|request)\.(?:query|params|body)\b/.test(source);
  const isWebRequest =
    /\b(?:req|request)\.(?:url|nextUrl)\b/.test(source) || /\bNextRequest\b/.test(source) || /new\s+(?:Next)?Response\b/.test(source);
  const usesRawUrlString = !isKoa && !isExpressOrFastify && !isWebRequest && /new\s+URL\s*\(/.test(source);
  if (usesRawUrlString) return await fn(url);
  const { req, res, ctx, webReq } = createIsolatedHttpPair(param, value, url);
  if (isKoa) {
    const ret = await fn(ctx, async () => {});
    return await normalizeHandlerOutput(ret, res, ctx);
  }
  if (isWebRequest && fn.length <= 1) {
    const ret = await fn(webReq);
    return await normalizeHandlerOutput(ret, res, null);
  }
  if (isExpressOrFastify) {
    const ret = await fn(req, res, () => {});
    return await normalizeHandlerOutput(ret, res, null);
  }
  return await normalizeHandlerOutput(await fn(url), res, null);
}

async function javascript() {
  const recordedCommands = [];
  if (spec.kind === "command_construction") {
    const cp = require("node:child_process");
    const spy = (name) => (...args) => {
      const cmd = typeof args[0] === "string" ? args[0] : String(args[0] || "");
      const opts = args.find((a) => a && typeof a === "object" && !Array.isArray(a)) || {};
      const shellFlag = name.startsWith("exec") || Boolean(opts.shell);
      recordedCommands.push((shellFlag ? "SHELL:" : "ARGV:") + cmd + (Array.isArray(args[1]) ? " " + args[1].join(" ") : ""));
      return "";
    };
    try { cp.exec = spy("exec"); cp.execSync = spy("execSync"); cp.spawn = spy("spawn"); cp.spawnSync = spy("spawnSync"); } catch {}
  }
  const source = fs.readFileSync(sourceFile(spec.file), "utf8");
  const module = await loadJsOrTsModule(spec.file);
  const fn = module[spec.function] ?? module.default?.[spec.function] ?? (spec.function === "default" ? module.default : undefined);
  if (typeof fn !== "function") throw new Error("Exported function required");
  if (spec.kind === "entry_html_reflection") {
    const param = extractJsEntryParam(source);
    const controlUrl = "http://localhost/?" + param + "=" + encodeURIComponent(control);
    const attackUrl = "http://localhost/?" + param + "=" + encodeURIComponent(attack);
    const normal = await invokeJsEntryHandler(fn, source, param, control, controlUrl);
    const observed = await invokeJsEntryHandler(fn, source, param, attack, attackUrl);
    return [normal, observed, controlUrl, attackUrl, param];
  }
  const looksLikeHttpHandler =
    fn.length >= 2 &&
    (/\b(?:req|request|ctx)\.(?:query|params|body)\b/.test(source) ||
     /\b(?:res|reply)\.(?:send|json|end|write|render|redirect|sendFile)\b/.test(source));
  const invokeOne = async (inputVal) => {
    if (looksLikeHttpHandler) {
      let param = "input";
      try { param = extractJsEntryParam(source); } catch {}
      return await invokeJsEntryHandler(fn, source, param, inputVal, "http://localhost/?" + param + "=" + encodeURIComponent(inputVal));
    }
    return await fn(inputVal);
  };
  if (spec.kind === "command_construction") {
    recordedCommands.length = 0;
    const cRet = await invokeOne(control);
    const cOut = recordedCommands.length ? recordedCommands.join("\n") : String(cRet ?? "");
    recordedCommands.length = 0;
    const aRet = await invokeOne(attack);
    const aOut = recordedCommands.length ? recordedCommands.join("\n") : String(aRet ?? "");
    return [cOut, aOut];
  }
  return [await invokeOne(control), await invokeOne(attack)];
}
async function javascriptPropertyBatch() {
  const module = await loadJsOrTsModule(spec.file);
  const fn = module[spec.function] ?? module.default?.[spec.function];
  if (typeof fn !== 'function') throw new Error('Exported function required');
  const mode = spec.property || 'no_raw_html_reflection';
  const inputs = Array.isArray(spec.inputs) ? spec.inputs : [];
  if (inputs.length < 1 || inputs.length > 64) throw new Error('Invalid property batch inputs');
  const results = [];
  for (const rawInput of inputs) {
    if (typeof rawInput !== 'string' || rawInput.length > 2048) throw new Error('Invalid property input');
    try {
      if (mode === 'no_prototype_pollution') {
        const target = {};
        const payload = JSON.parse('{"' + rawInput.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '":{"lotusPolluted":true}}');
        await fn(target, payload);
        const polluted = ({}).lotusPolluted === true || Object.prototype.lotusPolluted === true;
        if (polluted) { delete Object.prototype.lotusPolluted; }
        results.push({ input: rawInput, ok: true, protoPolluted: polluted });
      } else {
        const val = await fn(rawInput);
        const out = val === undefined || val === null ? '' : String(val).slice(0, 4096);
        results.push({ input: rawInput, ok: true, output: out });
      }
    } catch (err) {
      results.push({ input: rawInput, ok: false, error: String(err && err.message ? err.message : err).slice(0, 300) });
    }
  }
  return { property: mode, results };
}
async function javascriptSequence() {
  const module = await loadJsOrTsModule(spec.file);
  const sequence = spec.sequence;
  if (!sequence || !Array.isArray(sequence.steps) || sequence.steps.length < 2 ||
      sequence.steps.length > 12) throw new Error('Invalid stateful sequence');
  const factory = sequence.factory ? (module[sequence.factory] ?? module.default?.[sequence.factory]) : null;
  const receiver = factory ? await factory(...(sequence.constructor || [])) : (module.default ?? module);
  if (!receiver) throw new Error('Stateful sequence receiver unavailable');
  const steps = [];
  for (const step of sequence.steps) {
    if (!/^[A-Za-z][A-Za-z0-9_]{0,79}$/.test(step.method) ||
        !Array.isArray(step.args || []) || (step.args || []).length > 8)
      throw new Error('Invalid stateful step');
    const fn = receiver[step.method];
    if (typeof fn !== 'function') throw new Error('Stateful method not callable: ' + step.method);
    const actual = await fn.apply(receiver, step.args || []);
    if (JSON.stringify(actual) === undefined || JSON.stringify(actual).length > 16000)
      throw new Error('Unsupported sequence output');
    steps.push({operation:'call',function:step.method,actual,
      ...(Object.hasOwn(step,'expected') ? {expected:step.expected} : {}),
      passed:!Object.hasOwn(step,'expected') || JSON.stringify(actual) === JSON.stringify(step.expected)});
  }
  return {factory:sequence.factory || null,steps};
}
const missingImports = new Set();
function solidityImport(name) {
  const candidates = [name, 'node_modules/' + name, 'lib/' + name];
  // Read only declarative remappings; never load Hardhat/Foundry executable config.
  const remappingsFile = '/repo/remappings.txt';
  {
    const text = (spec.remappings || []).join('\n') + '\n' + (fs.existsSync(remappingsFile) ? fs.readFileSync(sourceFile('remappings.txt'), 'utf8') : '');
    const remappings = text.split(/\r?\n/).map(s => s.trim())
      .filter(s => s && !s.startsWith('#'))
      .map(s => s.split('=')).filter(p => p.length === 2 && p[0] && !p[0].includes(':'))
      .sort((a,b) => a[0].length-b[0].length);
    for (const [prefix, replacement] of remappings)
      if (name.startsWith(prefix)) candidates.unshift(replacement + name.slice(prefix.length));
  }
  for (const candidate of candidates) {
    try { return {contents: fs.readFileSync(sourceFile(candidate), 'utf8')}; } catch {}
  }
  missingImports.add(name);
  return {error: 'Unresolved repository/package/remapping import: ' + name};
}
const { resolveSolcModule } = require('./solidity-version-resolver.cjs');
function resolveSolc(sourceText) {
  return resolveSolcModule(sourceText, [__dirname, path.join(__dirname, 'node_modules'), '/runtime-node-modules']);
}

async function solidity() {
  const sequenceMode = spec.kind === 'solidity_sequence';
  if (sequenceMode) require('./solidity-sequence.cjs').validateSequence(spec.sequence);
  const sourceText = fs.readFileSync(sourceFile(spec.file), 'utf8');
  const { solc, evmVersion } = resolveSolc(sourceText);
  // ERC1155Upgradeable exposes internal minting only. Compile a bounded, local
  // derived harness so transfer probes can establish real balances on-chain.
  // Never modify the target source or use the harness as impact evidence.
  const erc1155Harness = sequenceMode &&
    /(?:^|\/)ERC1155Upgradeable\.sol$/.test(spec.file) &&
    /\bcontract\s+ERC1155Upgradeable\b/.test(sourceText) &&
    /^ERC1155Upgradeable\.(?:safeTransferFrom|safeBatchTransferFrom|setApprovalForAll)$/.test(spec.function);
  const harnessName = 'TomeyERC1155ProbeHarness';
  const harnessSource = erc1155Harness ? sourceText + `
contract TomeyERC1155ProbeHarness is ERC1155Upgradeable {
    constructor() { __ERC1155_init("probe"); }
    function tomeyMint(address to, uint256 id, uint256 amount) external {
        _mint(to, id, amount, "");
    }
    function tomeyMintBatch(address to, uint256[] memory ids, uint256[] memory amounts) external {
        _mintBatch(to, ids, amounts, "");
    }
}` : sourceText;
  // A derived deployment must be explicitly selected by the controller from
  // authorized source, with an actual import and direct inheritance of the
  // probed base. Never compile model-provided Solidity or external sources.
  const deployment = sequenceMode ? spec.sequence.deployment : null;
  let derivedText = null;
  if(deployment) {
    if(erc1155Harness)throw new Error('Cannot combine derived deployment and ERC1155 harness');
    derivedText = fs.readFileSync(sourceFile(deployment.file),'utf8');
    const baseContract = spec.function.split('.')[0];
    const imports = [...derivedText.matchAll(/\bimport\b[^;]{0,1000}["']([^"']+)["']\s*;/g)]
      .map(match=>path.posix.normalize(path.posix.join(path.posix.dirname(deployment.file),match[1])));
    if(!imports.includes(path.posix.normalize(spec.file)) ||
       !new RegExp('\\bcontract\\s+'+deployment.contract+
         '\\s+is\\s+[^{]*\\b'+baseContract+'\\b[^{]*\\{').test(derivedText))
      throw new Error('Derived deployment must directly import and inherit the probed base');
  }
  const effectiveSpec = erc1155Harness ? {...spec, function: spec.function.replace('ERC1155Upgradeable.', harnessName + '.')} : spec;
  const preparationSources={};
  if(sequenceMode && spec.sequence.preparation) {
    for(const item of spec.sequence.preparation.deployments) {
      if(item.file===spec.file || (deployment && item.file===deployment.file))continue;
      preparationSources[item.file]={content:fs.readFileSync(sourceFile(item.file),'utf8')};
    }
  }
  const compileSources = {[spec.file]: {content: harnessSource}, ...(deployment ? {[deployment.file]:{content:derivedText}} : {}), ...preparationSources};
  // Compile each acquired preparation source with the compiler version named
  // by its own pragma. Never rewrite source or fabricate a replacement.
  const {compileSoliditySourceGroups}=require('./solidity-compiler.cjs');
  const compilerGroups=new Set(Object.values(compileSources).map(entry=>
    resolveSolc(entry.content).solc.version()));
  const parts = effectiveSpec.function.split('.');
  const rawFunctionName = parts.pop();
  const functionName = rawFunctionName ? rawFunctionName.split('(')[0] : rawFunctionName;
  const contractName = deployment ? deployment.contract : parts.pop();
  const selectedFile = deployment ? deployment.file : spec.file;
  let compiled = null;
  let cacheHit = false;
  try {
    if (fs.existsSync('/compile-cache.json')) {
      const cached = JSON.parse(fs.readFileSync('/compile-cache.json', 'utf8'));
      const prepDeploys = (sequenceMode && spec.sequence.preparation && Array.isArray(spec.sequence.preparation.deployments))
        ? spec.sequence.preparation.deployments : [];
      const targetCached = cached?.contracts?.[selectedFile]?.[contractName];
      const hasTarget = Boolean(targetCached?.evm?.bytecode?.object &&
        targetCached?.evm?.bytecode?.linkReferences && Array.isArray(targetCached?.abi));
      const hasPrep = prepDeploys.every(item => Boolean(
        cached?.contracts?.[item.file]?.[item.contract]?.evm?.bytecode?.object &&
        cached?.contracts?.[item.file]?.[item.contract]?.evm?.bytecode?.linkReferences &&
        Array.isArray(cached?.contracts?.[item.file]?.[item.contract]?.abi)
      ));
      if (compilerGroups.size===1&&cached&&cached.evmVersion===evmVersion&&hasTarget&&hasPrep) {
        compiled = { contracts: cached.contracts, errors: [] };
        cacheHit = true;
      }
    }
  } catch {}
  if (!compiled) {
    compiled = compileSoliditySourceGroups(compileSources,resolveSolc,
      spec.compilerSettings,sequenceMode,solidityImport).compiled;
    const errors = (compiled.errors || []).filter(e => e.severity === 'error');
    if (errors.length) {
      const error = new Error(errors.map(e => e.formattedMessage).join('\n').slice(0, 2000));
      error.missingImports = [...missingImports];
      throw error;
    }
  }
  const candidates = Object.entries(compiled.contracts?.[selectedFile] || {}).filter(([name, artifact]) =>
    (!contractName || name === contractName) && artifact.evm.bytecode.object &&
    (sequenceMode || !artifact.abi.some(a => a.type === 'constructor' && a.inputs.length)) &&
    artifact.abi.some(a =>
      ((a.type === 'function' && a.name === functionName) ||
        (sequenceMode && a.type === 'receive' && functionName === 'receive') ||
        (sequenceMode && a.type === 'fallback' && functionName === 'fallback')) &&
      (sequenceMode || ['pure', 'view'].includes(a.stateMutability) &&
      a.inputs.length === 1 && a.inputs[0].type === 'string' &&
      a.outputs.length === 1 && a.outputs[0].type === 'string')));
  if (candidates.length !== 1) throw new Error(sequenceMode ? 'Select one deployable contract and public/external function using Contract.function' : 'Select one deployable contract with a view/pure string -> string function using Contract.function');
  if (sequenceMode && (!contractName || !spec.sequence.steps.some(step=>typeof step.function==='string' && step.function.split('(')[0]===functionName))) throw new Error('Sequence must exercise the selected Contract.function');
  let artifact = candidates[0][1];
  // In sequenceMode, Ganache runs with allowUnlimitedContractSize: true and a
  // 30M block gas limit, so unoptimized >24KB bytecode deploys directly without
  // spending 4-5x CPU optimizing large contracts inside WASM solc.
  if (!cacheHit&&compilerGroups.size===1) {
    try {
      if (fs.existsSync('/compile-cache-out.json')) {
        const minimalContracts = {};
        for (const [fName, fileEntry] of Object.entries(compiled.contracts || {})) {
          const outFile = {};
          for (const [cName, cEntry] of Object.entries(fileEntry || {})) {
            if (cEntry?.evm?.bytecode?.object && cEntry?.evm?.bytecode?.linkReferences && Array.isArray(cEntry?.abi)) {
              outFile[cName] = { abi: cEntry.abi, evm: { bytecode: {
                object: cEntry.evm.bytecode.object,
                linkReferences: cEntry.evm.bytecode.linkReferences
              } } };
            }
          }
          if (Object.keys(outFile).length) minimalContracts[fName] = outFile;
        }
        fs.writeFileSync('/compile-cache-out.json', JSON.stringify({ evmVersion, contracts: minimalContracts }));
      }
    } catch {}
  }
  const ganache = require('ganache');
  const { BrowserProvider, ContractFactory } = require('ethers');
  const transport = ganache.provider({
    logging: {quiet: true}, wallet: {deterministic: true, totalAccounts: sequenceMode ? 3 : 1},
    chain: {hardfork: evmVersion, ...(sequenceMode ? {chainId:1337,time:new Date('2020-01-01T00:00:00Z'),allowUnlimitedContractSize:true} : {})},
    miner: {blockGasLimit: sequenceMode ? 30000000 : 12000000, ...(sequenceMode ? {timestampIncrement:1} : {})}
  });
  await transport.request({method: 'eth_chainId', params: []});
  try {
    if (sequenceMode) {
      const fingerprint=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
      const sourceSha256=createHash('sha256').update(sourceText).digest('hex');
      const meta={experimentId:fingerprint([spec.file,spec.function,sourceSha256,spec.sequence]),
        fixtureId:fingerprint([spec.file,sourceSha256,spec.sequence.constructorArgs,
          spec.sequence.deployment||null,spec.sequence.preparation||null]),
        file:spec.file,selector:spec.function,sourceSha256,selectedFile,contractName,
        compilerVersion:solc.version(),cacheHit,evmVersion,
        constructorTypes:artifact.abi.find(x=>x.type==='constructor')?.inputs?.map(x=>x.type)||[],
        bytecodeSha256:createHash('sha256').update(artifact.evm.bytecode.object).digest('hex'),
        // A compiler-authoritative ABI certificate for the exact selected
        // contract and each acquired preparation deployment. Source AST-only
        // guesses never substitute for the isolated compiler's real artifact.
        abiSha256:fingerprint(artifact.abi),
        preparationAbiSha256:Object.fromEntries(
          (spec.sequence.preparation?.deployments||[]).map(item=>{
            const acquired=compiled.contracts?.[item.file]?.[item.contract];
            if(!Array.isArray(acquired?.abi))throw new Error(
              'Compiler ABI missing for acquired dependency '+item.file+':'+item.contract);
            return [item.id,fingerprint(acquired.abi)];
          })
        )};
      return await require('./solidity-sequence.cjs').runSequence(
        artifact,spec.sequence,transport,compiled.contracts||{},meta);
    }
    const provider = new BrowserProvider(transport);
    const signer = await provider.getSigner();
    const contract = await new ContractFactory(artifact.abi, artifact.evm.bytecode.object, signer)
      .deploy({gasLimit: 10000000});
    await contract.waitForDeployment();
    const fn = contract.getFunction(functionName + '(string)');
    return [await fn.staticCall(control, {gasLimit: 1000000}),
            await fn.staticCall(attack, {gasLimit: 1000000})];
  } finally { await transport.disconnect(); }
}
(async () => {
  if (spec.kind === 'javascript_property_batch') {
    if (!/\.(?:js|mjs|cjs|ts|tsx|jsx)$/.test(spec.file)) throw new Error('JavaScript/TypeScript source required');
    output(JSON.stringify(await javascriptPropertyBatch()));
    return;
  }
  if (spec.kind === 'javascript_sequence') {
    if (!/\.(?:js|mjs|cjs|ts|tsx|jsx)$/.test(spec.file)) throw new Error('JavaScript/TypeScript source required');
    output(JSON.stringify(await javascriptSequence()));
    return;
  }
  if (spec.kind === 'solidity_sequence') {
    if (!spec.file.endsWith('.sol')) throw new Error('Solidity source required');
    output(JSON.stringify(await solidity()));
    return;
  }
  const [normal, observed, entryControlUrl, entryAttackUrl, entryParameter] = await (spec.file.endsWith('.sol') ? solidity() : javascript());
  if (typeof normal !== 'string' || typeof observed !== 'string')
    throw new Error('Probe requires string return values');
  if (normal.length > 16000 || observed.length > 16000) throw new Error('Probe output too large');
  output(JSON.stringify({control_input: control, control_output: normal,
    attack_input: attack, attack_output: observed,
    ...(spec.kind === 'entry_html_reflection' ? {entry_control_url:entryControlUrl,
       entry_attack_url:entryAttackUrl,entry_selector:spec.function,entry_parameter:entryParameter} : {})}));
})().catch(emitError);
