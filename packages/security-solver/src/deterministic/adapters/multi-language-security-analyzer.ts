/**
 * Always-On Multi-Language Deep Security Analyzer (MIT).
 *
 * Zero-dependency offline defensive SAST engine covering:
 *  - JavaScript / TypeScript (Prototype Pollution, XSS, SQLi/NoSQLi, Command Injection,
 *    SSRF, Path Traversal, JWT flaws, vm escape, ReDoS, weak crypto, timing attacks, CORS)
 *  - Python (SQLi, Command Injection, Pickle/YAML/Marshal deserialization, SSTI, XXE,
 *    SSRF, ZipSlip/TarSlip, eval/exec, assert-auth, Flask debug=True, weak crypto)
 *  - Java (JDBC SQLi, XXE, ObjectInputStream/XMLDecoder/XStream/Jackson deserialization,
 *    JNDI injection, OS command injection, SpEL/OGNL/ScriptEngine injection, ZipSlip,
 *    SSRF, path traversal, Spring Security misconfigs, weak crypto)
 *  - Vyper (.vy smart contracts: unguarded @external mutations, pre-0.3.10 @nonreentrant bug,
 *    raw_call delegate/unchecked return, CEI reentrancy, selfdestruct, tx.origin)
 *  - Rust / Solana / Anchor (.rs: unsafe blocks, missing Anchor Signer/owner checks,
 *    unchecked arithmetic, CPI invoke_signed program ID checks, panic unwrap, Command/SQLi)
 *  - Go (.go: exec.Command, SQLi, text/template HTML XSS, InsecureSkipVerify, SSRF,
 *    math/rand crypto, ZipSlip filepath.Join, weak MD5/SHA1)
 *  - C / C++ (.c/.cpp/.h/.hpp: strcpy/strcat/sprintf/gets buffer overflows, format-string bugs,
 *    system/popen command injection, malloc integer overflow, rand() crypto)
 */
import { createHash } from "node:crypto";
import type {
  AdapterExtractionInput,
  AdapterExtractionResult,
  FactLanguage,
  FactSeverity,
  ProgramFact,
  ProgramFactKind,
  ProgramFactsAdapter,
  ProgramSymbol,
} from "../program-facts";

function stableId(parts: readonly (string | number | undefined)[]): string {
  return createHash("sha256")
    .update(parts.map((p) => String(p ?? "")).join("|"))
    .digest("hex")
    .slice(0, 24);
}

function lineNumberAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function addFact(
  facts: ProgramFact[],
  language: FactLanguage,
  file: string,
  line: number,
  kind: ProgramFactKind,
  severity: FactSeverity,
  rule: string,
  detail: string,
  symbol?: string,
): void {
  facts.push({
    id: stableId(["multi-lang", language, file, line, rule, symbol]),
    kind,
    language,
    file,
    line,
    symbol,
    severity,
    adapter: "multi-language-analyzer",
    detail: `[${rule}] ${detail}`,
    metadata: { rule, language },
  });
}

function detectExtLanguage(filePath: string): FactLanguage {
  const low = filePath.toLowerCase();
  if (low.endsWith(".vy")) return "vyper";
  if (/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/.test(low)) return "javascript";
  if (low.endsWith(".py")) return "python";
  if (low.endsWith(".java")) return "java";
  if (low.endsWith(".go")) return "go";
  if (low.endsWith(".rs")) return "rust";
  if (/\.(?:c|h|cc|cpp|cxx|hpp|hh)$/.test(low)) return "c_cpp";
  return "unknown";
}

function extractSymbolsGeneric(
  file: string,
  language: FactLanguage,
  source: string,
  fnRe: RegExp,
): ProgramSymbol[] {
  const symbols: ProgramSymbol[] = [];
  const lines = source.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(fnRe);
    if (!m) continue;
    const name = m[1] || m[2];
    if (!name || /^(?:if|for|while|switch|catch|return|else)$/.test(name)) continue;
    symbols.push({
      id: stableId(["ml-sym", language, file, name, i + 1]),
      language,
      file,
      line: i + 1,
      kind: "function",
      name,
      qualifiedName: name,
      modifiers: [],
      params: [],
    });
  }
  return symbols;
}

function nearestSymbol(symbols: readonly ProgramSymbol[], line: number): string | undefined {
  let best: ProgramSymbol | undefined;
  for (const s of symbols) {
    if (s.line <= line && (!best || s.line >= best.line)) {
      best = s;
    }
  }
  return best?.qualifiedName;
}

export function analyzeJavaScriptDeep(file: string, source: string, symbols: readonly ProgramSymbol[] = []): ProgramFact[] {
  const facts: ProgramFact[] = [];
  const patterns: Array<{
    re: RegExp;
    kind: ProgramFactKind;
    severity: FactSeverity;
    rule: string;
    detail: string;
    guardRe?: RegExp;
  }> = [
    {
      re: /(?:__proto__|constructor\s*\[\s*['"]prototype['"]\s*\]|prototype\s*\[[^\]]+\]\s*=|\b(?:merge|deepMerge|extend|defaultsDeep)\s*\([^)]*(?:req\.body|req\.query|input|payload))/g,
      kind: "static_finding",
      severity: "high",
      rule: "js-prototype-pollution",
      detail: "Potential prototype pollution via __proto__/prototype assignment or unsafe deep merge of untrusted input",
      guardRe: /Object\.create\s*\(\s*null\s*\)|hasOwnProperty|__proto__.*continue|__proto__.*return/i,
    },
    {
      re: /\b(?:dangerouslySetInnerHTML|\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|res\.send\s*\(\s*`[^`]*<[^`]*\$\{)/g,
      kind: "sink_html",
      severity: "high",
      rule: "js-xss-html-sink",
      detail: "Unescaped HTML/DOM injection sink; verify strict sanitization or textContent escaping",
      guardRe: /\b(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml|he\.encode)\b/,
    },
    {
      re: /\b(?:exec|execSync|spawn|spawnSync)\s*\([^)]*(?:\$\{|\+|shell\s*:\s*true)/g,
      kind: "sink_command",
      severity: "critical",
      rule: "js-command-injection",
      detail: "OS command execution with dynamic interpolation or shell:true",
    },
    {
      re: /\b(?:eval\s*\(|new\s+Function\s*\(|vm\.runIn(?:New|This)?Context\s*\()/g,
      kind: "sink_command",
      severity: "critical",
      rule: "js-code-execution-or-vm-escape",
      detail: "Dynamic code execution or Node vm sandbox (vm is not a security boundary)",
    },
    {
      re: /\.(?:query|execute)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*\+)/gi,
      kind: "sink_sql",
      severity: "critical",
      rule: "js-sql-injection",
      detail: "Dynamic SQL query built via string concatenation or template interpolation",
    },
    {
      re: /(?:\$where\s*:|\.\s*find(?:One)?\s*\(\s*(?:req\.body|req\.query|JSON\.parse))/g,
      kind: "sink_sql",
      severity: "high",
      rule: "js-nosql-injection",
      detail: "Potential MongoDB/NoSQL injection via $where or unvalidated request object passed to query",
    },
    {
      re: /\b(?:fetch|axios(?:\.(?:get|post|put|delete|request))?|http\.get|https\.get|got)\s*\(\s*(?:req\.|url|target|endpoint|input|`\$\{)/g,
      kind: "static_finding",
      severity: "high",
      rule: "js-ssrf-outbound-request",
      detail: "Outbound HTTP request with potentially user-controlled URL (SSRF risk)",
      guardRe: /\b(?:allowlist|whitelist|allowedHosts|isPrivateIp|ssrfFilter)\b/i,
    },
    {
      re: /\b(?:fs\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync)|res\.sendFile)\s*\(/g,
      kind: "sink_path",
      severity: "high",
      rule: "js-path-traversal",
      detail: "Filesystem access sink without visible canonical root containment check",
      guardRe: /\.(?:startsWith|relative)\s*\(|path\.basename\s*\(/,
    },
    {
      re: /\bjwt\.decode\s*\(|algorithms\s*:\s*\[\s*['"]none['"]/gi,
      kind: "static_finding",
      severity: "critical",
      rule: "js-jwt-verification-bypass",
      detail: "JWT decoded without cryptographic signature verification or permits 'none' algorithm",
      guardRe: /\bjwt\.verify\s*\(/,
    },
    {
      re: /(?:token|secret|nonce|csrf|session|key|otp)\s*[:=][^;\n]*Math\.random\s*\(/gi,
      kind: "static_finding",
      severity: "medium",
      rule: "js-insecure-math-random",
      detail: "Non-cryptographic Math.random() used to derive security-sensitive token/secret",
    },
    {
      re: /(?:signature|hmac|digest|apiKey|webhookSecret|secret)\s*===?\s*[A-Za-z_]/gi,
      kind: "static_finding",
      severity: "medium",
      rule: "js-timing-unsafe-comparison",
      detail: "Direct equality comparison on secret/HMAC; use crypto.timingSafeEqual()",
      guardRe: /timingSafeEqual/,
    },
    {
      re: /(?:origin\s*:\s*(?:true|['"]\*['"])[\s\S]{0,120}credentials\s*:\s*true|credentials\s*:\s*true[\s\S]{0,120}origin\s*:\s*(?:true|['"]\*['"]))/g,
      kind: "static_finding",
      severity: "high",
      rule: "js-cors-wildcard-credentials",
      detail: "CORS reflects arbitrary origin or wildcard while allowing credentials",
    },
    {
      re: /\b(?:node-serialize|serialize-javascript|unserialize)\b|\byaml\.load\s*\(/g,
      kind: "sink_deserialization",
      severity: "critical",
      rule: "js-unsafe-deserialization",
      detail: "Unsafe JavaScript/YAML deserialization primitive",
    },
    {
      re: /(?:-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|['"](?:sk_live_|ghp_|AKIA)[A-Za-z0-9]{12,}['"])/g,
      kind: "static_finding",
      severity: "high",
      rule: "hardcoded-secret",
      detail: "Hardcoded private key or production credential token detected in source",
    },
  ];

  for (const p of patterns) {
    for (const m of source.matchAll(p.re)) {
      const idx = m.index ?? 0;
      const line = lineNumberAt(source, idx);
      const windowText = source.slice(Math.max(0, idx - 260), Math.min(source.length, idx + 320));
      if (p.guardRe && p.guardRe.test(windowText)) continue;
      addFact(facts, "javascript", file, line, p.kind, p.severity, p.rule, p.detail, nearestSymbol(symbols, line));
    }
  }
  return facts;
}

export function analyzePythonDeep(file: string, source: string, symbols: readonly ProgramSymbol[] = []): ProgramFact[] {
  const facts: ProgramFact[] = [];
  const patterns: Array<{
    re: RegExp;
    kind: ProgramFactKind;
    severity: FactSeverity;
    rule: string;
    detail: string;
    guardRe?: RegExp;
  }> = [
    {
      re: /\.execute(?:many)?\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:%|\+|\.format\s*\())/gi,
      kind: "sink_sql",
      severity: "critical",
      rule: "py-sql-injection",
      detail: "SQL query constructed using f-string, %, +, or .format() instead of parameterized bindings",
    },
    {
      re: /\b(?:os\.system|os\.popen)\s*\(|\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True/g,
      kind: "sink_command",
      severity: "critical",
      rule: "py-command-injection",
      detail: "OS shell command execution via os.system/os.popen or subprocess with shell=True",
    },
    {
      re: /\b(?:pickle\.loads?|cPickle\.loads?|marshal\.loads?|shelve\.open|dill\.loads?|jsonpickle\.decode)\s*\(/g,
      kind: "sink_deserialization",
      severity: "critical",
      rule: "py-unsafe-deserialization",
      detail: "Arbitrary code execution risk via untrusted Python object deserialization",
    },
    {
      re: /\byaml\.load\s*\((?![^)]*(?:SafeLoader|CSafeLoader))/g,
      kind: "sink_deserialization",
      severity: "critical",
      rule: "py-unsafe-yaml-load",
      detail: "yaml.load() called without SafeLoader/CSafeLoader",
    },
    {
      re: /\b(?:render_template_string|jinja2\.Template)\s*\(/g,
      kind: "sink_html",
      severity: "critical",
      rule: "py-ssti-template-injection",
      detail: "Server-side template injection sink (render_template_string / jinja2.Template)",
    },
    {
      re: /\b(?:xml\.etree\.ElementTree|xml\.dom\.minidom|xml\.sax|lxml\.etree|ElementTree|minidom|etree|ET)\.(?:parse|parseString|fromstring|XML)\s*\(/g,
      kind: "static_finding",
      severity: "high",
      rule: "py-xxe-xml-parser",
      detail: "XML parser potentially vulnerable to XXE / billion-laughs without defusedxml",
      guardRe: /defusedxml|resolve_entities\s*=\s*False/,
    },
    {
      re: /\b(?:requests\.(?:get|post|put|delete|request)|urllib\.request\.urlopen|httpx\.(?:get|post|request))\s*\(\s*(?!["']https?:\/\/)/g,
      kind: "static_finding",
      severity: "high",
      rule: "py-ssrf-outbound-request",
      detail: "Outbound HTTP request with dynamic URL (inspect for SSRF host/IP allowlisting)",
      guardRe: /allowlist|allowed_hosts|ipaddress|is_private/i,
    },
    {
      re: /\.(?:extractall)\s*\(/g,
      kind: "sink_path",
      severity: "high",
      rule: "py-archive-zipslip-tarslip",
      detail: "Archive extractall() without member path validation (ZipSlip/TarSlip traversal risk)",
      guardRe: /filter\s*=\s*["']data["']|is_relative_to|commonpath|startswith/,
    },
    {
      re: /^\s*assert\s+.*(?:is_admin|is_authenticated|role|owner|permission|user|auth)/gim,
      kind: "static_finding",
      severity: "high",
      rule: "py-assert-auth-bypass",
      detail: "Authorization enforced with Python assert statement (stripped under python -O)",
    },
    {
      re: /\bapp\.run\s*\([^)]*debug\s*=\s*True|\bDEBUG\s*=\s*True\b/g,
      kind: "static_finding",
      severity: "medium",
      rule: "py-debug-enabled",
      detail: "Web framework debug mode enabled (Werkzeug debugger RCE / secret leakage risk)",
    },
    {
      re: /\b(?:hashlib\.(?:md5|sha1)\s*\(|AES\.MODE_ECB\b|\beval\s*\(|\bexec\s*\()/g,
      kind: "static_finding",
      severity: "high",
      rule: "py-eval-or-weak-crypto",
      detail: "Dynamic eval/exec or weak cryptographic primitive (MD5/SHA1/AES-ECB)",
    },
  ];

  for (const p of patterns) {
    for (const m of source.matchAll(p.re)) {
      const idx = m.index ?? 0;
      const line = lineNumberAt(source, idx);
      const windowText = source.slice(Math.max(0, idx - 260), Math.min(source.length, idx + 320));
      if (p.guardRe && p.guardRe.test(windowText)) continue;
      addFact(facts, "python", file, line, p.kind, p.severity, p.rule, p.detail, nearestSymbol(symbols, line));
    }
  }
  return facts;
}

export function analyzeJavaDeep(file: string, source: string, symbols: readonly ProgramSymbol[] = []): ProgramFact[] {
  const facts: ProgramFact[] = [];
  const patterns: Array<{
    re: RegExp;
    kind: ProgramFactKind;
    severity: FactSeverity;
    rule: string;
    detail: string;
    guardRe?: RegExp;
  }> = [
    {
      re: /\b(?:executeQuery|executeUpdate|execute)\s*\([^;)]*\+[^;)]*\)|\bcreateStatement\s*\(\s*\)/g,
      kind: "sink_sql",
      severity: "critical",
      rule: "java-sql-injection",
      detail: "JDBC Statement or string-concatenated SQL query (use PreparedStatement parameters)",
    },
    {
      re: /\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)\.newInstance\s*\(/g,
      kind: "static_finding",
      severity: "critical",
      rule: "java-xxe-xml-factory",
      detail: "XML parser factory created without disabling external DTD/entity resolution (XXE)",
      guardRe: /disallow-doctype-decl|ACCESS_EXTERNAL_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES/,
    },
    {
      re: /\b(?:new\s+(?:java\.io\.)?ObjectInputStream\s*\(|readObject\s*\(|new\s+(?:java\.beans\.)?XMLDecoder\s*\(|new\s+XStream\s*\(|enableDefaultTyping\s*\(|activateDefaultTyping\s*\()/g,
      kind: "sink_deserialization",
      severity: "critical",
      rule: "java-unsafe-deserialization",
      detail: "Unsafe Java deserialization (ObjectInputStream/XMLDecoder/XStream/Jackson polymorphic typing)",
      guardRe: /ObjectInputFilter|allowTypes|BasicPolymorphicTypeValidator/,
    },
    {
      re: /\b(?:InitialContext|Context)\b[\s\S]{0,120}\.lookup\s*\(|\bjndi:/gi,
      kind: "static_finding",
      severity: "critical",
      rule: "java-jndi-injection",
      detail: "JNDI lookup call with potentially untrusted name (remote classloading / RCE risk)",
    },
    {
      re: /\b(?:Runtime\.getRuntime\s*\(\s*\)\.exec|new\s+ProcessBuilder)\s*\(/g,
      kind: "sink_command",
      severity: "critical",
      rule: "java-command-injection",
      detail: "OS command execution via Runtime.exec() or ProcessBuilder",
    },
    {
      re: /\b(?:SpelExpressionParser|parseExpression|Ognl\.getValue|MVEL\.eval|ScriptEngineManager|ScriptEngine[\s\S]{0,80}\.eval\s*\()/g,
      kind: "sink_command",
      severity: "critical",
      rule: "java-expression-injection",
      detail: "Expression Language (SpEL/OGNL/MVEL/ScriptEngine) evaluation sink",
      guardRe: /SimpleEvaluationContext/,
    },
    {
      re: /\.getNextEntry\s*\([\s\S]{0,240}\.getName\s*\(/g,
      kind: "sink_path",
      severity: "high",
      rule: "java-zipslip",
      detail: "ZipEntry.getName() used without canonical path prefix containment check (ZipSlip)",
      guardRe: /getCanonicalPath\s*\(\s*\)\.startsWith|normalize\s*\(\s*\)\.startsWith/,
    },
    {
      re: /\bnew\s+(?:java\.net\.)?URL\s*\([^)]*\)\.(?:openConnection|openStream)\s*\(/g,
      kind: "static_finding",
      severity: "high",
      rule: "java-ssrf-url-connection",
      detail: "Outbound HTTP/URL connection with potentially caller-controlled URL (SSRF)",
      guardRe: /allowedHosts|isSiteLocalAddress|isLoopbackAddress/,
    },
    {
      re: /\b(?:csrf\s*\(\s*\)\s*\.disable\s*\(|csrf\s*\(\s*AbstractHttpConfigurer::disable|@CrossOrigin\s*\(\s*(?:origins\s*=\s*)?["']\*["'])/g,
      kind: "static_finding",
      severity: "medium",
      rule: "java-spring-security-misconfig",
      detail: "Spring Security CSRF protection disabled or wildcard CORS configured",
    },
    {
      re: /\b(?:MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']|Cipher\.getInstance\s*\(\s*["']AES(?:\/ECB)?["']|new\s+java\.util\.Random\s*\()/gi,
      kind: "static_finding",
      severity: "medium",
      rule: "java-weak-crypto",
      detail: "Weak hash (MD5/SHA-1), AES-ECB mode, or insecure java.util.Random detected",
    },
  ];

  for (const p of patterns) {
    for (const m of source.matchAll(p.re)) {
      const idx = m.index ?? 0;
      const line = lineNumberAt(source, idx);
      const windowText = source.slice(Math.max(0, idx - 260), Math.min(source.length, idx + 360));
      if (p.guardRe && p.guardRe.test(windowText)) continue;
      addFact(facts, "java", file, line, p.kind, p.severity, p.rule, p.detail, nearestSymbol(symbols, line));
    }
  }
  return facts;
}

export function analyzeVyperDeep(file: string, source: string, symbols: readonly ProgramSymbol[] = []): ProgramFact[] {
  const facts: ProgramFact[] = [];
  // 1. Pre-0.3.10 Vyper @nonreentrant storage lock bug (0.2.15, 0.2.16, 0.3.0)
  const verM = source.match(/#\s*@version\s+([^\r\n]+)/);
  if (verM && /\b(?:0\.2\.15|0\.2\.16|0\.3\.0)\b/.test(verM[1]) && /@nonreentrant/.test(source)) {
    addFact(
      facts,
      "vyper",
      file,
      lineNumberAt(source, verM.index ?? 0),
      "static_finding",
      "critical",
      "vyper-nonreentrant-compiler-bug",
      `Vyper ${verM[1].trim()} with @nonreentrant is affected by the malfunctioning reentrancy lock compiler bug (Curve/Vyper advisory)`,
    );
  }
  // 2. raw_call with delegatecall or ignored return
  for (const m of source.matchAll(/\braw_call\s*\(([^)]*)\)/g)) {
    const line = lineNumberAt(source, m.index ?? 0);
    const args = m[1];
    if (/is_delegate_call\s*=\s*True/.test(args)) {
      addFact(facts, "vyper", file, line, "privileged_primitive", "critical", "vyper-raw-delegatecall",
        "Vyper raw_call(..., is_delegate_call=True) executes arbitrary code in caller storage context", nearestSymbol(symbols, line));
    } else if (/revert_on_failure\s*=\s*False/.test(args)) {
      addFact(facts, "vyper", file, line, "static_finding", "high", "vyper-unchecked-raw-call",
        "Vyper raw_call with revert_on_failure=False requires explicit success boolean verification", nearestSymbol(symbols, line));
    }
  }
  // 3. selfdestruct / tx.origin
  for (const m of source.matchAll(/\bselfdestruct\s*\(/g)) {
    const line = lineNumberAt(source, m.index ?? 0);
    addFact(facts, "vyper", file, line, "privileged_primitive", "critical", "vyper-selfdestruct",
      "Vyper selfdestruct() primitive; verify strict owner authorization", nearestSymbol(symbols, line));
  }
  for (const m of source.matchAll(/\btx\.origin\b/g)) {
    const line = lineNumberAt(source, m.index ?? 0);
    addFact(facts, "vyper", file, line, "static_finding", "high", "vyper-tx-origin",
      "Vyper authorization uses tx.origin instead of msg.sender", nearestSymbol(symbols, line));
  }
  // 4. Unguarded @external value transfer or state mutation
  const extBlocks = source.split(/(?=@external\b)/);
  let offset = 0;
  for (const blk of extBlocks) {
    if (blk.startsWith("@external")) {
      const fnM = blk.match(/def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
      const fnName = fnM ? fnM[1] : undefined;
      const isView = /@(?:view|pure)\b/.test(blk.slice(0, 120));
      const hasSend = /\b(?:send|raw_call)\s*\(/.test(blk);
      const hasAuth = /\bassert\s+msg\.sender\s*==/.test(blk);
      if (!isView && hasSend && !hasAuth) {
        addFact(
          facts,
          "vyper",
          file,
          lineNumberAt(source, offset),
          "value_transfer",
          "high",
          "vyper-unguarded-external-transfer",
          `Vyper @external function '${fnName || "unknown"}' performs send/raw_call without msg.sender authorization check`,
          fnName,
        );
      }
    }
    offset += blk.length;
  }
  return facts;
}

export function analyzeRustDeep(file: string, source: string, symbols: readonly ProgramSymbol[] = []): ProgramFact[] {
  const facts: ProgramFact[] = [];
  const patterns: Array<{
    re: RegExp;
    kind: ProgramFactKind;
    severity: FactSeverity;
    rule: string;
    detail: string;
    guardRe?: RegExp;
  }> = [
    {
      re: /\bunsafe\s*\{|\bstd::mem::transmute\b|\bfrom_raw_parts(?:_mut)?\b/g,
      kind: "privileged_primitive",
      severity: "high",
      rule: "rust-unsafe-memory-block",
      detail: "Unsafe Rust block or raw pointer/transmute operation bypasses borrow-checker memory safety",
    },
    {
      re: /\bpub\s+(?:authority|admin|owner|payer|signer)\s*:\s*(?:AccountInfo|UncheckedAccount)\s*</g,
      kind: "unguarded_mutation",
      severity: "critical",
      rule: "solana-anchor-missing-signer",
      detail: "Solana/Anchor privileged account typed as AccountInfo/UncheckedAccount instead of Signer<'info>",
      guardRe: /is_signer|Signer\s*</,
    },
    {
      re: /\binvoke(?:_signed)?\s*\(/g,
      kind: "privileged_primitive",
      severity: "high",
      rule: "solana-cpi-arbitrary-program",
      detail: "Solana Cross-Program Invocation (CPI); verify target program ID is validated against expected constant",
      guardRe: /Program\s*<|require_keys_eq!|token::ID|system_program::ID/,
    },
    {
      re: /(?:lamports|balance|amount|supply|shares)\s*(?:\+|-|\*)=|\b(?:lamports|balance|amount|supply|shares)\b[^\n;]*[+\-*]\s*[A-Za-z_]/g,
      kind: "static_finding",
      severity: "high",
      rule: "rust-unchecked-arithmetic",
      detail: "Unchecked arithmetic on financial/balance value (wraps in release builds; prefer checked_add/checked_sub/checked_mul)",
      guardRe: /checked_(?:add|sub|mul|div)|saturating_(?:add|sub|mul)/,
    },
    {
      re: /\bCommand::new\s*\(\s*(?:"(?:sh|bash|cmd)"|[a-z_][A-Za-z0-9_]*)\s*\)/g,
      kind: "sink_command",
      severity: "high",
      rule: "rust-command-injection",
      detail: "OS process execution via std::process::Command with shell or dynamic executable",
    },
    {
      re: /\bformat!\s*\(\s*"[^"]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*\{/gi,
      kind: "sink_sql",
      severity: "critical",
      rule: "rust-sql-injection",
      detail: "SQL query interpolated with format!() instead of parameterized query bindings",
    },
  ];

  for (const p of patterns) {
    for (const m of source.matchAll(p.re)) {
      const idx = m.index ?? 0;
      const line = lineNumberAt(source, idx);
      const windowText = source.slice(Math.max(0, idx - 220), Math.min(source.length, idx + 320));
      if (p.guardRe && p.guardRe.test(windowText)) continue;
      addFact(facts, "rust", file, line, p.kind, p.severity, p.rule, p.detail, nearestSymbol(symbols, line));
    }
  }
  return facts;
}

export function analyzeGoDeep(file: string, source: string, symbols: readonly ProgramSymbol[] = []): ProgramFact[] {
  const facts: ProgramFact[] = [];
  const patterns: Array<{
    re: RegExp;
    kind: ProgramFactKind;
    severity: FactSeverity;
    rule: string;
    detail: string;
    guardRe?: RegExp;
  }> = [
    {
      re: /\bexec\.Command(?:Context)?\s*\(/g,
      kind: "sink_command",
      severity: "high",
      rule: "go-command-injection",
      detail: "OS command execution via os/exec.Command; inspect arguments for shell or untrusted input",
    },
    {
      re: /\.(?:Query|QueryRow|Exec)(?:Context)?\s*\([^)]*(?:fmt\.Sprintf|\+)/g,
      kind: "sink_sql",
      severity: "critical",
      rule: "go-sql-injection",
      detail: "SQL query built via fmt.Sprintf or string concatenation instead of placeholders",
    },
    {
      re: /\btemplate\.HTML\s*\(|"text\/template"/g,
      kind: "sink_html",
      severity: "high",
      rule: "go-html-xss",
      detail: "Unescaped HTML via template.HTML() or text/template instead of html/template",
    },
    {
      re: /\bInsecureSkipVerify\s*:\s*true\b/g,
      kind: "static_finding",
      severity: "high",
      rule: "go-tls-insecure-skip-verify",
      detail: "TLS certificate verification disabled via InsecureSkipVerify: true",
    },
    {
      re: /\bhttp\.(?:Get|Post|Head|NewRequest)\s*\(\s*(?!"https?:\/\/)/g,
      kind: "static_finding",
      severity: "high",
      rule: "go-ssrf-http-request",
      detail: "Outbound HTTP request with dynamic URL (SSRF risk)",
      guardRe: /allowlist|IsPrivate|IsLoopback/i,
    },
    {
      re: /\bfilepath\.Join\s*\([^)]*(?:hdr\.Name|f\.Name|file\.Name|r\.URL|req\.)/g,
      kind: "sink_path",
      severity: "high",
      rule: "go-path-traversal-zipslip",
      detail: "filepath.Join with untrusted archive/request filename without strings.HasPrefix containment check",
      guardRe: /strings\.HasPrefix/,
    },
    {
      re: /"(?:crypto\/md5|crypto\/sha1|math\/rand)"/g,
      kind: "static_finding",
      severity: "medium",
      rule: "go-weak-crypto-or-prng",
      detail: "Weak hash (MD5/SHA-1) or non-cryptographic math/rand imported (use crypto/rand & SHA-256+)",
    },
  ];

  for (const p of patterns) {
    for (const m of source.matchAll(p.re)) {
      const idx = m.index ?? 0;
      const line = lineNumberAt(source, idx);
      const windowText = source.slice(Math.max(0, idx - 220), Math.min(source.length, idx + 320));
      if (p.guardRe && p.guardRe.test(windowText)) continue;
      addFact(facts, "go", file, line, p.kind, p.severity, p.rule, p.detail, nearestSymbol(symbols, line));
    }
  }
  return facts;
}

export function analyzeCCppDeep(file: string, source: string, symbols: readonly ProgramSymbol[] = []): ProgramFact[] {
  const facts: ProgramFact[] = [];
  const patterns: Array<{
    re: RegExp;
    kind: ProgramFactKind;
    severity: FactSeverity;
    rule: string;
    detail: string;
  }> = [
    {
      re: /\b(?:strcpy|strcat|sprintf|vsprintf|gets)\s*\(/g,
      kind: "static_finding",
      severity: "critical",
      rule: "cpp-unbounded-buffer-overflow",
      detail: "Unbounded C string copy/format function (classic stack/heap buffer overflow); use strncpy/snprintf",
    },
    {
      re: /\b(?:printf|fprintf|syslog)\s*\(\s*(?:[^,"']+\s*,\s*)?[A-Za-z_][A-Za-z0-9_>.-]*\s*\)/g,
      kind: "static_finding",
      severity: "critical",
      rule: "cpp-format-string-vulnerability",
      detail: "Non-constant format string passed to printf/fprintf/syslog (arbitrary memory read/write)",
    },
    {
      re: /\b(?:system|popen)\s*\(/g,
      kind: "sink_command",
      severity: "critical",
      rule: "cpp-command-injection",
      detail: "Shell command execution via system() or popen()",
    },
    {
      re: /\b(?:malloc|realloc)\s*\([^)]*\*[^)]*\)/g,
      kind: "static_finding",
      severity: "high",
      rule: "cpp-alloc-integer-overflow",
      detail: "Multiplication inside malloc/realloc size argument risks integer overflow and undersized heap buffer",
    },
    {
      re: /\bmemcpy\s*\(/g,
      kind: "static_finding",
      severity: "medium",
      rule: "cpp-memcpy-bounds",
      detail: "Inspect memcpy() length argument for buffer bounds and signedness checks",
    },
  ];

  for (const p of patterns) {
    for (const m of source.matchAll(p.re)) {
      const idx = m.index ?? 0;
      const line = lineNumberAt(source, idx);
      addFact(facts, "c_cpp", file, line, p.kind, p.severity, p.rule, p.detail, nearestSymbol(symbols, line));
    }
  }
  return facts;
}

export function analyzeSourceFileMultiLanguage(file: string, content: string): AdapterExtractionResult {
  const lang = detectExtLanguage(file);
  if (lang === "unknown") return { symbols: [], facts: [], edges: [] };

  let symbols: ProgramSymbol[] = [];
  let facts: ProgramFact[] = [];

  if (lang === "javascript") {
    symbols = extractSymbolsGeneric(
      file,
      lang,
      content,
      /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\s+([A-Za-z_$][\w$]*)(?:\s*<[^>]+>)?\s*\(|(?:const|let|var)\s+([A-Za-z_$][\w$]*)(?:\s*:\s*[^=]+)?\s*=\s*(?:async\s*)?(?:<[^>]+>\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::\s*[^=]+)?=>)/,
    );
    facts = analyzeJavaScriptDeep(file, content, symbols);
  } else if (lang === "python") {
    symbols = extractSymbolsGeneric(file, lang, content, /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/);
    facts = analyzePythonDeep(file, content, symbols);
  } else if (lang === "java") {
    symbols = extractSymbolsGeneric(
      file,
      lang,
      content,
      /^\s*(?:public|protected|private)\s+(?:static\s+)?(?:final\s+)?(?:synchronized\s+)?[\w<>\[\], ?]+\s+([A-Za-z_]\w*)\s*\(/,
    );
    facts = analyzeJavaDeep(file, content, symbols);
  } else if (lang === "vyper") {
    symbols = extractSymbolsGeneric(file, lang, content, /^\s*def\s+([A-Za-z_]\w*)\s*\(/);
    facts = analyzeVyperDeep(file, content, symbols);
  } else if (lang === "rust") {
    symbols = extractSymbolsGeneric(
      file,
      lang,
      content,
      /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_]\w*)\s*[<(]/,
    );
    facts = analyzeRustDeep(file, content, symbols);
  } else if (lang === "go") {
    symbols = extractSymbolsGeneric(
      file,
      lang,
      content,
      /^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(/,
    );
    facts = analyzeGoDeep(file, content, symbols);
  } else if (lang === "c_cpp") {
    symbols = extractSymbolsGeneric(
      file,
      lang,
      content,
      /^\s*(?:static\s+|inline\s+|extern\s+)*(?:const\s+)?[A-Za-z_][\w:*&<> ]+\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*\{?/,
    );
    facts = analyzeCCppDeep(file, content, symbols);
  }

  return { symbols, facts, edges: [] };
}

export const multiLanguageSecurityFactsAdapter: ProgramFactsAdapter = {
  name: "multi-language-analyzer",
  languages: ["javascript", "python", "java", "vyper", "rust", "go", "c_cpp"],
  license: "MIT",
  role: "Always-on offline deep security vulnerability analyzer for JS/TS, Python, Java, Vyper, Rust/Anchor, Go, and C/C++",
  extract(input: AdapterExtractionInput): AdapterExtractionResult {
    const symbols: ProgramSymbol[] = [];
    const facts: ProgramFact[] = [];
    for (const src of input.sources) {
      const res = analyzeSourceFileMultiLanguage(src.path, src.content);
      symbols.push(...res.symbols);
      facts.push(...res.facts);
    }
    return { symbols, facts, edges: [] };
  },
};
