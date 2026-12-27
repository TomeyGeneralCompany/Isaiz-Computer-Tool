import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
import {
  buildProgramFactsGraph,
  detectAvailableAdapters,
  detectLanguage,
  EXTERNAL_ADAPTER_CATALOG,
  analyzeSolidityFileDeep,
  parseBanditJsonOutput,
  parseRuffJsonOutput,
  parseEslintJsonOutput,
  parsePmdJsonOutput,
  parseSpotBugsXmlOutput,
  parseGosecJsonOutput,
  parseCargoAuditJsonOutput,
  parseOsvScannerJsonOutput,
  runClosedLoopLeadAnalysis,
} from "../packages/security-solver/src/deterministic";

function testLanguageDetection() {
  assert.equal(detectLanguage("contracts/Vault.sol"), "solidity");
  assert.equal(detectLanguage("contracts/Pool.vy"), "vyper");
  assert.equal(detectLanguage("src/server.ts"), "javascript");
  assert.equal(detectLanguage("src/app.py"), "python");
  assert.equal(detectLanguage("src/Main.java"), "java");
  assert.equal(detectLanguage("cmd/node/main.go"), "go");
  assert.equal(detectLanguage("programs/vault/src/lib.rs"), "rust");
  assert.equal(detectLanguage("native/parser.cpp"), "c_cpp");
  console.log("[PASS] 8-language detection");
}

function testEnrichedSolidityDefi() {
  const sol = `
    pragma solidity ^0.8.20;
    contract DefiVault {
      uint256 public totalSupply;
      mapping(address => uint256) public balances;
      function deposit(uint256 amount, address token) external {
        IERC20(token).permit(msg.sender, address(this), amount, block.timestamp, 27, 0, 0);
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        uint256 shares = totalSupply == 0 ? amount : amount * totalSupply / IERC20(token).balanceOf(address(this));
        totalSupply += shares;
      }
      function executeOperation(address asset, uint256 amount, uint256 premium, address initiator, bytes calldata params) external returns (bool) {
        return true;
      }
      function withdrawEth(uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
      }
      function getVirtualPrice() external view returns (uint256) {
        return totalSupply;
      }
      function doSwap(address router, uint256 amt) external {
        IRouter(router).swapExactTokensForTokens(amt, 0, path, msg.sender, block.timestamp);
      }
    }
  `;
  const facts = analyzeSolidityFileDeep("contracts/DefiVault.sol", sol);
  const rules = new Set(facts.map((f) => String(f.metadata?.rule || "")));
  for (const expected of [
    "erc4626-first-depositor-inflation",
    "fee-on-transfer-accounting",
    "flashloan-callback-unauthenticated",
    "read-only-reentrancy-oracle",
    "eip2612-permit-frontrun-dos",
    "swap-zero-slippage-or-deadline",
  ]) {
    assert.ok(rules.has(expected), `Missing Solidity DeFi rule: ${expected} (got: ${[...rules].join(", ")})`);
  }
  console.log("[PASS] Enriched Solidity DeFi detectors (6/6)");
}

function testAllPolyglotDeepAnalyzers() {
  const sources = [
    {
      path: "web/server.ts",
      content: `
        import { execSync } from "child_process";
        import jwt from "jsonwebtoken";
        export function handler(req: any, res: any, db: any) {
          Object.assign(target, req.body);
          target["__proto__"] = req.body.p;
          const html = \`<div>\${req.query.q}</div>\`;
          res.send(\`<p>\${req.query.q}</p>\`);
          db.query(\`SELECT * FROM users WHERE id = \${req.params.id}\`);
          execSync(\`ls \${req.query.dir}\`);
          const payload = jwt.decode(req.headers.auth);
          fetch(req.query.url);
          const token = Math.random().toString(36);
        }
      `,
    },
    {
      path: "api/views.py",
      content: `
        import os, pickle, yaml, subprocess, tarfile, xml.etree.ElementTree as ET
        def admin_view(req, cursor):
            assert req.user.is_admin
            cursor.execute(f"SELECT * FROM accounts WHERE id={req.args['id']}")
            subprocess.run(req.args['cmd'], shell=True)
            obj = pickle.loads(req.data)
            cfg = yaml.load(req.data)
            ET.fromstring(req.data)
            tarfile.open(req.args['f']).extractall("/tmp/out")
            return render_template_string(req.args['tmpl'])
      `,
    },
    {
      path: "src/Controller.java",
      content: `
        import javax.xml.parsers.DocumentBuilderFactory;
        import javax.naming.InitialContext;
        public class Controller {
          public void run(String input, java.sql.Statement stmt, java.io.InputStream in, java.util.zip.ZipInputStream zis) throws Exception {
            stmt.executeQuery("SELECT * FROM t WHERE a=" + input);
            DocumentBuilderFactory.newInstance();
            new java.io.ObjectInputStream(in).readObject();
            new InitialContext().lookup(input);
            Runtime.getRuntime().exec(input);
            new SpelExpressionParser().parseExpression(input);
            String name = zis.getNextEntry().getName();
            new java.net.URL(input).openConnection();
            http.csrf().disable();
          }
        }
      `,
    },
    {
      path: "contracts/CurvePool.vy",
      content: `
        # @version 0.3.0
        @external
        @nonreentrant("lock")
        def withdraw(target: address, data: Bytes[64]):
            raw_call(target, data, is_delegate_call=True)
            send(msg.sender, 100)
      `,
    },
    {
      path: "programs/vault/src/lib.rs",
      content: `
        pub struct Withdraw<'info> {
            pub authority: AccountInfo<'info>,
        }
        pub fn withdraw(ctx: Context<Withdraw>, amount: u64) {
            unsafe { std::ptr::null_mut::<u8>(); }
            let balance = balance + amount;
            invoke_signed(&ix, &accs, &seeds);
            let q = format!("SELECT * FROM t WHERE id = {}", amount);
            Command::new("sh");
        }
      `,
    },
    {
      path: "pkg/api/handler.go",
      content: `
        package api
        import ("crypto/md5"; "os/exec"; "text/template")
        func Handle(w http.ResponseWriter, r *http.Request) {
            exec.Command("sh", "-c", r.URL.Query().Get("c"))
            db.Query(fmt.Sprintf("SELECT * FROM u WHERE id=%s", id))
            _ = template.HTML(r.URL.Query().Get("x"))
            cfg := &tls.Config{InsecureSkipVerify: true}
            http.Get(userUrl)
            _ = filepath.Join(baseDir, hdr.Name)
        }
      `,
    },
    {
      path: "native/decoder.c",
      content: `
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        void decode(char *input, size_t n) {
            char buf[64];
            strcpy(buf, input);
            printf(input);
            system(input);
            void *p = malloc(n * sizeof(int));
        }
      `,
    },
  ];

  const graph = buildProgramFactsGraph({ sources });
  assert.ok(graph.adaptersUsed.includes("multi-language-analyzer"), "multi-language-analyzer must run in default graph");

  const rulesByLang = new Map<string, Set<string>>();
  for (const f of graph.facts) {
    if (!rulesByLang.has(f.language)) rulesByLang.set(f.language, new Set());
    if (f.metadata?.rule) rulesByLang.get(f.language)!.add(String(f.metadata.rule));
  }

  for (const [lang, expectedRules] of [
    ["javascript", ["js-prototype-pollution", "js-xss-html-sink", "js-sql-injection", "js-command-injection", "js-jwt-verification-bypass", "js-ssrf-outbound-request"]],
    ["python", ["py-sql-injection", "py-command-injection", "py-unsafe-deserialization", "py-unsafe-yaml-load", "py-ssti-template-injection", "py-xxe-xml-parser", "py-archive-zipslip-tarslip", "py-assert-auth-bypass"]],
    ["java", ["java-sql-injection", "java-xxe-xml-factory", "java-unsafe-deserialization", "java-jndi-injection", "java-command-injection", "java-expression-injection", "java-zipslip", "java-ssrf-url-connection", "java-spring-security-misconfig"]],
    ["vyper", ["vyper-nonreentrant-compiler-bug", "vyper-raw-delegatecall", "vyper-unguarded-external-transfer"]],
    ["rust", ["rust-unsafe-memory-block", "solana-anchor-missing-signer", "rust-unchecked-arithmetic", "solana-cpi-arbitrary-program", "rust-sql-injection", "rust-command-injection"]],
    ["go", ["go-command-injection", "go-sql-injection", "go-html-xss", "go-tls-insecure-skip-verify", "go-ssrf-http-request", "go-path-traversal-zipslip", "go-weak-crypto-or-prng"]],
    ["c_cpp", ["cpp-unbounded-buffer-overflow", "cpp-format-string-vulnerability", "cpp-command-injection", "cpp-alloc-integer-overflow"]],
  ] as const) {
    const found = rulesByLang.get(lang) || new Set();
    for (const r of expectedRules) {
      assert.ok(found.has(r), `Missing ${lang} rule '${r}'. Found: ${[...found].join(", ")}`);
    }
  }
  console.log("[PASS] Always-on deep analyzers across ALL 7 non-Solidity languages (JS/TS, Python, Java, Vyper, Rust/Solana, Go, C/C++)");
}

function testTreeSitterPolyglotScript() {
  const script = join(REPO_ROOT, "scripts/adapters/treesitter_facts.py");
  const payload = {
    sources: [
      { path: "Vault.sol", content: "contract Vault { function sweep(address t) external { t.delegatecall(''); } }" },
      { path: "Pool.vy", content: "def sweep(t: address):\n    raw_call(t, b'', is_delegate_call=True)\n" },
      { path: "main.go", content: "package main\nfunc run(c string) { exec.Command(c) }\n" },
      { path: "lib.rs", content: "pub fn run() { unsafe { invoke_signed(&a, &b, &c); } }\n" },
      { path: "buf.c", content: "void copy(char *s) { strcpy(dst, s); }\n" },
    ],
  };
  const out = JSON.parse(
    execFileSync("python3", [script], { input: JSON.stringify(payload), encoding: "utf8" }),
  );
  const langsWithSymbols = new Set((out.symbols || []).map((s: any) => s.language));
  for (const l of ["solidity", "vyper", "go", "rust", "c_cpp"]) {
    assert.ok(langsWithSymbols.has(l), `Tree-sitter script missed symbols for ${l}`);
  }
  const solSym = (out.symbols || []).find((s: any) => s.name === "Vault");
  assert.equal(solSym?.kind, "contract");
  console.log("[PASS] Tree-sitter polyglot extraction (Solidity, Vyper, Go, Rust, C/C++)");
}

function testExternalSastParsers() {
  assert.equal(
    parseBanditJsonOutput(JSON.stringify({ results: [{ test_id: "B602", test_name: "subprocess_popen_with_shell_equals_true", issue_text: "shell=True", filename: "a.py", line_number: 10, issue_severity: "HIGH" }] }))[0].kind,
    "sink_command",
  );
  assert.equal(
    parseRuffJsonOutput(JSON.stringify([{ code: "S608", message: "Possible SQL injection", filename: "a.py", location: { row: 12 } }]))[0].kind,
    "sink_sql",
  );
  assert.equal(
    parseEslintJsonOutput(JSON.stringify([{ filePath: "app.js", messages: [{ ruleId: "no-eval", message: "eval is harmful", line: 4, severity: 2 }] }]))[0].kind,
    "sink_command",
  );
  assert.equal(
    parsePmdJsonOutput(JSON.stringify({ files: [{ filename: "A.java", violations: [{ rule: "HardCodedCryptoKey", description: "Hardcoded key", beginline: 8, priority: 2 }] }] }))[0].adapter,
    "pmd",
  );
  assert.equal(
    parseSpotBugsXmlOutput('<BugCollection><BugInstance type="SQL_NONCONSTANT_STRING_PASSED_TO_EXECUTE" priority="1" category="SECURITY"><LongMessage>SQL injection</LongMessage><SourceLine sourcepath="A.java" start="22"/></BugInstance></BugCollection>')[0].kind,
    "sink_sql",
  );
  assert.equal(
    parseGosecJsonOutput(JSON.stringify({ Issues: [{ rule_id: "G204", details: "Subprocess launched with variable", file: "main.go", line: "19", severity: "HIGH" }] }))[0].kind,
    "sink_command",
  );
  assert.equal(
    parseCargoAuditJsonOutput(JSON.stringify({ vulnerabilities: { list: [{ advisory: { id: "RUSTSEC-2024-0001", title: "Memory corruption", package: "demo" } }] } }))[0].adapter,
    "cargo-audit",
  );
  assert.equal(
    parseOsvScannerJsonOutput(JSON.stringify({ results: [{ source: { path: "package-lock.json" }, packages: [{ package: { name: "lodash", version: "4.17.15" }, vulnerabilities: [{ id: "GHSA-jf85-cpcp-j695", summary: "Prototype Pollution" }] }] }] }))[0].adapter,
    "osv-scanner",
  );
  console.log("[PASS] All 8 external SAST/SCA output parsers (Bandit, Ruff, ESLint, PMD, SpotBugs, Gosec, Cargo-Audit, OSV-Scanner)");
}

function testCatalogAndEscalationHooks() {
  const ids = new Set(EXTERNAL_ADAPTER_CATALOG.map((x) => x.id));
  for (const id of [
    "evm-bytecode-analyzer", "multi-language-analyzer", "bandit", "ruff",
    "eslint-security", "pmd", "spotbugs", "gosec", "cargo-audit", "osv-scanner", "certora",
  ]) {
    assert.ok(ids.has(id), `Catalog missing adapter '${id}'`);
  }
  const avail = detectAvailableAdapters();
  assert.equal(avail.find((a) => a.id === "multi-language-analyzer")?.availableOnHost, true);
  assert.equal(avail.find((a) => a.id === "evm-bytecode-analyzer")?.availableOnHost, true);

  // Test closed-loop escalation hook on Python lead (Bandit + Ruff)
  const pySrc = [{ path: "app.py", content: "def run(x):\n    return x\n" }];
  const g = buildProgramFactsGraph({ sources: pySrc });
  const res = runClosedLoopLeadAnalysis({
    graph: g,
    sources: pySrc,
    lead: { leadId: "py-1", path: "app.py", selector: "run", sourceEvidence: "app.py:1" },
    hooks: {
      runBandit: () => ({
        status: "completed",
        facts: [{ id: "b1", kind: "sink_command", language: "python", file: "app.py", line: 2, symbol: "run", severity: "high", adapter: "bandit", detail: "[bandit:B602] shell=True" }],
      }),
      runRuff: () => ({
        status: "completed",
        facts: [{ id: "r1", kind: "sink_sql", language: "python", file: "app.py", line: 2, symbol: "run", severity: "high", adapter: "ruff", detail: "[ruff:S608] SQLi" }],
      }),
    },
  });
  assert.ok(res.escalatedAdapters.includes("bandit"), "Expected bandit escalation");
  assert.ok(res.escalatedAdapters.includes("ruff"), "Expected ruff escalation");
  assert.ok(res.addedFacts.length >= 2);
  console.log("[PASS] Catalog registration, availability probes, and closed-loop multi-language escalation");
}

function testSemgrepYamlRules() {
  const yaml = readFileSync(join(REPO_ROOT, "scripts/static-leads.yaml"), "utf8");
  const ruleIds = [...yaml.matchAll(/^\s*-\s+id:\s+([a-z0-9_-]+)/gm)].map((m) => m[1]);
  assert.ok(ruleIds.length >= 50, `Expected >= 50 Semgrep rules, got ${ruleIds.length}`);
  assert.equal(new Set(ruleIds).size, ruleIds.length, "Duplicate Semgrep rule IDs detected!");
  console.log(`[PASS] Semgrep ruleset validated (${ruleIds.length} unique rules across 7 language families)`);
}

testLanguageDetection();
testEnrichedSolidityDefi();
testAllPolyglotDeepAnalyzers();
testTreeSitterPolyglotScript();
testExternalSastParsers();
testCatalogAndEscalationHooks();
testSemgrepYamlRules();
console.log("\nALL POLYGLOT + SOLIDITY TOOLCHAIN TESTS PASSED!");
