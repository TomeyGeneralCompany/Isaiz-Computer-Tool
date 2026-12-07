'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { createRequire } = require('node:module');
const { inspectCompilerOutput, validateUpgradeLayout } = require('./compiler-validation.cjs');
const solc = createRequire(path.join(__dirname, '../reproduction-runtime/package.json'))('solc');
const version = solc.version().split('+')[0];

function compile(extra) {
  const input = {
    language: 'Solidity',
    sources: {'Example.sol': {content: 'pragma solidity ^0.8.4; contract Example { uint256 value; ' + extra +
      ' function set(uint256 x) external { value = x; } function set(bool x) external { value = x ? 1 : 0; } }'}},
    settings: {outputSelection: {'*': {'': ['ast'], '*': ['abi', 'storageLayout', 'evm.bytecode', 'evm.deployedBytecode', 'evm.methodIdentifiers']}}}
  };
  const output = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (output.errors || []).filter(e => e.severity === 'error');
  assert.equal(errors.length, 0, errors.map(e => e.formattedMessage).join('\n'));
  return { input, output, version };
}

const before = compile('');
const after = compile('uint256 extra;');
const result = inspectCompilerOutput(before.output);
assert.equal(result.typedFunctionCount, 2);
assert.deepEqual(result.declarations[0].functions, ['set(bool)', 'set(uint256)']);
assert.equal(validateUpgradeLayout('Example.sol:Example', before, after).layout.ok, true);
console.log('PASS: typed AST, declaration traversal, exact overload names and compatible storage layout');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lotus-validation-'));
try {
  const fixture = path.join(dir, 'Counter.sol');
  fs.writeFileSync(fixture, 'pragma solidity 0.8.4;\ncontract Counter {\n /// #if_succeeds y == x;\n function identity(uint256 x) external pure returns(uint256 y) { return x; }\n}\n');
  const artifact = path.join(dir, 'instrumented.json');
  const bin = path.join(__dirname, 'node_modules', '.bin', 'scribble');
  const run = spawnSync(bin, [fixture, '--compiler-kind', 'wasm', '--compiler-version', '0.8.4', '--output-mode', 'json', '--output', artifact], { cwd: dir, encoding: 'utf8', timeout: 120000, maxBuffer: 8 * 1024 * 1024 });
  assert.ifError(run.error);
  assert.equal(run.status, 0, run.stderr || run.stdout);
  const instrumented = JSON.parse(fs.readFileSync(artifact, 'utf8'));
  assert.ok(instrumented.instrumentationMetadata, 'Missing instrumentation metadata');
  console.log('PASS: Scribble instrumentation of repository-owned fixture');
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
