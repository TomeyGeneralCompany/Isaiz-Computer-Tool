'use strict';
// Qualification of the four libraries against repository-owned synthetic contracts.
const assert = require('node:assert/strict');
const { createRequire } = require('node:module');
const { mkdtempSync, writeFileSync, readFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { execFileSync } = require('node:child_process');
const { ASTReader, FunctionDefinition } = require('solc-typed-ast');
const { findAll, astDereferencer } = require('solidity-ast/utils');
const { UpgradeableContract } = require('@openzeppelin/upgrades-core');
const runtime = createRequire(join(__dirname, '../reproduction-runtime/package.json'));
const solc = runtime('solc_0_8_4');
const version = '0.8.4';
const file = 'Fixture.sol';
const header = '// SPDX-License-Identifier: MIT\npragma solidity 0.8.4;\n';
const source = header + [
  'contract Fixture {',
  '    uint256 public value;',
  '    function set(uint256 n) public { value = n; }',
  '    function set(bool n) public { value = n ? 1 : 0; }',
  '}',
  'contract FixtureV2 { uint256 public value; uint256 public extra; }',
].join('\n');

function compile(content) {
  const input = { language: 'Solidity', sources: { [file]: { content } },
    settings: { outputSelection: { '*': { '': ['ast'], '*': ['abi', 'storageLayout', 'evm.bytecode', 'evm.deployedBytecode'] } } } };
  const output = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (output.errors || []).filter(e => e.severity === 'error');
  assert.equal(errors.length, 0, errors.map(e => e.formattedMessage).join('\n'));
  return { input, output };
}

const { input, output } = compile(source);
const typed = new ASTReader().read(output);
assert.equal(typed.length, 1);
const typedFunctions = typed[0].getChildrenByType(FunctionDefinition).filter(n => n.name === 'set');
assert.equal(typedFunctions.length, 2);
console.log('[VALIDATION_READY] solc-typed-ast: typed compiler declarations');

const ast = output.sources[file].ast;
const functions = Array.from(findAll('FunctionDefinition', ast)).filter(n => n.name === 'set');
assert.equal(functions.length, 2);
const dereference = astDereferencer(output);
for (const fn of functions) assert.equal(dereference('FunctionDefinition', fn.id).id, fn.id);
const signatures = output.contracts[file].Fixture.abi.filter(x => x.type === 'function' && x.name === 'set')
  .map(x => x.name + '(' + x.inputs.map(p => p.type).join(',') + ')').sort();
assert.deepEqual(signatures, ['set(bool)', 'set(uint256)']);
console.log('[VALIDATION_READY] solidity-ast: unique declarations and ABI signatures');

const original = new UpgradeableContract(file + ':Fixture', input, output, {kind:'transparent'}, version);
const upgraded = new UpgradeableContract(file + ':FixtureV2', input, output, {kind:'transparent'}, version);
const report = original.getStorageUpgradeReport(upgraded);
assert.equal(report.ok, true, report.explain(false));
console.log('[VALIDATION_READY] upgrades-core: append-only storage compatibility');

const temp = mkdtempSync(join(tmpdir(), 'lotus-validation-'));
try {
  const annotated = join(temp, 'Counter.sol');
  const instrumented = join(temp, 'Counter.instrumented.sol');
  writeFileSync(annotated, header + [
    'contract Counter {',
    '    /// #if_succeeds {:msg "addition"} y == x + 1;',
    '    function inc(uint256 x) public pure returns (uint256 y) { return x + 1; }',
    '}',
  ].join('\n'));
  const scribble = join(__dirname, 'node_modules', '.bin', 'scribble');
  execFileSync(scribble, [annotated, '--compiler-version', version, '--compiler-kind', 'wasm',
    '--output-mode', 'flat', '--output', instrumented], { cwd: temp, timeout: 180000, stdio:'inherit' });
  const content = readFileSync(instrumented, 'utf8');
  assert.match(content, /assert\s*\(/);
  compile(content);
  console.log('[VALIDATION_READY] eth-scribble: annotated fixture instrumented and compiled');
} finally {
  rmSync(temp, {recursive:true,force:true});
}
console.log('[VALIDATION_COMPLETE] four libraries exercised');
