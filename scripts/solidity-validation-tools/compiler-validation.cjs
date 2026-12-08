'use strict';
// Developer-owned compiler-output validation; no deployment, network targets or model-generated inputs.
const { ASTReader, FunctionDefinition } = require('solc-typed-ast');
const { findAll, astDereferencer } = require('solidity-ast/utils');
const { UpgradeableContract } = require('@openzeppelin/upgrades-core');

function inspectCompilerOutput(output) {
  if (!output || !output.sources || !output.contracts ||
      (output.errors || []).some(error => error.severity === 'error')) {
    throw new Error('Successful standard Solidity compiler output required');
  }
  const units = new ASTReader().read(output);
  const typedFunctions = units.flatMap(unit => unit.getChildrenByType(FunctionDefinition));
  const dereference = astDereferencer(output);
  const declarations = [];
  for (const [sourceName, source] of Object.entries(output.sources)) {
    if (!source.ast) throw new Error('Missing source AST: ' + sourceName);
    for (const contract of findAll('ContractDefinition', source.ast)) {
      const artifact = output.contracts[sourceName]?.[contract.name];
      declarations.push({
        sourceName,
        name: contract.name,
        id: dereference('ContractDefinition', contract.id).id,
        functions: Object.keys(artifact?.evm?.methodIdentifiers || {}).sort()
      });
    }
  }
  return { typedFunctionCount: typedFunctions.length, declarations };
}

function validateUpgradeLayout(name, before, after) {
  const options = { kind: 'transparent' };
  const original = new UpgradeableContract(name, before.input, before.output, options, before.version);
  const updated = new UpgradeableContract(name, after.input, after.output, options, after.version);
  const layout = original.getStorageUpgradeReport(updated, options);
  const safety = updated.getErrorReport();
  return { layout: { ok: layout.ok, explanation: layout.explain(false) },
    safety: { ok: safety.ok, explanation: safety.explain(false) } };
}
module.exports = { inspectCompilerOutput, validateUpgradeLayout };
