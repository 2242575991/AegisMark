/* Cross-language proof vectors against the exact shipped offline browser code.
 * Reads a JSON vector list on stdin; no DOM, server, npm packages or network.
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {webcrypto} = require('node:crypto');
const assert = require('node:assert/strict');

async function main() {
  const source = fs.readFileSync(path.join(__dirname, '../aegismark/web/studio.html'), 'utf8');
  const script = source.slice(source.indexOf('// RFC 6962 proof inspection'), source.lastIndexOf('applyLanguage();'));
  const context = vm.createContext({crypto: webcrypto, TextEncoder, atob, btoa,
    fetch() { throw Error('Offline verifier attempted a network request'); }});
  vm.runInContext(script, context, {filename: 'studio.html:offline-proofs'});
  for (const invalid of ['{"a":1,"a":2}', '{"a":{"x":0,"x":1}}', '{"x":NaN}', '{"x":1e999}', '[] trailing']) {
    assert.throws(() => context.proofJSON(invalid));
  }
  const vectors = JSON.parse(fs.readFileSync(0, 'utf8'));
  const results = [];
  for (const vector of vectors) {
    const proof = context.proofJSON(JSON.stringify(vector.proof));
    const result = await context.inspectMerkleProof(proof, vector.kind,
      vector.checkpoint || null, vector.keyring || null, vector.public_key || '');
    assert.equal(result.verification_passed, vector.valid, vector.name + ': ' + result.reason);
    assert.equal(result.authenticated, vector.authenticated || false, vector.name);
    results.push({name: vector.name, ...result});
  }
  for (const kind of ['inclusion', 'consistency']) {
    const sample = await context.proofDemo(kind);
    assert.equal((await context.inspectMerkleProof(sample, kind)).verification_passed, true);
  }
  process.stdout.write(JSON.stringify({vectors: results.length, offline: true, results}) + '\n');
}
main().catch(error => { process.stderr.write(error.stack + '\n'); process.exitCode = 1; });
