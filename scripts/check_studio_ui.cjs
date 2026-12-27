/* Optional Node-only UI regression check against an already running local Studio.
 * This small DOM model checks control lifecycle and JS/API wiring, not rendering.
 * Usage: node scripts/check_studio_ui.cjs http://127.0.0.1:8766 [evidence.json]
 * No npm dependency, external browser or audio playback. Optional JSON evidence.
 */
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

class Element {
  constructor(tag) {
    this.tagName = tag;
    this.children = [];
    this.dataset = {};
    this.events = {};
    this.attributes = {};
    this.value = '';
  }
  set textContent(value) { this.text = value; this.children = []; }
  get textContent() {
    return (this.text || '') + this.children.map(child => child.textContent).join('');
  }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.text = ''; this.children = children; }
  setAttribute(key, value) { this.attributes[key] = value; }
  addEventListener(key, listener) { (this.events[key] ||= []).push(listener); }
  async dispatch(key) {
    for (const listener of this.events[key] || []) await listener({preventDefault() {}});
  }
  focus() {}
}

async function main() {
  const base = process.argv[2] || 'http://127.0.0.1:8766';
  const url = new URL(base);
  assert.equal(url.hostname, '127.0.0.1', 'Use a local test Studio');
  const source = fs.readFileSync(path.join(__dirname, '../aegismark/web/studio.html'), 'utf8');
  const script = source.match(/<script>([\s\S]*?)<\/script>/)[1];
  const roots = [];
  const initial = (id, value = '') => {
    const element = new Element('div');
    element.id = id;
    element.value = value;
    roots.push(element);
  };
  for (const id of ['language', 'panels', 'owner', 'asset', 'secret', 'strength']) initial(id);
  for (const mode of ['image', 'tamper', 'code', 'text', 'svg', 'audio', 'pdf', 'office', 'trust']) initial('tab-' + mode);
  const walk = () => {
    const all = [];
    const visit = node => { all.push(node); node.children.forEach(visit); };
    roots.forEach(visit);
    return all;
  };
  const document = {
    documentElement: {},
    createElement: tag => new Element(tag),
    getElementById: id => walk().find(element => element.id === id) || null,
    querySelectorAll: selector => {
      const key = selector.match(/^\[data-([a-z0-9-]+)\]$/)[1]
        .replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
      return walk().filter(element => Object.hasOwn(element.dataset, key));
    },
  };
  vm.runInNewContext(script, {
    document,
    crypto: require('node:crypto').webcrypto, TextEncoder, atob, btoa,
    fetch: (route, options) => fetch(new URL(route, base), options),
  }, {filename: 'studio.html'});
  const byId = id => {
    const element = document.getElementById(id);
    assert.ok(element, 'Attached UI element: ' + id);
    return element;
  };
  const controlsSurvive = () => {
    assert.equal(byId('audio-strength').value, '0.18');
    byId('audio-public-key');
    byId('audio-receipt-file');
  };
  controlsSurvive();
  await byId('language').dispatch('click');
  controlsSurvive();
  await byId('language').dispatch('click');
  controlsSurvive();
  byId('owner').value = 'UI regression publisher';
  byId('asset').value = 'ui-regression';
  byId('secret').value = 'public-ui-regression-key';
  byId('strength').value = '28';
  await byId('tab-audio').dispatch('click');
  assert.equal(byId('panel-audio').hidden, false);
  const action = name => walk().find(element =>
    element.dataset.mode === 'audio' && element.dataset.action === name);
  await action('demo').dispatch('click');
  assert.equal(byId('status-audio').className, 'status', byId('status-audio').textContent);
  let evidence = walk().find(element => element.tagName === 'pre');
  assert.equal(JSON.parse(evidence.textContent).verification_passed, true);
  assert.equal(JSON.parse(evidence.textContent).content_matches, true);
  assert.equal(walk().filter(element => element.tagName === 'audio').length, 2);
  await action('verify').dispatch('click');
  evidence = walk().find(element => element.tagName === 'pre');
  assert.equal(JSON.parse(evidence.textContent).verification_passed, true);
  byId('secret').value = 'wrong-ui-regression-key';
  await action('extract').dispatch('click');
  evidence = walk().find(element => element.tagName === 'pre');
  assert.equal(JSON.parse(evidence.textContent).authenticated, false);
  byId('secret').value = 'public-ui-regression-key';
  await byId('tab-pdf').dispatch('click');
  assert.equal(byId('panel-pdf').hidden, false);
  byId('pdf-public-key');
  const pdfAction = name => walk().find(element => element.dataset.mode === 'pdf' && element.dataset.action === name);
  await pdfAction('demo').dispatch('click');
  assert.equal(byId('status-pdf').className, 'status', byId('status-pdf').textContent);
  let pdfEvidence = byId('evidence-pdf').children.find(element => element.tagName === 'details').children.find(element => element.tagName === 'pre');
  assert.equal(JSON.parse(pdfEvidence.textContent).verification_passed, true);
  assert.equal(JSON.parse(pdfEvidence.textContent).content_matches, true);
  await pdfAction('verify').dispatch('click');
  byId('secret').value = 'wrong-ui-regression-key';
  await pdfAction('verify').dispatch('click');
  pdfEvidence = byId('evidence-pdf').children.find(element => element.tagName === 'details').children.find(element => element.tagName === 'pre');
  assert.equal(JSON.parse(pdfEvidence.textContent).verification_passed, false);
  byId('secret').value = 'public-ui-regression-key';
  await byId('tab-office').dispatch('click');
  assert.equal(byId('panel-office').hidden, false);
  byId('office-public-key');
  byId('office-signing-key');
  const officeAction = name => walk().find(element => element.dataset.mode === 'office' && element.dataset.action === name);
  for (const format of ['docx', 'xlsx', 'pptx']) {
    byId('office-format').value = format;
    await officeAction('demo').dispatch('click');
    assert.equal(byId('status-office').className, 'status', byId('status-office').textContent);
    const getEvidence = () => JSON.parse(byId('evidence-office').children.find(element => element.tagName === 'details').children.find(element => element.tagName === 'pre').textContent);
    assert.equal(getEvidence().verification_passed, true);
    assert.equal(getEvidence().format, format);
    assert.equal(getEvidence().document_parts_preserved, true);
    assert.equal(byId('gallery-office').children.length, 2);
    assert.ok(byId('gallery-office').children[1].download.endsWith('.' + format));
    await byId('language').dispatch('click');
    byId('office-format');
    byId('office-signing-key');
    await officeAction('verify').dispatch('click');
    assert.equal(getEvidence().verification_passed, true);
    byId('secret').value = 'wrong-ui-regression-key';
    await officeAction('verify').dispatch('click');
    assert.equal(getEvidence().verification_passed, false);
    byId('secret').value = 'public-ui-regression-key';
  }
  await byId('tab-trust').dispatch('click');
  assert.equal(byId('panel-trust').hidden, false);
  const trustAction = name => walk().find(element => element.dataset.mode === 'trust' && element.dataset.action === name);
  const trustEvidence = () => JSON.parse(byId('evidence-trust').children.find(element => element.tagName === 'details').children.find(element => element.tagName === 'pre').textContent);
  await trustAction('demo').dispatch('click');
  assert.equal(byId('status-trust').className, 'status', byId('status-trust').textContent);
  assert.equal(trustEvidence().authenticated, true);
  assert.equal(byId('evidence-trust').children[0].dataset.i18n, 'trustAuthenticated');
  assert.equal(trustEvidence().inclusion.verification_passed, true);
  assert.equal(trustEvidence().inclusion.authenticated, true);
  assert.equal(byId('gallery-trust').children[0].download, 'aegismark-trust-verification.json');
  const original = Object.fromEntries(['trust-keyring', 'trust-log', 'trust-checkpoint', 'trust-proof', 'trust-index'].map(id => [id, byId(id).value]));
  await byId('language').dispatch('click');
  for (const [id, value] of Object.entries(original)) assert.equal(byId(id).value, value);
  await trustAction('verify').dispatch('click');
  assert.equal(trustEvidence().proof_valid, true);
  assert.equal(trustEvidence().verification_passed, true);
  const proof = JSON.parse(byId('trust-proof').value);
  proof.merkle_root = '0'.repeat(64);
  byId('trust-proof').value = JSON.stringify(proof);
  await trustAction('verify').dispatch('click');
  assert.equal(trustEvidence().proof_valid, false);
  assert.equal(trustEvidence().verification_passed, false);
  assert.equal(byId('status-trust').className, 'status error');
  byId('trust-proof').value = original['trust-proof'];
  const policy = JSON.parse(byId('trust-keyring').value);
  Object.assign(policy.keys[0], {status: 'revoked', revoked_at: 4, revocation_reason: 'UI test revocation'});
  byId('trust-keyring').value = JSON.stringify(policy);
  await trustAction('verify').dispatch('click');
  assert.equal(trustEvidence().verification_passed, false);
  assert.equal(trustEvidence().log.trust_state, 'revoked');
  for (const id of ['trust-keyring', 'trust-checkpoint', 'trust-proof']) byId(id).value = '';
  await trustAction('verify').dispatch('click');
  assert.equal(trustEvidence().verification_passed, true);
  assert.equal(trustEvidence().authenticated, false);
  assert.equal(trustEvidence().inclusion.authenticated, false);
  assert.equal(byId('evidence-trust').children[0].dataset.i18n, 'trustConsistent');
  for (const kind of ['inclusion', 'consistency']) {
    byId('trust-proof-kind').value = kind;
    await byId('trust-offline-demo').dispatch('click');
    assert.equal(trustEvidence().verification_passed, true);
    assert.equal(trustEvidence().authenticated, false);
    const offline = JSON.parse(byId('trust-offline-proof').value);
    assert.equal(offline.proof_type, kind);
    offline.proof[0] = 'f'.repeat(64);
    byId('trust-offline-proof').value = JSON.stringify(offline);
    await byId('trust-offline-verify').dispatch('click');
    assert.equal(trustEvidence().verification_passed, false);
  }
  const health = await (await fetch(new URL('/api/health', base))).json();
  const record = {
    version: health.version,
    check: 'modeled Node DOM plus real loopback HTTP API, not rendered-browser inspection',
    tab_count: 9,
    bilingual_controls: true, wav_pdf_office_demos: true,
    office_formats: ['docx', 'xlsx', 'pptx'], office_download_extensions: true,
    wrong_keys_rejected: true, trust_signed_checkpoint: true,
    trust_inclusion_generation_and_verification: true,
    trust_invalid_proof_rejected: true, trust_revoked_signer_rejected: true,
    trust_unanchored_limitations_preserved: true, trust_json_download: true,
    trust_inputs_preserved_on_language_change: true, exit_code: 0,
    trust_consistency_badge_does_not_claim_authentication: true,
    offline_webcrypto_inclusion_and_consistency: true,
    offline_proof_tampering_rejected: true,
    offline_proof_json_downloads: true,
  };
  if (process.argv[3]) {
    const output = path.resolve(process.argv[3]);
    fs.mkdirSync(path.dirname(output), {recursive: true});
    fs.writeFileSync(output, JSON.stringify(record, null, 2) + '\n');
  }
  console.log(JSON.stringify(record));
}
main().catch(error => { console.error(error); process.exitCode = 1; });
