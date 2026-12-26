/* Optional Node-only UI regression check against an already running local Studio.
 * This small DOM model checks control lifecycle and JS/API wiring, not rendering.
 * Usage: node scripts/check_studio_ui.cjs http://127.0.0.1:8766
 * No npm dependency, external browser, audio playback or persistent file writes.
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
  for (const mode of ['image', 'tamper', 'code', 'text', 'svg', 'audio', 'pdf', 'office']) initial('tab-' + mode);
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
  console.log('Studio DOM/API regression passed: bilingual controls, WAV/PDF/Office demos, exact receipts, wrong keys and Office downloads.');
}
main().catch(error => { console.error(error); process.exitCode = 1; });
