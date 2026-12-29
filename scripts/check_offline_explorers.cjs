/* Execute the exact shipped explorer script in a small DOM, without npm/network.
 * Usage: node scripts/check_offline_explorers.cjs REPORT.html [...]
 * Checks filters, click/keyboard detail selection and the CSP script hash.
 */
'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function decode(value) {
  return value.replace(/&(#x[0-9a-f]+|#[0-9]+|quot|amp|lt|gt);/gi, (_, entity) => {
    if (entity.startsWith('#x')) return String.fromCodePoint(parseInt(entity.slice(2), 16));
    if (entity.startsWith('#')) return String.fromCodePoint(Number(entity.slice(1)));
    return {quot: '"', amp: '&', lt: '<', gt: '>'}[entity];
  });
}

function check(filename) {
  const source = fs.readFileSync(filename, 'utf8');
  const scripts = [...source.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.equal(scripts.length, 1);
  const script = scripts[0][1];
  const hash = crypto.createHash('sha256').update(script).digest('base64');
  assert.ok(source.includes("script-src 'sha256-" + hash + "'"));
  const elements = [...source.matchAll(/<([a-z]+)\b([^>]*)>/g)].map(match => {
    const attributes = Object.fromEntries(
      [...match[2].matchAll(/([\w-]+)="([^"]*)"/g)].map(a => [a[1], decode(a[2])])
    );
    const element = {
      attributes, dataset: {}, hidden: /\bhidden\b/.test(match[2]), value: '',
      style: {}, events: {}, textContent: '', focused: false,
      namespaceURI: match[1] === 'g' ? 'http://www.w3.org/2000/svg' : '',
      id: attributes.id || '',
      addEventListener(event, callback) { this.events[event] = callback; },
      focus() { this.focused = true; },
    };
    for (const [key, value] of Object.entries(attributes))
      if (key.startsWith('data-')) element.dataset[key.slice(5)] = value;
    return element;
  });
  const selectors = {
    '[data-item]': el => 'item' in el.dataset,
    '[data-node]': el => 'node' in el.dataset,
    '[data-source]': el => 'source' in el.dataset,
    '.detail': el => el.attributes.class === 'detail',
  };
  const document = {
    getElementById(id) { return elements.find(el => el.id === id); },
    querySelectorAll(selector) {
      assert.ok(selector in selectors, selector);
      return elements.filter(selectors[selector]);
    },
  };
  vm.runInNewContext(script, {
    document, Set,
    fetch() { throw Error('Offline explorer attempted a network request'); },
  }, {filename, timeout: 2000});
  const items = document.querySelectorAll('[data-item]');
  const search = document.getElementById('search');
  const kind = document.getElementById('kind');
  const count = document.getElementById('count');
  assert.equal(count.textContent, items.length + ' shown / ' + items.length);
  search.value = 'no-matching-evidence-3fdc198f';
  search.events.input();
  assert.equal(items.filter(el => !el.hidden).length, 0);
  assert.equal(count.textContent, '0 shown / ' + items.length);
  search.value = '';
  search.events.input();
  if (items.length) {
    const first = items[0];
    kind.value = first.dataset.kind;
    kind.events.change();
    assert.ok(items.every(el => el.hidden === (el.dataset.kind !== kind.value)));
    kind.value = '';
    kind.events.change();
    const clickable = document.querySelectorAll('[data-node]')
      .find(el => el.dataset.node === first.dataset.item);
    clickable.events.click();
    const selected = document.getElementById('detail-' + first.dataset.item);
    assert.equal(selected.hidden, false);
    assert.equal(selected.focused, true);
    selected.hidden = true;
    let prevented = false;
    clickable.events.keydown({key: 'Enter', preventDefault() { prevented = true; }});
    assert.ok(prevented && !selected.hidden);
    const other = document.querySelectorAll('.detail').filter(el => el !== selected);
    assert.ok(other.every(el => el.hidden));
    search.value = 'no-matching-evidence-3fdc198f';
    search.events.input();
    assert.ok(selected.hidden);
  }
  return {file: path.basename(filename), items: items.length, offline: true,
    filters: true, click_and_keyboard: true, csp_hash_matches: true};
}

assert.ok(process.argv.length > 2, 'provide at least one explorer HTML file');
process.stdout.write(JSON.stringify(process.argv.slice(2).map(check)) + '\n');
