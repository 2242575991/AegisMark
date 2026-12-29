"""Shared escaped, self-contained report chrome (no external assets or network)."""

from __future__ import annotations

import base64
import hashlib
import html
import json
from typing import Any

_STYLE = """
:root{color-scheme:light;--ink:#172d3d;--muted:#516878;--line:#d4e1e8}
*{box-sizing:border-box}body{margin:0;background:#eef3f6;color:var(--ink);
font:15px/1.6 system-ui,sans-serif}header{background:#142e42;color:white;padding:28px}
main{max-width:1500px;margin:auto;padding:24px}h1{margin:0}h2{font-size:19px}
.scope{background:#fff5d9;border:1px solid #d4b967;padding:16px;border-radius:8px}
.toolbar{display:flex;gap:14px;flex-wrap:wrap;align-items:center;margin:20px 0}
input,select,button{font:inherit;padding:8px;border:1px solid #a9bfcc;border-radius:6px}
input{min-width:240px}button,.node{cursor:pointer}.canvas{overflow:auto;background:white;
border:1px solid var(--line);border-radius:10px}svg{display:block;max-width:none}
.node rect{fill:#e5f2fa;stroke:#3c7695;stroke-width:1.5}
.node:focus rect,.node:hover rect{stroke:#14394e;stroke-width:3}
.node text{fill:#172d3d;font:13px system-ui,sans-serif}
.node .kind{font-size:11px;fill:#516878}.edge{fill:none;stroke:#7e96a5;stroke-width:1.5}
.edge-label{font:10px system-ui,sans-serif;fill:#516878}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
.card,.detail,details{background:white;border:1px solid var(--line);border-radius:8px;
padding:16px;margin:12px 0;overflow-wrap:anywhere}.card button{text-align:left;
width:100%;background:#f1f7fb;color:var(--ink)}pre{white-space:pre-wrap;overflow-wrap:anywhere;
font:13px/1.5 ui-monospace,Consolas,monospace}a{color:#175d7e}
[hidden]{display:none!important}.muted{color:var(--muted)}
"""

_SCRIPT = """
(() => {
  'use strict';
  const search = document.getElementById('search');
  const kind = document.getElementById('kind');
  const items = Array.from(document.querySelectorAll('[data-item]'));
  const details = Array.from(document.querySelectorAll('.detail'));
  function show(id) {
    details.forEach(card => { card.hidden = card.id !== 'detail-' + id; });
    const card = document.getElementById('detail-' + id);
    if (card) { card.focus(); }
  }
  document.querySelectorAll('[data-node]').forEach(el => {
    el.addEventListener('click', () => show(el.dataset.node));
    el.addEventListener('keydown', event => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault(); show(el.dataset.node);
      }
    });
  });
  function filter() {
    const needle = search.value.toLocaleLowerCase();
    let count = 0;
    const visible = new Set();
    items.forEach(el => {
      const pass = (!kind.value || el.dataset.kind === kind.value)
        && el.dataset.search.toLocaleLowerCase().includes(needle);
      el.hidden = !pass;
      if (el.namespaceURI === 'http://www.w3.org/2000/svg')
        el.style.display = pass ? '' : 'none';
      if (pass) { count++; visible.add(el.dataset.item); }
    });
    document.querySelectorAll('[data-source]').forEach(el => {
      const both = visible.has(el.dataset.source) && visible.has(el.dataset.target);
      el.style.display = both
        ? '' : 'none';
    });
    details.forEach(card => {
      if (!visible.has(card.id.slice(7))) card.hidden = true;
    });
    document.getElementById('count').textContent = count + ' shown / ' + items.length;
  }
  search.addEventListener('input', filter);
  kind.addEventListener('change', filter);
  filter();
})();
"""


def _json(value: Any) -> str:
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False
    )


def _escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _toolbar(kinds: list[str]) -> str:
    return (
        '<div class="toolbar"><label>Search <input id="search" type="search" '
        'placeholder="Filter labels and details"></label><label>Kind / role '
        '<select id="kind"><option value="">All</option>'
        + "".join(
            f'<option value="{_escape(k)}">{_escape(k)}</option>'
            for k in sorted(set(kinds))
        )
        + '</select></label><output id="count" aria-live="polite"></output></div>'
    )


def _detail(identity: str, label: str, value: Any) -> str:
    return (
        f'<article class="detail" id="detail-{_escape(identity)}" tabindex="-1" hidden>'
        f"<h2>{_escape(label)}</h2><pre>{_escape(_json(value))}</pre></article>"
    )


def _document(title: str, scope: str, body: str, raw: Any) -> str:
    script_hash = base64.b64encode(
        hashlib.sha256(_SCRIPT.encode("utf-8")).digest()
    ).decode("ascii")
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        f"script-src 'sha256-{script_hash}'; style-src 'unsafe-inline'; "
        "base-uri 'none'; form-action 'none'\">"
        f"<title>{_escape(title)}</title><style>{_STYLE}</style></head><body>"
        f"<header><h1>{_escape(title)}</h1>"
        "<p>Self-contained offline explorer · AegisMark</p></header>"
        '<main><aside class="scope"><strong>Evidence scope</strong>'
        f"<br>{_escape(scope)}</aside>"
        + body
        + '<details><summary>Raw JSON inspector</summary><pre id="raw-json">'
        + _escape(_json(raw))
        + f"</pre></details></main><script>{_SCRIPT}</script></body></html>\n"
    )
