"""Regression tests for v1.1.1 SOC Console upgrades (3-A.M. Action Graph, Retrohunt, mTLS badge, HTTP 409 UX)."""

from __future__ import annotations

import hashlib
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import subprocess
import threading
import urllib.error
import urllib.request

import pytest

from threatfusion.api.live_soc_console import (
    _connect,
    draft_live_hunter_rule,
    list_recommended_hunting_guides,
    persist_scored_flow,
    query_live_retrohunt,
    score_canonical_flow,
)
from threatfusion.models.drift_and_supply_chain import CANONICAL_14_FEATURES
from threatfusion.advisory.telemetry_shield import reset_burst_deduplicator
from threatfusion.operations.commercial_hardening import reset_login_rate_limiter

REPO_ROOT = Path(__file__).resolve().parents[3]
INDEX_HTML = REPO_ROOT / "frontend" / "index.html"
SOC_CSS = REPO_ROOT / "frontend" / "css" / "soc_unicorn.css"
SOC_JS = REPO_ROOT / "frontend" / "js" / "soc_dashboard.js"


def _canonical_features(
    *,
    dst_port: float = 80.0,
    proto: str = "tcp",
    sbytes: float = 19200.0,
) -> dict[str, float]:
    features: dict[str, float] = {name: 1.0 for name in CANONICAL_14_FEATURES}
    features.update(
        {
            "duration_ms": 3200.0,
            "fwd_packets": 180.0,
            "bwd_packets": 4.0,
            "fwd_bytes": sbytes,
            "bwd_bytes": 320.0,
            "packets_per_second": 57.5,
            "bytes_per_second": 6100.0,
            "fwd_packet_length_mean": sbytes / 180.0,
            "bwd_packet_length_mean": 80.0,
            "dst_port": dst_port,
            "protocol_tcp": 1.0 if proto == "tcp" else 0.0,
            "protocol_udp": 1.0 if proto == "udp" else 0.0,
            "protocol_icmp": 1.0 if proto == "icmp" else 0.0,
            "protocol_other": 0.0,
        }
    )
    return features


def _run_real_dom_node(script_body: str) -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node executable is required for frontend DOM harness tests"
    harness = (
        r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const indexPath = process.argv[1];
const jsPath = process.argv[2];

let pageerrors = 0;
const pageErrorMessages = [];
process.on('unhandledRejection', (reason) => {
  pageerrors += 1;
  pageErrorMessages.push('unhandledRejection: ' + String(reason && reason.stack ? reason.stack : reason));
});
process.on('uncaughtException', (err) => {
  pageerrors += 1;
  pageErrorMessages.push('uncaughtException: ' + String(err && err.stack ? err.stack : err));
});

function decodeHtmlEntities(str) {
  return String(str)
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#0*39;/g, "'")
    .replace(/&amp;/g, '&');
}

function escapeAttr(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function escapeText(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

const VOID_TAGS = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);

class VirtualText {
  constructor(text) {
    this.nodeType = 3;
    this._text = String(text == null ? '' : text);
    this.parentNode = null;
  }
  get textContent() { return this._text; }
  set textContent(val) {
    this._text = String(val == null ? '' : val);
    if (this.parentNode) this.parentNode._invalidateHtmlCache();
  }
  toHtml() { return escapeText(this._text); }
}

function parseAttributes(attrText, el) {
  const re = /([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let match;
  while ((match = re.exec(attrText)) !== null) {
    const name = match[1].toLowerCase();
    const rawVal = match[2] !== undefined ? match[2] : (match[3] !== undefined ? match[3] : (match[4] !== undefined ? match[4] : ''));
    el.setAttribute(name, decodeHtmlEntities(rawVal));
  }
}

function parseHtmlFragment(html, doc) {
  const input = String(html == null ? '' : html);
  const rootNodes = [];
  const stack = [];
  const pushNode = (node) => {
    const parent = stack.length ? stack[stack.length - 1] : null;
    if (parent) {
      node.parentNode = parent;
      parent.childNodes.push(node);
    } else {
      node.parentNode = null;
      rootNodes.push(node);
    }
  };
  let idx = 0;
  const len = input.length;
  while (idx < len) {
    const lt = input.indexOf('<', idx);
    if (lt === -1) {
      const tail = input.slice(idx);
      if (tail) pushNode(new VirtualText(decodeHtmlEntities(tail)));
      break;
    }
    if (lt > idx) pushNode(new VirtualText(decodeHtmlEntities(input.slice(idx, lt))));
    if (input.startsWith('<!--', lt)) {
      const endComment = input.indexOf('-->', lt + 4);
      idx = endComment === -1 ? len : endComment + 3;
      continue;
    }
    const gt = input.indexOf('>', lt + 1);
    if (gt === -1) {
      pushNode(new VirtualText(decodeHtmlEntities(input.slice(lt))));
      break;
    }
    const tagBody = input.slice(lt + 1, gt).trim();
    idx = gt + 1;
    if (!tagBody) continue;
    if (tagBody[0] === '/') {
      const closeName = tagBody.slice(1).trim().toLowerCase();
      for (let i = stack.length - 1; i >= 0; i -= 1) {
        if (stack[i].tagName.toLowerCase() === closeName) {
          stack.length = i;
          break;
        }
      }
      continue;
    }
    const selfClosing = tagBody.endsWith('/');
    const cleanBody = selfClosing ? tagBody.slice(0, -1).trim() : tagBody;
    const spaceIdx = cleanBody.search(/\s/);
    const tagName = (spaceIdx === -1 ? cleanBody : cleanBody.slice(0, spaceIdx)).toLowerCase();
    const attrText = spaceIdx === -1 ? '' : cleanBody.slice(spaceIdx + 1);
    if (!/^[a-z][a-z0-9:-]*$/i.test(tagName)) {
      pushNode(new VirtualText('<' + tagBody + '>'));
      continue;
    }
    const el = new VirtualElement(tagName, doc);
    if (attrText) parseAttributes(attrText, el);
    pushNode(el);
    if (tagName === 'script' || tagName === 'style') {
      const closeTag = '</' + tagName + '>';
      const closeIdx = input.toLowerCase().indexOf(closeTag, idx);
      if (closeIdx !== -1) {
        idx = closeIdx + closeTag.length;
      }
      continue;
    }
    if (!selfClosing && !VOID_TAGS.has(tagName)) stack.push(el);
  }
  return rootNodes;
}

function splitSelectorList(selector) {
  const out = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < selector.length; i += 1) {
    const ch = selector[i];
    if (quote) {
      cur += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; cur += ch; continue; }
    if (ch === ',') { if (cur.trim()) out.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function parseCompoundSelector(part) {
  const cond = { tag: null, id: null, classes: [], attrs: [] };
  let rest = part.trim();
  const tagMatch = rest.match(/^([a-zA-Z*][a-zA-Z0-9_-]*)/);
  if (tagMatch) {
    if (tagMatch[1] !== '*') cond.tag = tagMatch[1].toLowerCase();
    rest = rest.slice(tagMatch[0].length);
  }
  while (rest.length > 0) {
    if (rest[0] === '#') {
      const m = rest.match(/^#([A-Za-z0-9_:-]+)/);
      if (!m) break;
      cond.id = m[1];
      rest = rest.slice(m[0].length);
    } else if (rest[0] === '.') {
      const m = rest.match(/^\.([A-Za-z0-9_-]+)/);
      if (!m) break;
      cond.classes.push(m[1]);
      rest = rest.slice(m[0].length);
    } else if (rest[0] === '[') {
      const m = rest.match(/^\[([A-Za-z0-9_:-]+)(?:=(?:"([^"]*)"|'([^']*)'|([^\]]*)))?\]/);
      if (!m) break;
      const hasValue = m[2] !== undefined || m[3] !== undefined || m[4] !== undefined;
      const value = m[2] !== undefined ? m[2] : (m[3] !== undefined ? m[3] : m[4]);
      cond.attrs.push({ name: m[1].toLowerCase(), hasValue, value });
      rest = rest.slice(m[0].length);
    } else {
      break;
    }
  }
  return cond;
}

function matchesCompound(el, cond) {
  if (!el || el.nodeType !== 1) return false;
  if (cond.tag && el.tagName.toLowerCase() !== cond.tag) return false;
  if (cond.id && el.id !== cond.id) return false;
  for (const cls of cond.classes) if (!el.classList.contains(cls)) return false;
  for (const attr of cond.attrs) {
    if (!el.hasAttribute(attr.name)) return false;
    if (attr.hasValue && String(el.getAttribute(attr.name)) !== String(attr.value)) return false;
  }
  return true;
}

function matchesSingleSelector(el, selector) {
  const parts = selector.trim().split(/\s+/).filter(Boolean).map(parseCompoundSelector);
  if (!parts.length) return false;
  if (!matchesCompound(el, parts[parts.length - 1])) return false;
  let cur = el.parentNode;
  for (let i = parts.length - 2; i >= 0; i -= 1) {
    while (cur && !matchesCompound(cur, parts[i])) cur = cur.parentNode;
    if (!cur) return false;
    cur = cur.parentNode;
  }
  return true;
}

function matchesSelector(el, selector) {
  return splitSelectorList(String(selector || '')).some((opt) => matchesSingleSelector(el, opt));
}

class VirtualClassList {
  constructor(el) { this._el = el; }
  _list() {
    const raw = this._el._attrs.get('class') || '';
    return raw.trim() ? raw.trim().split(/\s+/) : [];
  }
  _save(items) {
    if (!items.length) this._el._attrs.delete('class');
    else this._el._attrs.set('class', items.join(' '));
    this._el._invalidateHtmlCache();
  }
  contains(t) { return this._list().includes(String(t)); }
  add(...tokens) {
    const items = this._list();
    for (const token of tokens) {
      const t = String(token);
      if (t && !items.includes(t)) items.push(t);
    }
    this._save(items);
  }
  remove(...tokens) {
    const removeSet = new Set(tokens.map(String));
    this._save(this._list().filter((item) => !removeSet.has(item)));
  }
  toggle(token, force) {
    const t = String(token);
    const has = this.contains(t);
    const shouldAdd = force === undefined ? !has : Boolean(force);
    if (shouldAdd && !has) this.add(t);
    else if (!shouldAdd && has) this.remove(t);
    return shouldAdd;
  }
}

class VirtualElement {
  constructor(tagName, ownerDocument) {
    this.nodeType = 1;
    this.tagName = String(tagName || 'div').toUpperCase();
    this.ownerDocument = ownerDocument || null;
    this._attrs = new Map();
    this.childNodes = [];
    this.parentNode = null;
    this.style = {};
    this._listeners = new Map();
    this._cachedInnerHtml = null;
    this._value = '';
    this._disabled = false;
    this._tabIndex = undefined;
    this.classList = new VirtualClassList(this);
    const self = this;
    this.dataset = new Proxy({}, {
      get(_t, prop) {
        if (typeof prop !== 'string') return undefined;
        return self.getAttribute('data-' + prop.replace(/[A-Z]/g, (m) => '-' + m.toLowerCase())) ?? undefined;
      },
      set(_t, prop, value) {
        if (typeof prop !== 'string') return false;
        self.setAttribute('data-' + prop.replace(/[A-Z]/g, (m) => '-' + m.toLowerCase()), String(value));
        return true;
      },
      deleteProperty(_t, prop) {
        if (typeof prop !== 'string') return false;
        self.removeAttribute('data-' + prop.replace(/[A-Z]/g, (m) => '-' + m.toLowerCase()));
        return true;
      }
    });
  }
  _invalidateHtmlCache() {
    let cur = this;
    while (cur) { cur._cachedInnerHtml = null; cur = cur.parentNode; }
  }
  get children() { return this.childNodes.filter((n) => n.nodeType === 1); }
  get id() { return this._attrs.get('id') || ''; }
  set id(val) { this.setAttribute('id', String(val)); }
  get className() { return this._attrs.get('class') || ''; }
  set className(val) { this.setAttribute('class', String(val)); }
  get hidden() { return this._attrs.has('hidden'); }
  set hidden(val) {
    if (val) this._attrs.set('hidden', '');
    else this._attrs.delete('hidden');
    this._invalidateHtmlCache();
  }
  get disabled() { return this._disabled; }
  set disabled(val) {
    this._disabled = Boolean(val);
    if (this._disabled) this._attrs.set('disabled', '');
    else this._attrs.delete('disabled');
  }
  get value() {
    if (this.tagName === 'SELECT' && !this._value) {
      const opt = this.querySelector('option');
      if (opt) return opt.value || opt.textContent;
    }
    return this._value;
  }
  set value(val) { this._value = String(val == null ? '' : val); }
  getAttribute(name) {
    const key = String(name).toLowerCase();
    return this._attrs.has(key) ? this._attrs.get(key) : null;
  }
  hasAttribute(name) { return this._attrs.has(String(name).toLowerCase()); }
  setAttribute(name, value) {
    const key = String(name).toLowerCase();
    const val = String(value == null ? '' : value);
    this._attrs.set(key, val);
    if (key === 'id' && this.ownerDocument) this.ownerDocument._byId.set(val, this);
    else if (key === 'disabled') this._disabled = true;
    else if (key === 'value') this._value = val;
    this._invalidateHtmlCache();
  }
  removeAttribute(name) {
    const key = String(name).toLowerCase();
    this._attrs.delete(key);
    if (key === 'disabled') this._disabled = false;
    this._invalidateHtmlCache();
  }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(''); }
  set textContent(val) {
    this.childNodes = [];
    const str = String(val == null ? '' : val);
    if (str !== '') {
      const text = new VirtualText(str);
      text.parentNode = this;
      this.childNodes.push(text);
    }
    this._invalidateHtmlCache();
  }
  get innerText() { return this.textContent; }
  set innerText(val) { this.textContent = val; }
  get innerHTML() {
    if (this._cachedInnerHtml !== null) return this._cachedInnerHtml;
    return this.childNodes.map((c) => c.toHtml()).join('');
  }
  set innerHTML(html) {
    const raw = String(html == null ? '' : html);
    const parsed = parseHtmlFragment(raw, this.ownerDocument);
    this.childNodes = [];
    for (const node of parsed) { node.parentNode = this; this.childNodes.push(node); }
    this._invalidateHtmlCache();
    this._cachedInnerHtml = raw;
  }
  toHtml() {
    const tag = this.tagName.toLowerCase();
    const attrs = [];
    for (const [k, v] of this._attrs.entries()) {
      attrs.push(v === '' && (k === 'hidden' || k === 'disabled') ? k : k + '="' + escapeAttr(v) + '"');
    }
    const open = '<' + tag + (attrs.length ? ' ' + attrs.join(' ') : '') + '>';
    if (VOID_TAGS.has(tag)) return open;
    return open + this.innerHTML + '</' + tag + '>';
  }
  appendChild(node) {
    if (!node) return node;
    if (node.parentNode) node.parentNode.removeChild(node);
    node.parentNode = this;
    this.childNodes.push(node);
    this._invalidateHtmlCache();
    return node;
  }
  removeChild(node) {
    const idx = this.childNodes.indexOf(node);
    if (idx !== -1) { this.childNodes.splice(idx, 1); node.parentNode = null; this._invalidateHtmlCache(); }
    return node;
  }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  replaceChildren(...nodes) {
    this.childNodes = [];
    for (const node of nodes) this.appendChild(node);
    this._invalidateHtmlCache();
  }
  _collectDescendants(out) {
    for (const child of this.childNodes) {
      if (child.nodeType === 1) { out.push(child); child._collectDescendants(out); }
    }
  }
  querySelectorAll(selector) {
    const nodes = [];
    this._collectDescendants(nodes);
    return nodes.filter((node) => matchesSelector(node, selector));
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  closest(selector) {
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (matchesSelector(cur, selector)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  addEventListener(type, fn) {
    if (typeof fn !== 'function') return;
    const k = String(type);
    if (!this._listeners.has(k)) this._listeners.set(k, []);
    this._listeners.get(k).push(fn);
  }
  dispatchEvent(event) {
    const evt = event || { type: '' };
    if (!evt.target) evt.target = this;
    let cur = this;
    while (cur && !evt._stopped) {
      evt.currentTarget = cur;
      const listeners = cur._listeners ? cur._listeners.get(String(evt.type)) : null;
      if (listeners) for (const fn of listeners.slice()) fn.call(cur, evt);
      if (evt.bubbles === false) break;
      cur = cur.parentNode;
    }
    return !evt.defaultPrevented;
  }
  click() { this.dispatchEvent(new MockEvent('click', { bubbles: true, cancelable: true })); }
  select() {}
  scrollIntoView() {}
}

class MockEvent {
  constructor(type, init) {
    const opts = init || {};
    this.type = String(type);
    this.key = opts.key || '';
    this.bubbles = opts.bubbles !== undefined ? Boolean(opts.bubbles) : false;
    this.cancelable = opts.cancelable !== undefined ? Boolean(opts.cancelable) : true;
    this.defaultPrevented = false;
    this._stopped = false;
    this.target = opts.target || null;
  }
  preventDefault() { if (this.cancelable) this.defaultPrevented = true; }
  stopPropagation() { this._stopped = true; }
}

class MockHeaders {
  constructor(init) {
    this._map = new Map();
    if (!init) return;
    if (init instanceof MockHeaders || (typeof init.forEach === 'function' && typeof init.get === 'function')) {
      init.forEach((v, k) => this.set(k, v));
    } else if (typeof init === 'object') {
      for (const k of Object.keys(init)) this.set(k, init[k]);
    }
  }
  set(name, value) { this._map.set(String(name).toLowerCase(), String(value)); }
  get(name) { const k = String(name).toLowerCase(); return this._map.has(k) ? this._map.get(k) : null; }
  has(name) { return this._map.has(String(name).toLowerCase()); }
  forEach(fn) { this._map.forEach(fn); }
}

class VirtualDocument {
  constructor(html) {
    this.readyState = 'loading';
    this._byId = new Map();
    this._listeners = new Map();
    this.documentElement = new VirtualElement('html', this);
    this.head = new VirtualElement('head', this);
    this.body = new VirtualElement('body', this);
    this.documentElement.appendChild(this.head);
    this.documentElement.appendChild(this.body);
    const bodyMatch = String(html).match(/<body[^>]*>([\s\S]*?)<\/body>/i);
    this.body.innerHTML = bodyMatch ? bodyMatch[1] : String(html);
  }
  createElement(tag) { return new VirtualElement(tag, this); }
  getElementById(id) {
    const key = String(id);
    if (this._byId.has(key)) return this._byId.get(key);
    return this.documentElement.querySelector('#' + key);
  }
  querySelector(selector) { return this.documentElement.querySelector(selector); }
  querySelectorAll(selector) { return this.documentElement.querySelectorAll(selector); }
  addEventListener(type, fn) {
    const k = String(type);
    if (!this._listeners.has(k)) this._listeners.set(k, []);
    this._listeners.get(k).push(fn);
  }
  dispatchEvent(event) {
    const list = this._listeners.get(String(event.type)) || [];
    for (const fn of list.slice()) fn.call(this, event);
    return !event.defaultPrevented;
  }
  execCommand() { return false; }
}

function makeJsonResponse(status, payload) {
  const bodyText = typeof payload === 'string' ? payload : JSON.stringify(payload || {});
  return {
    status: Number(status),
    ok: Number(status) >= 200 && Number(status) < 300,
    text: async () => bodyText,
    json: async () => (typeof payload === 'string' ? JSON.parse(payload) : (payload || {}))
  };
}

function buildRealConsoleSandbox(fetchHandler) {
  const html = fs.readFileSync(indexPath, 'utf8');
  const doc = new VirtualDocument(html);
  const meta = doc.createElement('meta');
  meta.setAttribute('name', 'threatfusion-csrf-token');
  meta.setAttribute('content', 'csrf-v111-token');
  doc.head.appendChild(meta);
  const fetchCalls = [];
  let timerSeq = 1;
  const sandbox = {
    console,
    Date, Math, JSON, Number, String, Boolean, Array, Object, Set, Map, RegExp, Error, Promise, URL,
    encodeURIComponent, decodeURIComponent, isNaN, isFinite, parseInt, parseFloat,
    setTimeout: () => { timerSeq += 1; return timerSeq; },
    clearTimeout: () => {},
    setInterval: () => { timerSeq += 1; return timerSeq; },
    clearInterval: () => {},
    Blob: class MockBlob { constructor(parts) { this.parts = parts; } },
    Headers: MockHeaders,
    Event: MockEvent,
    location: { hash: '', protocol: 'https:', host: '127.0.0.1:8767' },
    document: doc,
    navigator: {},
    fetch: async function (url, init) {
      const rec = {
        url: String(url),
        method: String((init && init.method) || 'GET').toUpperCase(),
        headers: init && init.headers ? new MockHeaders(init.headers) : new MockHeaders(),
        body: init && init.body !== undefined ? init.body : undefined
      };
      fetchCalls.push(rec);
      return fetchHandler(rec.url, init || {}, rec);
    }
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  const jsSource = fs.readFileSync(jsPath, 'utf8');
  vm.runInNewContext(jsSource, sandbox, { filename: jsPath });
  return { doc, api: sandbox.ThreatFusionDashboard, fetchCalls, sandbox };
}

async function flushMicrotasks(rounds = 14) {
  for (let i = 0; i < rounds; i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
}

(async () => {
"""
        + script_body
        + r"""
  if (pageerrors > 0) {
    throw new Error('Unhandled page errors: ' + pageErrorMessages.join(' | '));
  }
})().catch((err) => {
  console.error(err && err.stack ? err.stack : err);
  process.exit(1);
});
"""
    )
    completed = subprocess.run(
        [node_bin, "-e", harness, str(INDEX_HTML), str(SOC_JS)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr + "\n" + completed.stdout


def test_v1_1_1_html_and_css_structural_invariants() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    css = SOC_CSS.read_text(encoding="utf-8")

    assert "http://" not in html
    assert "https://" not in html
    for element_id in (
        "threeAmDecisionBar",
        "graphDecisionFlowId",
        "graphDecisionRf",
        "graphDecisionAeDriver",
        "graphDecisionMitre",
        "graphDecisionStatus",
        "btnGraphApprovePlaybook",
        "btnGraphDispatchN8n",
        "btnGraphIsolateAttacker",
        "btnGraphRollback",
        "hunterIntelSourcesBar",
        "hunterFeedSuricata",
        "hunterFeedChroma",
        "hunterFeedMisp",
        "liveRetrohuntCard",
        "retrohuntProtocol",
        "retrohuntDstPort",
        "retrohuntIpQuery",
        "retrohuntMinRf",
        "btnRunRetrohunt",
        "btnResetRetrohunt",
        "retrohuntResultsTable",
        "retrohuntResultsBody",
        "retrohuntStatusBadge",
        "hunterActiveGuideBadge",
        "btnVerifyHunterRule",
    ):
        assert f'id="{element_id}"' in html

    for node_key in (
        "ingest",
        "schema",
        "forest",
        "ae",
        "eve",
        "stitch",
        "misp",
        "chroma",
        "ground",
        "gemini",
        "verdict",
        "chain",
        "respond",
    ):
        assert f'data-graph-node="{node_key}"' in html

    assert '#actionStatusBanner[data-evidence-state="error"]' in css
    assert "#actionStatusBanner.is-error" in css
    assert '#graphDecisionStatus[data-evidence-state="error"]' in css


def test_v1_1_1_backend_retrohunt_filters_readonly_and_validation(tmp_path: Path) -> None:
    reset_burst_deduplicator()
    db_path = tmp_path / "live.sqlite3"
    f_web = _canonical_features(dst_port=80.0, proto="tcp", sbytes=24000.0)
    f_dos = _canonical_features(dst_port=53.0, proto="udp", sbytes=48000.0)
    f_benign = _canonical_features(dst_port=443.0, proto="tcp", sbytes=148.0)

    persist_scored_flow(
        db_path,
        f_web,
        score_canonical_flow(f_web, repo_root=REPO_ROOT),
        provenance={
            "src_entity_id": "172.29.0.10",
            "dst_entity_id": "172.29.0.20",
            "protocol": "tcp",
            "service_or_port": "80",
        },
        source_label="suricata_bridge",
        case_title="T1190 Public-Facing Exploit",
        technique_id="T1190",
    )
    persist_scored_flow(
        db_path,
        f_dos,
        {
            "decision": "Attack",
            "rf_attack_probability": 0.87,
            "reason": "frozen_random_forest_scored",
            "evidence_state": "verified",
            "model_sha256": "bd2853a6f9d7f65038cc8bd2da282a2221cb73bda1f1e4c1c714098e8bfcffa9",
        },
        provenance={
            "src_entity_id": "172.29.0.10",
            "dst_entity_id": "172.29.0.20",
            "protocol": "udp",
            "service_or_port": "53",
        },
        source_label="live_scenario_replay",
        case_title="T1498 Network DoS",
        technique_id="T1498",
    )
    persist_scored_flow(
        db_path,
        f_benign,
        {
            "decision": "Benign",
            "rf_attack_probability": 0.12,
            "reason": "frozen_random_forest_scored",
            "evidence_state": "verified",
            "model_sha256": "bd2853a6f9d7f65038cc8bd2da282a2221cb73bda1f1e4c1c714098e8bfcffa9",
        },
        provenance={
            "src_entity_id": "10.0.0.4",
            "dst_entity_id": "10.0.0.5",
            "protocol": "tcp",
            "service_or_port": "443",
        },
        source_label="recorded_unsw_nb15",
        case_title="Normal Enterprise HTTP",
    )

    digest_before = hashlib.sha256(db_path.read_bytes()).hexdigest()
    wal_path = db_path.with_name(f"{db_path.name}-wal")
    wal_before = wal_path.read_bytes() if wal_path.exists() else b""

    udp_only = query_live_retrohunt(db_path, protocol="udp")
    assert udp_only["http_status"] == 200
    assert udp_only["mode"] == "READ_ONLY_SQLITE_RETROHUNT"
    assert udp_only["deployment_mode"] == "REVIEW_ONLY_HUMAN_APPROVAL_REQUIRED"
    assert udp_only["production_fusion_enabled"] is False
    assert udp_only["total_flows_scanned"] == 3
    assert udp_only["bridge_flow_count"] == 1
    assert udp_only["matched_count"] == 1
    assert udp_only["flows"][0]["proto"] == "udp"
    assert udp_only["flows"][0]["dst_port"] == 53
    assert udp_only["intel_sources"]["chromadb_doc_count"] == 18
    assert udp_only["intel_sources"]["misp_privacy_guard"] == "RFC1918_HTTP_422_ACTIVE"

    port_80 = query_live_retrohunt(db_path, dst_port=80, ip_query="172.29.0", min_rf_prob=0.5)
    assert port_80["matched_count"] == 1
    assert port_80["flows"][0]["dst_port"] == 80
    assert port_80["flows"][0]["src_ip"] == "172.29.0.10"
    assert isinstance(port_80["flows"][0]["ae_loss"], float)

    high_rf = query_live_retrohunt(db_path, min_rf_prob=0.80)
    assert all(float(row["rf_attack_probability"]) >= 0.80 for row in high_rf["flows"])

    bad_proto = query_live_retrohunt(db_path, protocol="sctp")
    assert bad_proto["http_status"] == 400
    assert bad_proto["reason"] == "invalid_protocol_filter"

    bad_port = query_live_retrohunt(db_path, dst_port=70000)
    assert bad_port["http_status"] == 400
    assert bad_port["reason"] == "invalid_dst_port"

    bad_prob = query_live_retrohunt(db_path, min_rf_prob=1.5)
    assert bad_prob["http_status"] == 400
    assert bad_prob["reason"] == "invalid_min_rf_prob"

    assert hashlib.sha256(db_path.read_bytes()).hexdigest() == digest_before
    assert (wal_path.read_bytes() if wal_path.exists() else b"") == wal_before


def test_v1_1_1_http_retrohunt_route_and_production_auth_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from scripts.run_misp_and_callback_contract_server import MispAndCallbackContractHandler

    reset_login_rate_limiter()
    db_path = tmp_path / "live.sqlite3"
    features = _canonical_features(dst_port=80.0, proto="tcp")
    persist_scored_flow(
        db_path,
        features,
        {
            "decision": "Attack",
            "rf_attack_probability": 0.93,
            "reason": "frozen_random_forest_scored",
            "evidence_state": "verified",
            "model_sha256": "bd2853a6f9d7f65038cc8bd2da282a2221cb73bda1f1e4c1c714098e8bfcffa9",
        },
        provenance={
            "src_entity_id": "172.29.0.10",
            "dst_entity_id": "172.29.0.20",
            "protocol": "tcp",
            "service_or_port": "80",
        },
        source_label="suricata_bridge",
        case_title="T1190 Public-Facing Exploit",
        technique_id="T1190",
    )
    monkeypatch.setenv("THREATFUSION_LIVE_CONSOLE_DB", str(db_path))
    monkeypatch.setenv("THREATFUSION_ENV", "lab")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MispAndCallbackContractHandler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        with urllib.request.urlopen(
            f"{base}/api/v1/live/hunter/retrohunt?protocol=tcp&dst_port=80&min_rf_prob=0.8",
            timeout=3.0,
        ) as resp:
            assert resp.status == 200
            payload = json.loads(resp.read().decode("utf-8"))
        assert payload["matched_count"] == 1
        assert payload["flows"][0]["dst_port"] == 80

        with pytest.raises(urllib.error.HTTPError) as bad_req:
            urllib.request.urlopen(
                f"{base}/api/v1/live/hunter/retrohunt?dst_port=not_a_port",
                timeout=3.0,
            )
        assert bad_req.value.code == 400

        monkeypatch.setenv("THREATFUSION_ENV", "production")
        with pytest.raises(urllib.error.HTTPError) as unauth:
            urllib.request.urlopen(
                f"{base}/api/v1/live/hunter/retrohunt",
                timeout=3.0,
            )
        assert unauth.value.code == 401
    finally:
        srv.shutdown()
        srv.server_close()


def test_v1_1_1_per_guide_metrics_and_verify_rule_guide_id_preservation(tmp_path: Path) -> None:
    reset_burst_deduplicator()
    db_path = tmp_path / "live.sqlite3"
    t1046_features = _canonical_features(dst_port=445.0, proto="tcp", sbytes=9000.0)
    t1498_features = _canonical_features(dst_port=53.0, proto="udp", sbytes=35000.0)

    persist_scored_flow(
        db_path,
        t1046_features,
        {
            "decision": "Attack",
            "rf_attack_probability": 0.91,
            "reason": "frozen_random_forest_scored",
            "evidence_state": "verified",
            "model_sha256": "bd2853a6f9d7f65038cc8bd2da282a2221cb73bda1f1e4c1c714098e8bfcffa9",
        },
        provenance={
            "src_entity_id": "172.29.0.10",
            "dst_entity_id": "172.29.0.20",
            "protocol": "tcp",
            "service_or_port": "445",
        },
        case_title="T1046 Network Service Discovery",
        technique_id="T1046",
    )
    t1498_stored = persist_scored_flow(
        db_path,
        t1498_features,
        {
            "decision": "Attack",
            "rf_attack_probability": 0.84,
            "reason": "frozen_random_forest_scored",
            "evidence_state": "verified",
            "model_sha256": "bd2853a6f9d7f65038cc8bd2da282a2221cb73bda1f1e4c1c714098e8bfcffa9",
        },
        provenance={
            "src_entity_id": "172.29.0.10",
            "dst_entity_id": "172.29.0.20",
            "protocol": "udp",
            "service_or_port": "53",
        },
        case_title="T1498 Network DoS",
        technique_id="T1498",
    )
    with _connect(db_path) as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    digest_before = hashlib.sha256(db_path.read_bytes()).hexdigest()
    wal_path = db_path.with_name(f"{db_path.name}-wal")
    wal_before = wal_path.read_bytes() if wal_path.exists() else b""
    guides_payload = list_recommended_hunting_guides(db_path)
    assert guides_payload["deployment_mode"] == "REVIEW_ONLY_HUMAN_APPROVAL_REQUIRED"
    by_id = {g["guide_id"]: g for g in guides_payload["guides"]}
    assert by_id["hunt-t1046"]["max_rf_probability"] == pytest.approx(0.91, abs=1e-4)
    assert by_id["hunt-t1498"]["max_rf_probability"] == pytest.approx(0.84, abs=1e-4)
    assert by_id["hunt-t1046"]["guide_metric_label"] != by_id["hunt-t1498"]["guide_metric_label"]
    assert by_id["hunt-t1190"]["guide_metric_label"] == "0 matched"
    assert by_id["hunt-inv4"]["guide_metric_label"] == "0 matched"

    # Even when a T1498/UDP:53 flow_id is passed alongside guide_id="hunt-t1190",
    # the rule drafter must retain T1190 / tcp / port 80 across all 4 formats.
    drafted = draft_live_hunter_rule(
        db_path,
        flow_id=int(t1498_stored["flow_id"]),
        query="Hunt T1190 Public-Facing Exploit",
        guide_id="hunt-t1190",
    )
    assert drafted["deployment_mode"] == "REVIEW_ONLY_HUMAN_APPROVAL_REQUIRED"
    assert drafted["guide_id"] == "hunt-t1190"
    assert drafted["grounding"]["technique_id"] == "T1190"
    assert drafted["grounding"]["proto"] == "tcp"
    assert drafted["grounding"]["dst_port"] == 80
    assert "T1190" in drafted["suricata"]
    assert "alert tcp " in drafted["suricata"]
    assert "T1190" in drafted["sigma_yaml"]
    assert "T1190" in drafted["spl"]
    assert "T1190" in drafted["yara_l"]
    assert hashlib.sha256(db_path.read_bytes()).hexdigest() == digest_before
    assert (wal_path.read_bytes() if wal_path.exists() else b"") == wal_before


def test_v1_1_1_dom_action_graph_13_nodes_svg_and_3am_decision_bar() -> None:
    _run_real_dom_node(r"""
let approveCalls = 0;
let dispatchCalls = 0;
let isolateCalls = 0;
let rollbackCalls = 0;

let flow1State = {
  flow_id: 101,
  observed_at_utc: '2026-12-04T08:00:00+00:00',
  decision: 'Attack',
  rf_attack_probability: 0.942,
  ae_loss: 0.3125,
  ae_anomaly_flag: true,
  ae_top_features: [{ feature: 'fwd_bytes', squared_error: 2.125 }],
  ae_feature_errors: [{ feature: 'fwd_bytes', squared_error: 2.125 }],
  src_entity_id: '172.29.0.10',
  dst_entity_id: '172.29.0.20',
  service_or_port: '80',
  flow_protocol: 'tcp',
  source_label: 'recorded_unsw_nb15',
  case_title: 'T1190 Public-Facing Exploit',
  technique_id: 'T1190',
  model_sha256: 'bd2853a6f9d7f65038cc8bd2da282a2221cb73bda1f1e4c1c714098e8bfcffa9',
  chroma_rag_hits: [{
    technique_id: 'T1190',
    technique_name: 'Exploit Public-Facing Application',
    playbook_id: 'pb-web-exploit-contain-v1',
    cosine_similarity: 0.91,
    cve_ids: ['CVE-2021-44228']
  }],
  glass_box: {
    items: [
      { id: 'flow_contract_valid', status: 'valid', passed: true, detail: 'All 14 canonical features are finite.' },
      { id: 'rf_scored', status: 'scored', passed: true },
      { id: 'correlation_window_checked', status: 'not_recorded', passed: false },
      { id: 'misp_rfc1918_guard', status: 'refused', passed: true, private_ip_guard_triggered: true }
    ]
  },
  audit_chain_verified: false,
  entry_sha256: '',
  ledger_state: 'pending_approval',
  callback_recorded: false,
  callback_signature: '',
  containment_state: ''
};

const benignFlow = {
  flow_id: 102,
  observed_at_utc: '2026-12-04T08:01:00+00:00',
  decision: 'Benign',
  rf_attack_probability: 0.08,
  ae_loss: 0.011,
  ae_anomaly_flag: false,
  src_entity_id: '10.0.0.4',
  dst_entity_id: '10.0.0.5',
  service_or_port: '443',
  flow_protocol: 'tcp',
  source_label: 'recorded_unsw_nb15',
  case_title: 'Normal Web Traffic',
  glass_box: {
    items: [
      { id: 'flow_contract_valid', status: 'valid', passed: true },
      { id: 'rf_scored', status: 'scored', passed: true },
      { id: 'correlation_window_checked', status: 'excluded', passed: false },
      { id: 'misp_rfc1918_guard', status: 'refused', passed: true, private_ip_guard_triggered: true }
    ]
  }
};

const fullExecutedFlow = Object.assign({}, flow1State, {
  flow_id: 103,
  source_label: 'suricata_bridge',
  sensor_node: 'threatfusion_range_suricata',
  sensor_observation: { suricata_line: 'tcp 172.29.0.10:51234 -> 172.29.0.20:80, T1190 exploit probe' },
  correlation_window_checked: true,
  campaign_id: 'cmp_t1190_burst',
  analyst_verdict: 'true_positive',
  analyst_verdict_actor: 'lab_operator',
  analyst_rationale: 'Confirmed T1190 on 172.29.0.10 -> 172.29.0.20.',
  triage_state: 'escalated',
  audit_chain_verified: true,
  entry_sha256: 'a'.repeat(64),
  ledger_state: 'approved',
  callback_recorded: true,
  callback_signature: 'b'.repeat(64),
  execution_path: 'n8n_live_container',
  thehive_case_id: 'case_103',
  containment_state: 'applied',
  containment_rule: 'iptables -I INPUT 1 -s 172.29.0.10 -p tcp --dport 80 -j DROP',
  glass_box: {
    items: [
      { id: 'flow_contract_valid', status: 'valid', passed: true, detail: 'All 14 canonical features are finite.' },
      { id: 'rf_scored', status: 'scored', passed: true },
      { id: 'correlation_window_checked', status: 'checked', passed: true },
      { id: 'misp_rfc1918_guard', status: 'refused', passed: true, private_ip_guard_triggered: true }
    ]
  },
  advisory_trace: {
    model_used: 'local_air_gapped',
    completeness_badge: 'COMPLETE',
    ledger_verification: { status: 'VERIFIED', verified_indicators: ['172.29.0.10', 'T1190'], ungrounded_indicators: [] },
    components: [
      { component_id: 'grounded_narrative_copilot', actual_output: '[1] T1190 verified brief' }
    ]
  }
});

const { doc, api } = buildRealConsoleSandbox(async (url, init) => {
  if (url === '/api/rbac/session') {
    return makeJsonResponse(200, {
      authenticated: true,
      actor_id: 'lab_operator',
      role: 'soc_approver',
      display_name: 'Tier-3 SOC Approver',
      identity_verified: true,
      identity_label: 'verified_mtls_lab_operator',
      header_identity: 'Tier-3 SOC Approver · Tier-3 Approver | verified mTLS cert (/CN=lab_operator)',
      csrf_token: 'csrf-v111-token'
    });
  }
  if (url === '/api/v1/live/operator/stamp') {
    return makeJsonResponse(200, {
      operator_id: 'lab_operator',
      identity_verified: true,
      identity_label: 'verified_mtls_lab_operator',
      cert_sha256_prefix: 'deadbeef01234567',
      certificate_subject: '/CN=lab_operator'
    });
  }
  if (url === '/api/v1/live/campaigns') {
    return makeJsonResponse(200, {
      flow_count: 3,
      campaign_count: 2,
      incident_count: 0,
      bridge_flow_count: 1,
      playbook_hash_chain_status: 'verified',
      campaigns: [{
        campaign_id: 'cmp_main',
        member_count: 1,
        flows: [flow1State, benignFlow, fullExecutedFlow]
      }],
      incidents: []
    });
  }
  if (url.startsWith('/api/v1/live/advisory-trace')) {
    if (url.includes('flow_id=103')) {
      return makeJsonResponse(200, fullExecutedFlow.advisory_trace);
    }
    return makeJsonResponse(200, { components: [], completeness_badge: 'PENDING ADVISORY' });
  }
  if (url === '/api/v1/live/soar/approve') {
    approveCalls += 1;
    flow1State.audit_chain_verified = true;
    flow1State.entry_sha256 = 'c'.repeat(64);
    flow1State.ledger_state = 'approved';
    return makeJsonResponse(200, {
      soar_state: 'approved',
      reason: 'analyst_approved_local',
      entry_sha256: 'c'.repeat(64),
      identity_verified: true,
      operator_id: 'lab_operator',
      certificate_subject: '/CN=lab_operator'
    });
  }
  if (url === '/api/v1/live/soar/dispatch') {
    dispatchCalls += 1;
    flow1State.callback_recorded = true;
    flow1State.callback_signature = 'd'.repeat(64);
    flow1State.execution_path = 'n8n_live_container';
    flow1State.thehive_case_id = 'case_101';
    return makeJsonResponse(200, {
      callback_recorded: true,
      signature_sha256: 'd'.repeat(64),
      execution_path: 'n8n_live_container',
      thehive_case_id: 'case_101',
      mttr_seconds: 0.42
    });
  }
  if (url === '/api/soar/isolate') {
    isolateCalls += 1;
    flow1State.containment_state = 'applied';
    return makeJsonResponse(200, {
      reason: 'containment_applied',
      containment_state: 'applied',
      target: '172.29.0.10',
      rollback_unlocked: true
    });
  }
  if (url === '/api/soar/rollback') {
    rollbackCalls += 1;
    flow1State.containment_state = 'rolled_back';
    flow1State.ledger_state = 'rolled_back';
    return makeJsonResponse(200, {
      reason: 'containment_rolled_back',
      containment_state: 'rolled_back',
      target: '172.29.0.10'
    });
  }
  return makeJsonResponse(200, {});
});

await api.initApp();
await flushMicrotasks();

// 1. Flow #101 (unexecuted response/advisory/EVE): zero fake checkmarks on unexecuted nodes!
doc.getElementById('navTabGraph').click();
await flushMicrotasks();

const expectedKeys = ['ingest', 'schema', 'forest', 'ae', 'eve', 'stitch', 'misp', 'chroma', 'ground', 'gemini', 'verdict', 'chain', 'respond'];
for (const k of expectedKeys) {
  const btn = doc.querySelector('[data-graph-node="' + k + '"]');
  assert(btn, 'Missing graph node: ' + k);
}
for (const k of ['ingest', 'schema', 'forest', 'ae', 'misp', 'chroma']) {
  assert.strictEqual(doc.querySelector('[data-graph-node="' + k + '"]').getAttribute('data-evidence-state'), 'verified', k + ' should be verified');
}
for (const k of ['eve', 'stitch', 'ground', 'gemini', 'verdict', 'chain', 'respond']) {
  assert.strictEqual(doc.querySelector('[data-graph-node="' + k + '"]').getAttribute('data-evidence-state'), 'pending', k + ' must stay pending until executed');
}

// 3-A.M. Decision Bar displays RF verdict, top AE driver, and MITRE/CVE hit
assert(doc.getElementById('graphDecisionRf').textContent.includes('Attack'));
assert(doc.getElementById('graphDecisionAeDriver').textContent.includes('Forward Bytes'));
assert(doc.getElementById('graphDecisionMitre').textContent.includes('T1190'));
assert(doc.getElementById('graphDecisionMitre').textContent.includes('CVE-2021-44228'));

// Wire Tab 3 buttons end-to-end: Approve -> Dispatch -> Isolate -> Rollback
doc.getElementById('btnGraphApprovePlaybook').click();
await flushMicrotasks();
assert.strictEqual(approveCalls, 1);
assert.strictEqual(doc.getElementById('btnGraphDispatchN8n').disabled, false);

doc.getElementById('btnGraphDispatchN8n').click();
await flushMicrotasks();
assert.strictEqual(dispatchCalls, 1);
assert.strictEqual(doc.getElementById('btnGraphIsolateAttacker').disabled, false);

doc.getElementById('btnGraphIsolateAttacker').click();
await flushMicrotasks();
assert.strictEqual(isolateCalls, 1);
assert.strictEqual(doc.getElementById('btnGraphRollback').disabled, false);

doc.getElementById('btnGraphRollback').click();
await flushMicrotasks();
assert.strictEqual(rollbackCalls, 1);

// 2. Benign flow #102 keeps chroma + SVG mitre pending and all 4 SOAR buttons locked out
const rows = Array.from(doc.querySelectorAll('#incidentQueueList tr'));
const benignRow = rows.find((r) => r.dataset.id === 'live_flow:102');
assert(benignRow, 'Expected live_flow:102 row');
benignRow.click();
await flushMicrotasks();
doc.getElementById('navTabGraph').click();
await flushMicrotasks();
assert.strictEqual(doc.querySelector('[data-graph-node="chroma"]').getAttribute('data-evidence-state'), 'pending');
assert.strictEqual(doc.querySelector('[data-topology-node="mitre"]').getAttribute('data-evidence-state'), 'pending');
assert.strictEqual(doc.getElementById('btnGraphApprovePlaybook').disabled, true);
assert.strictEqual(doc.getElementById('btnGraphIsolateAttacker').disabled, true);

// 3. Fully executed flow #103 turns ALL 13 nodes + top SVG MITRE node green Verified
const executedRow = rows.find((r) => r.dataset.id === 'live_flow:103');
assert(executedRow, 'Expected live_flow:103 row');
executedRow.click();
await flushMicrotasks();
doc.getElementById('navTabGraph').click();
await flushMicrotasks();
for (const k of expectedKeys) {
  assert.strictEqual(
    doc.querySelector('[data-graph-node="' + k + '"]').getAttribute('data-evidence-state'),
    'verified',
    'Executed flow must verify node ' + k
  );
}
assert.strictEqual(doc.querySelector('[data-topology-node="mitre"]').getAttribute('data-evidence-state'), 'verified');
""")


def test_v1_1_1_dom_tab4_intel_bar_retrohunt_verify_rule_and_guide_metrics() -> None:
    _run_real_dom_node(r"""
const { doc, api, fetchCalls } = buildRealConsoleSandbox(async (url, init) => {
  if (url === '/api/rbac/session') {
    return makeJsonResponse(200, {
      authenticated: true,
      actor_id: 'lab_operator',
      role: 'soc_approver',
      display_name: 'Tier-3 SOC Approver',
      csrf_token: 'csrf-v111-token'
    });
  }
  if (url === '/api/v1/live/campaigns') {
    return makeJsonResponse(200, {
      flow_count: 2,
      campaign_count: 2,
      incident_count: 0,
      bridge_flow_count: 1,
      campaigns: [
        {
          campaign_id: 'cmp-t1498',
          member_count: 1,
          flows: [{
            flow_id: 1,
            decision: 'Attack',
            rf_attack_probability: 0.92,
            src_entity_id: '172.29.0.10',
            dst_entity_id: '172.29.0.20',
            service_or_port: '53',
            flow_protocol: 'udp',
            source_label: 'live_scenario_replay',
            case_title: 'T1498 Network DoS'
          }]
        },
        {
          campaign_id: 'cmp-t1190',
          member_count: 1,
          flows: [{
            flow_id: 7,
            decision: 'Attack',
            rf_attack_probability: 0.89,
            src_entity_id: '172.29.0.10',
            dst_entity_id: '172.29.0.20',
            service_or_port: '80',
            flow_protocol: 'tcp',
            source_label: 'suricata_bridge',
            case_title: 'T1190 Public-Facing Exploit'
          }]
        }
      ],
      incidents: []
    });
  }
  if (url === '/api/v1/live/hunter/guides') {
    return makeJsonResponse(200, {
      deployment_mode: 'REVIEW_ONLY_HUMAN_APPROVAL_REQUIRED',
      guides: [
        {
          guide_id: 'hunt-t1190',
          title: 'T1190 Public-Facing Exploit',
          adversary_profile: 'Web exploit operator',
          mitre_technique: 'T1190',
          hypothesis: 'H1 web exploit',
          active_match_pct: 50,
          results_found_count: 1,
          matching_flow_ids: [7],
          badges: ['Suricata', 'Sigma YAML', 'SPL', 'YARA-L'],
          max_rf_probability: 0.89,
          max_ae_mse: 0.241,
          guide_metric_label: 'Max RF 89.0% · Max AE MSE 0.2410'
        },
        {
          guide_id: 'hunt-inv4',
          title: 'INV-4 Baseline Verification',
          adversary_profile: 'Baseline',
          mitre_technique: 'INV-4',
          hypothesis: 'H1 baseline',
          active_match_pct: 0,
          results_found_count: 0,
          matching_flow_ids: [],
          badges: ['Suricata', 'Sigma YAML', 'SPL', 'YARA-L'],
          guide_metric_label: '0 matched'
        }
      ]
    });
  }
  if (url.startsWith('/api/v1/live/hunter/retrohunt')) {
    return makeJsonResponse(200, {
      schema_version: 'live_retrohunt_v1',
      mode: 'READ_ONLY_SQLITE_RETROHUNT',
      deployment_mode: 'REVIEW_ONLY_HUMAN_APPROVAL_REQUIRED',
      total_flows_scanned: 2,
      bridge_flow_count: 1,
      matched_count: 1,
      intel_sources: {
        suricata_bridge_flows: 1,
        stored_live_flows: 2,
        chromadb_doc_count: 18,
        misp_privacy_guard: 'RFC1918_HTTP_422_ACTIVE'
      },
      flows: [{
        flow_id: 7,
        observed_at_utc: '2026-12-04T08:05:00Z',
        src_ip: '172.29.0.10',
        dst_ip: '172.29.0.20',
        dst_port: 80,
        proto: 'tcp',
        rf_attack_probability: 0.89,
        ae_loss: 0.241,
        decision: 'Attack',
        source_label: 'suricata_bridge',
        case_title: '<img src=x onerror=alert(1)>'
      }]
    });
  }
  if (url === '/api/v1/live/hunter/draft-rule') {
    const body = JSON.parse(init.body || '{}');
    const isT1190 = body.guide_id === 'hunt-t1190';
    return makeJsonResponse(200, {
      deployment_mode: 'REVIEW_ONLY_HUMAN_APPROVAL_REQUIRED',
      guide_id: isT1190 ? 'hunt-t1190' : '',
      flow_id: isT1190 ? 7 : 1,
      rule_syntax_verified: true,
      synthetic_replay: { events_replayed: 1, rules_triggered: 1 },
      rules: {
        suricata: isT1190 ? 'alert tcp any any -> 172.29.0.20 80 (msg:"T1190"; sid:9001; rev:1;)' : 'alert udp any any -> 172.29.0.20 53 (msg:"T1498"; sid:9002; rev:1;)',
        sigma_yaml: isT1190 ? 'title: T1190\ndetection:\n  selection:\n    dst_port: 80\n  condition: selection' : 'title: T1498',
        spl: isT1190 ? 'index=threatfusion dst_port=80 | stats count by src_ip, dst_ip, dst_port | where count >= 1' : 'index=threatfusion dst_port=53',
        yara_l: isT1190 ? 'rule tf_t1190 { meta: mitre="T1190" events: $e.target.port=80 match: $ip over 5m outcome: $risk=80 condition: $e }' : 'rule tf_t1498 {}'
      }
    });
  }
  return makeJsonResponse(200, {});
});

await api.initApp();
await flushMicrotasks();

// Pin flow #1 (T1498/UDP:53) initially
assert.strictEqual(api.selectedLiveFlowId(), 1);

// Navigate to Tab 4
doc.getElementById('navTabHunter').click();
await flushMicrotasks();

// 1. Intel sources bar populated
assert(doc.getElementById('hunterFeedSuricata').textContent.includes('2 stored flows (1 bridge)'));
assert(doc.getElementById('hunterFeedChroma').textContent.includes('18 docs'));
assert(doc.getElementById('hunterFeedMisp').textContent.includes('RFC1918 HTTP 422 active'));

// 2. Per-guide metrics replace Outlier Z-Score
const guidesHtml = doc.getElementById('huntingGuidesBody').innerHTML;
assert(!guidesHtml.includes('Outlier Z-Score'), 'Must not render repeated Outlier Z-Score');
assert(guidesHtml.includes('Max RF 89.0%'), 'Must render per-guide RF/AE metric');
assert(guidesHtml.includes('0 matched'), 'Empty guide must render 0 matched');

// 3. Inspect T1190 guide, then click #btnVerifyHunterRule -> must preserve guide_id='hunt-t1190' across all 4 formats!
doc.querySelector('.btn-inspect-hunt[data-guide-id="hunt-t1190"]').click();
await flushMicrotasks();
doc.getElementById('btnVerifyHunterRule').click();
await flushMicrotasks();

const draftPosts = fetchCalls.filter((c) => c.url === '/api/v1/live/hunter/draft-rule');
assert.strictEqual(draftPosts.length, 2);
const verifyPayload = JSON.parse(draftPosts[1].body);
assert.strictEqual(verifyPayload.guide_id, 'hunt-t1190', 'VERIFY RULE must preserve active guide_id hunt-t1190');
assert.strictEqual(verifyPayload.flow_id, 7);
assert(doc.getElementById('hunterRuleSuricata').textContent.includes('T1190'));
assert(doc.getElementById('hunterRuleSigma').textContent.includes('dst_port: 80'));
assert(doc.getElementById('hunterRuleSpl').textContent.includes('dst_port=80'));
assert(doc.getElementById('hunterRuleYara').textContent.includes('T1190'));

// 4. Retrohunt filter query & click-to-inspect flow #7
doc.getElementById('retrohuntProtocol').value = 'tcp';
doc.getElementById('retrohuntDstPort').value = '80';
doc.getElementById('retrohuntIpQuery').value = '172.29.0.10';
doc.getElementById('retrohuntMinRf').value = '0.8';
doc.getElementById('btnRunRetrohunt').click();
await flushMicrotasks();

const retroCall = fetchCalls.filter((c) => c.url.startsWith('/api/v1/live/hunter/retrohunt')).slice(-1)[0];
assert(retroCall.url.includes('protocol=tcp'));
assert(retroCall.url.includes('dst_port=80'));
assert(retroCall.url.includes('ip=172.29.0.10'));
assert(retroCall.url.includes('min_rf_prob=0.8'));
assert(doc.getElementById('retrohuntResultsBody').innerHTML.includes('#7'));
assert(!doc.getElementById('retrohuntResultsBody').innerHTML.includes('<img'));

doc.querySelector('.btn-retrohunt-inspect[data-flow-id="7"]').click();
await flushMicrotasks();
assert.strictEqual(api.selectedLiveFlowId(), 7);
assert.strictEqual(doc.getElementById('socViewDetail').classList.contains('is-active'), true);
""")


def test_v1_1_1_dom_mtls_identity_badge_8767_vs_http_8766() -> None:
    _run_real_dom_node(r"""
let stampVerified = true;
let sessionActor = 'lab_operator';

const { doc, api } = buildRealConsoleSandbox(async (url) => {
  if (url === '/api/rbac/session') {
    return makeJsonResponse(200, {
      authenticated: true,
      actor_id: sessionActor,
      role: sessionActor === 'lab_operator' ? 'soc_approver' : 'tier1_triage',
      display_name: sessionActor === 'lab_operator' ? 'Tier-3 SOC Approver' : 'Tier-1 Triage Analyst',
      identity_verified: false,
      identity_label: sessionActor === 'lab_operator' ? 'session_authenticated' : 'no_soar_cert_triage_only',
      header_identity: sessionActor === 'lab_operator'
        ? 'Tier-3 SOC Approver · Tier-3 Approver | Session Auth (Tier-3 RBAC · Lab HTTP)'
        : 'Tier-1 Triage Analyst · Tier-1 Triage | No SOAR Cert (Triage Only)',
      csrf_token: 'csrf-v111-token'
    });
  }
  if (url === '/api/v1/live/operator/stamp') {
    return makeJsonResponse(200, stampVerified ? {
      operator_id: 'lab_operator',
      identity_verified: true,
      identity_label: 'verified_mtls_lab_operator',
      cert_sha256_prefix: '1234567890abcdef',
      certificate_subject: '/CN=lab_operator'
    } : {
      operator_id: '',
      identity_verified: false,
      identity_label: 'unverified_local_label',
      cert_sha256_prefix: '',
      certificate_subject: ''
    });
  }
  if (url === '/api/v1/live/campaigns') {
    return makeJsonResponse(200, { flow_count: 0, campaign_count: 0, incident_count: 0, campaigns: [], incidents: [] });
  }
  return makeJsonResponse(200, {});
});

// 1. On :8767 with mTLS peer cert verified, both operator badge and transport badge show mTLS Verified (/CN=lab_operator)
await api.initApp();
await flushMicrotasks();
assert.strictEqual(
  doc.getElementById('operatorAuthBadge').textContent,
  'Tier-3 SOC Approver · Tier-3 Approver | mTLS Verified (/CN=lab_operator)'
);
assert.strictEqual(doc.getElementById('operatorAuthBadge').getAttribute('data-evidence-state'), 'verified');
assert.strictEqual(doc.getElementById('consoleTransportBadge').textContent, 'mTLS Verified (/CN=lab_operator)');
assert.strictEqual(doc.getElementById('consoleTransportBadge').getAttribute('data-evidence-state'), 'verified');
assert.strictEqual(doc.getElementById('policyTransportPill').textContent, 'mTLS Verified (/CN=lab_operator)');
assert.strictEqual(doc.getElementById('policyTransportPill').getAttribute('data-evidence-state'), 'verified');

// Poll refresh must preserve mTLS Verified instead of regressing to Lab HTTP
await api.refreshLiveCampaigns({ force: true });
await flushMicrotasks();
assert(!doc.getElementById('operatorAuthBadge').textContent.includes('Lab HTTP'));
assert.strictEqual(doc.getElementById('consoleTransportBadge').textContent, 'mTLS Verified (/CN=lab_operator)');
assert.strictEqual(doc.getElementById('policyTransportPill').textContent, 'mTLS Verified (/CN=lab_operator)');

// 2. On plain HTTP :8766 (identity_verified === false), both clearly show Lab HTTP
stampVerified = false;
await api.refreshOperatorStamp();
await flushMicrotasks();
assert(doc.getElementById('operatorAuthBadge').textContent.includes('Lab HTTP'));
assert.strictEqual(doc.getElementById('consoleTransportBadge').textContent, 'Lab HTTP console');
assert.strictEqual(doc.getElementById('consoleTransportBadge').getAttribute('data-evidence-state'), 'unavailable');
assert.strictEqual(doc.getElementById('policyTransportPill').textContent, 'Lab HTTP console');
assert.strictEqual(doc.getElementById('policyTransportPill').getAttribute('data-evidence-state'), 'unavailable');
""")


def test_v1_1_1_dom_http_409_reisolation_immediate_red_error_feedback() -> None:
    _run_real_dom_node(r"""
let flowState = {
  flow_id: 55,
  decision: 'Attack',
  rf_attack_probability: 0.95,
  src_entity_id: '172.29.0.10',
  dst_entity_id: '172.29.0.20',
  service_or_port: '80',
  flow_protocol: 'tcp',
  source_label: 'suricata_bridge',
  case_title: 'T1190 Public-Facing Exploit',
  audit_chain_verified: true,
  entry_sha256: 'a'.repeat(64),
  ledger_state: 'approved',
  callback_recorded: true,
  callback_signature: 'b'.repeat(64),
  containment_state: 'applied'
};
let rolledBackOnce = false;

const { doc, api } = buildRealConsoleSandbox(async (url) => {
  if (url === '/api/rbac/session') {
    return makeJsonResponse(200, {
      authenticated: true,
      actor_id: 'lab_operator',
      role: 'soc_approver',
      display_name: 'Tier-3 SOC Approver',
      identity_verified: true,
      identity_label: 'verified_mtls_lab_operator',
      header_identity: 'Tier-3 SOC Approver · Tier-3 Approver | verified mTLS cert (/CN=lab_operator)',
      csrf_token: 'csrf-v111-token'
    });
  }
  if (url === '/api/v1/live/campaigns') {
    return makeJsonResponse(200, {
      flow_count: 1,
      campaign_count: 1,
      incident_count: 0,
      bridge_flow_count: 1,
      playbook_hash_chain_status: 'verified',
      campaigns: [{ campaign_id: 'cmp-55', member_count: 1, flows: [flowState] }],
      incidents: []
    });
  }
  if (url === '/api/soar/rollback') {
    rolledBackOnce = true;
    flowState.containment_state = 'rolled_back';
    flowState.ledger_state = 'rolled_back';
    return makeJsonResponse(200, {
      reason: 'containment_rolled_back',
      containment_state: 'rolled_back',
      target: '172.29.0.10'
    });
  }
  if (url === '/api/soar/isolate') {
    return makeJsonResponse(409, {
      reason: 'reisolation_requires_fresh_approval',
      error: 'reisolation_requires_fresh_approval',
      evidence_state: 'unavailable',
      http_status: 409
    });
  }
  return makeJsonResponse(200, {});
});

await api.initApp();
await flushMicrotasks();

// 1. Perform rollback -> green verified rollback banner appears
doc.getElementById('btnRollbackRange').click();
await flushMicrotasks();
assert.strictEqual(rolledBackOnce, true);
assert.strictEqual(doc.getElementById('actionStatusBanner').getAttribute('data-evidence-state'), 'verified');
assert(doc.getElementById('actionStatusBanner').textContent.includes('ROLLED BACK'));

// 2. Attempt re-isolate directly via Tab 2 (#btnIsolateAttacker) -> HTTP 409 immediately clears green rollback banner into red error!
doc.getElementById('btnIsolateAttacker').click();
await flushMicrotasks();

const banner = doc.getElementById('actionStatusBanner');
const toast = doc.getElementById('socToast');
const containmentStatus = doc.getElementById('containmentLiveStatus');
const conclusionStatus = doc.getElementById('conclusionSoarStatus');
const graphStatus = doc.getElementById('graphDecisionStatus');

assert.strictEqual(banner.getAttribute('data-evidence-state'), 'error');
assert.strictEqual(banner.classList.contains('is-error'), true);
assert.strictEqual(banner.getAttribute('data-reason'), 'reisolation_requires_fresh_approval');
assert(banner.textContent.includes('409'));
assert(!banner.textContent.includes('CONTAINMENT ROLLED BACK'));

assert.strictEqual(toast.hidden, false);
assert.strictEqual(toast.getAttribute('data-evidence-state'), 'error');
assert(toast.textContent.includes('409'));

for (const el of [containmentStatus, conclusionStatus, graphStatus]) {
  assert.strictEqual(el.getAttribute('data-evidence-state'), 'error');
  assert(!el.textContent.includes('CONTAINMENT ROLLED BACK'), 'Stale green rollback text must not stay visible');
}
assert.strictEqual(doc.getElementById('approvePlaybookBtn').disabled, false);
assert.strictEqual(doc.getElementById('btnGraphApprovePlaybook').disabled, false);

// 3. Also test re-isolation from Tab 3 (#btnGraphIsolateAttacker)
doc.getElementById('navTabGraph').click();
await flushMicrotasks();
doc.getElementById('btnGraphIsolateAttacker').disabled = false;
doc.getElementById('btnGraphIsolateAttacker').click();
await flushMicrotasks();
assert.strictEqual(graphStatus.getAttribute('data-evidence-state'), 'error');
assert.strictEqual(graphStatus.classList.contains('is-error'), true);
assert(graphStatus.textContent.includes('409'));
""")
