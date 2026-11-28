/**
 * Minimal DOM harness for content/search_labels.js.
 *
 * It exists to run the real content script in Node and assert that it mounts
 * one label per result, reuses labels instead of duplicating them, and shows a
 * disabled notice instead of scanning when protection is off. Only the DOM
 * surface the script touches is implemented.
 */

const fs = require('fs');
const vm = require('vm');

const helperPath = process.argv[2];
const labelsPath = process.argv[3];
const mode = process.argv[4] || 'on';
const pageUrl = 'https://www.google.co.in/search?q=test';

class El {
  constructor(tag) {
    this.tagName = String(tag || 'div').toUpperCase();
    this.attrs = {};
    this.children = [];
    this.parentNode = null;
    this.style = { cssText: '' };
    this.dataset = {};
    this._text = '';
    this.hidden = false;
    this.listeners = {};
  }

  setAttribute(name, value) {
    this.attrs[name] = String(value);
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null;
  }

  hasAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, name);
  }

  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }

  append(...nodes) {
    for (const node of nodes) this.appendChild(node);
  }

  remove() {
    if (!this.parentNode) return;
    const index = this.parentNode.children.indexOf(this);
    if (index >= 0) this.parentNode.children.splice(index, 1);
    this.parentNode = null;
  }

  contains(node) {
    let current = node;
    while (current) {
      if (current === this) return true;
      current = current.parentNode;
    }
    return false;
  }

  get nextElementSibling() {
    if (!this.parentNode) return null;
    const index = this.parentNode.children.indexOf(this);
    return this.parentNode.children[index + 1] || null;
  }

  insertAdjacentElement(position, element) {
    if (position !== 'afterend' || !this.parentNode) return null;
    const siblings = this.parentNode.children;
    siblings.splice(siblings.indexOf(this) + 1, 0, element);
    element.parentNode = this.parentNode;
    return element;
  }

  addEventListener(name, handler) {
    (this.listeners[name] ||= []).push(handler);
  }

  matches(selector) {
    return matchSelector(this, selector);
  }

  closest(selector) {
    let node = this;
    while (node) {
      if (node.matches && node.matches(selector)) return node;
      node = node.parentNode;
    }
    return null;
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }

  querySelectorAll(selector) {
    const found = [];
    walk(this, (node) => {
      if (matchSelector(node, selector)) found.push(node);
    });
    return found;
  }

  get textContent() {
    return this._text;
  }

  set textContent(value) {
    this._text = String(value);
  }
}

function walk(root, visit) {
  for (const child of root.children) {
    visit(child);
    walk(child, visit);
  }
}

function matchSimple(el, selector) {
  const value = selector.trim();
  if (!value || !el || !el.tagName) return false;
  if (value.startsWith('#')) return el.attrs.id === value.slice(1);
  if (value.startsWith('.')) return String(el.attrs.class || '').split(/\s+/).includes(value.slice(1));
  const withAttr = /^([a-z0-9]*)\[([a-z-]+)\]$/i.exec(value);
  if (withAttr) {
    if (withAttr[1] && el.tagName !== withAttr[1].toUpperCase()) return false;
    return Object.prototype.hasOwnProperty.call(el.attrs, withAttr[2]);
  }
  return el.tagName === value.toUpperCase();
}

function matchSelector(el, selector) {
  return String(selector)
    .split(',')
    .some((group) => {
      const parts = group.trim().split(/\s+/).filter(Boolean);
      if (!parts.length) return false;
      if (!matchSimple(el, parts[parts.length - 1])) return false;
      let node = el.parentNode;
      for (let index = parts.length - 2; index >= 0; index -= 1) {
        while (node && !matchSimple(node, parts[index])) node = node.parentNode;
        if (!node) return false;
        node = node.parentNode;
      }
      return true;
    });
}

function el(tag, attrs = {}) {
  const node = new El(tag);
  for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value);
  return node;
}

const body = el('body');
const rso = el('div', { id: 'rso' });
body.appendChild(rso);

// Result 1: anchor inside the h3 (classic layout), Google redirect href.
const wrap1 = el('div', { class: 'MjjYud' });
const h3a = el('h3');
h3a.appendChild(el('a', { href: '/url?q=https%3A%2F%2Fwww.python.org%2F&sa=U' }));
wrap1.appendChild(h3a);

// Result 2: h3 inside the anchor (current layout), absolute redirect.
const wrap2 = el('div', { class: 'MjjYud' });
const a2 = el('a', { href: 'https://www.google.com/url?q=https%3A%2F%2Fpaypa1-verify.test%2Flogin' });
a2.appendChild(el('h3'));
wrap2.appendChild(a2);

// Result 3: direct href the stub engine refuses to assess.
const wrap3 = el('div', { class: 'MjjYud' });
const a3 = el('a', { href: 'https://unknown.test/page' });
a3.appendChild(el('h3'));
wrap3.appendChild(a3);

rso.append(wrap1, wrap2, wrap3);

const document = {
  readyState: 'complete',
  body,
  createElement: (tag) => new El(tag),
  querySelectorAll: (selector) => body.querySelectorAll(selector),
  querySelector: (selector) => body.querySelector(selector),
  addEventListener: () => {},
};

const window = {
  location: { href: pageUrl, hostname: 'www.google.co.in' },
  addEventListener: () => {},
  matchMedia: () => ({ matches: false, addEventListener: () => {} }),
};

window.SBSearchUrls = require(helperPath);
global.SBSearchUrls = window.SBSearchUrls;

const assessments = {
  'https://www.python.org/': {
    level: 'low',
    explanation: { summary: 'No significant warning indicators were detected.' },
  },
  'https://paypa1-verify.test/login': {
    level: 'high',
    blocked: true,
    blocklist: { matched: true, kind: 'block', entry: 'paypa1-verify.test' },
    explanation: { summary: 'Matches your local blocklist entry.' },
  },
};

let observerCallback = null;

global.window = window;
global.document = document;
global.MutationObserver = class {
  constructor(callback) {
    observerCallback = callback;
  }

  observe() {}
};

global.chrome = {
  runtime: {
    lastError: undefined,
    onMessage: { addListener: () => {} },
    sendMessage: (message, callback) => {
      if (message.type === 'sb:getState') {
        callback({
          ok: true,
          settings: { protectionEnabled: mode !== 'off', analyzeSearchResults: true },
        });
        return;
      }
      if (message.type === 'sb:searchResults') {
        const results = message.urls
          .map((url) => (assessments[url] ? { request_url: url, ...assessments[url] } : null))
          .filter(Boolean);
        callback({ ok: true, results });
        return;
      }
      callback({ ok: false });
    },
  },
};

vm.runInThisContext(fs.readFileSync(labelsPath, 'utf8'), { filename: labelsPath });

function snapshot() {
  return document.querySelectorAll('[data-sb-label]').map((node) => ({
    level: node.getAttribute('data-sb-level'),
    text: node.querySelector('[data-sb-text]').textContent,
    aria: node.getAttribute('aria-label'),
  }));
}

function finish() {
  const labels = snapshot();
  const notice = document.querySelector('[data-sb-notice]');
  const firstRun = {
    count: labels.length,
    labels,
    notice: notice ? { text: notice.getAttribute('data-sb-text'), hidden: notice.hidden } : null,
  };

  // A page change (not caused by a label) must not duplicate labels.
  if (observerCallback) {
    observerCallback([{ type: 'childList', addedNodes: [el('div', { class: 'extra' })], removedNodes: [] }]);
  }

  setTimeout(() => {
    const after = snapshot();
    process.stdout.write(JSON.stringify({ firstRun, afterCount: after.length, after }));
  }, 700);
}

setTimeout(finish, 900);
