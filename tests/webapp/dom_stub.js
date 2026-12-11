// A minimal DOM, just enough to run team/memscan_team/assets/app.js unmodified under Node and drive it.
// Used by tests/test_team_webapp.py. If the web app starts using a DOM feature that is missing here, add it
// here rather than loosening a test.
"use strict";
const fs = require("fs");
const vm = require("vm");

class Node_ {
  constructor(type) {
    this.nodeType = type;
    this.parent = null;
  }
}

class Text extends Node_ {
  constructor(text) {
    super(3);
    this.data = text;
  }
  get textContent() {
    return this.data;
  }
}

class Element extends Node_ {
  constructor(tag, doc) {
    super(1);
    this.tagName = tag.toUpperCase();
    this.doc = doc;
    this.children = [];
    this.attrs = {};
    this.dataset = {};
    this.listeners = {};
    this.className = "";
    this.value = "";
    this.checked = false;
    this.scrollTop = 0;
    this.selectionStart = undefined;
    this.style = { setProperty() {} };
  }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
    if (k.startsWith("data-")) this.dataset[k.slice(5)] = String(v);
  }
  removeAttribute(k) {
    delete this.attrs[k];
    if (k.startsWith("data-")) delete this.dataset[k.slice(5)];
  }
  getAttribute(k) {
    return k in this.attrs ? this.attrs[k] : null;
  }
  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  }
  append(...nodes) {
    for (const n of nodes) {
      if (n.parent) n.parent.children = n.parent.children.filter((c) => c !== n); // a node is in one place
      n.parent = this;
      this.children.push(n);
    }
  }
  replaceChildren(...nodes) {
    for (const c of this.children) c.parent = null;
    this.children = [];
    this.append(...nodes);
    if (this.doc.activeElement && !this.doc.contains(this.doc.activeElement)) this.doc.activeElement = this.doc.body;
  }
  remove() {
    if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this);
    this.parent = null;
  }
  focus() {
    this.doc.activeElement = this;
  }
  contains(node) {
    for (let n = node; n; n = n.parent) if (n === this) return true;
    return false;
  }
  get disabled() {
    return "disabled" in this.attrs;
  }
  get textContent() {
    return this.children.map((c) => c.textContent).join("");
  }
  set textContent(text) {
    this.replaceChildren(new Text(String(text)));
  }
  // Layout and animation: there is no layout here, so everything is at the origin, has no size, and an
  // animation is over as soon as it starts.
  getBoundingClientRect() {
    return { left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 };
  }
  scrollIntoView() {}
  animate() {
    return { finished: Promise.resolve(), cancel() {} };
  }
  *walk() {
    for (const c of this.children) {
      if (c.nodeType === 1) {
        yield c;
        yield* c.walk();
      }
    }
  }
  // One compound selector: an optional tag, then any number of .class, [attr] and [attr="value"].
  querySelectorAll(sel) {
    const tests = [];
    let rest = sel;
    let m;
    if ((m = /^[a-z][\w-]*/i.exec(rest))) {
      const tag = m[0].toUpperCase();
      tests.push((e) => e.tagName === tag);
      rest = rest.slice(m[0].length);
    }
    while (rest) {
      if ((m = /^\.([\w-]+)/.exec(rest))) {
        const name = m[1];
        tests.push((e) => e.className.split(/\s+/).includes(name));
      } else if ((m = /^\[([\w-]+)(?:="([^"]*)")?\]/.exec(rest))) {
        const [, attr, value] = m;
        const read = (e) => (attr.startsWith("data-") && attr.slice(5) in e.dataset ? e.dataset[attr.slice(5)] : e.getAttribute(attr));
        tests.push((e) => (value === undefined ? read(e) !== null : read(e) === value));
      } else throw new Error("selector not supported by the stub: " + sel);
      rest = rest.slice(m[0].length);
    }
    if (!tests.length) throw new Error("selector not supported by the stub: " + sel);
    return [...this.walk()].filter((e) => tests.every((t) => t(e)));
  }
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }
  // Test helpers (not DOM):
  fire(type, event) {
    for (const fn of this.listeners[type] || []) fn(event);
  }
  click() {
    if (this.disabled) return false;
    this.fire("click", { target: this, preventDefault() {} });
    return true;
  }
}

function makePage({ fetchImpl, hash = "" }) {
  const doc = {
    title: "",
    visibilityState: "visible",
    listeners: {},
    addEventListener(type, fn) {
      (this.listeners[type] = this.listeners[type] || []).push(fn);
    },
    createElement(tag) {
      return new Element(tag, doc);
    },
    createElementNS(namespace, tag) {
      return new Element(tag, doc); // icons: drawn by the browser, nothing to them here
    },
    createTextNode(text) {
      return new Text(text);
    },
    getElementById(id) {
      if (id === "app") return root;
      return [...root.walk()].find((e) => e.attrs.id === id) || null;
    },
    contains(node) {
      for (let n = node; n; n = n.parent) if (n === root) return true;
      return node === doc.body;
    },
  };
  const root = new Element("div", doc);
  root.attrs.id = "app";
  doc.body = new Element("body", doc);
  doc.activeElement = doc.body;

  const win = { listeners: {} };
  const location = {
    host: "team.test",
    origin: "https://team.test",
    _hash: hash,
    get hash() {
      return this._hash;
    },
    set hash(v) {
      const next = v.startsWith("#") ? v : "#" + v;
      if (next === this._hash) return;
      this._hash = next;
      setTimeout(() => (win.listeners.hashchange || []).forEach((fn) => fn({})), 0); // a task, as in a browser
    },
  };
  const sandbox = {
    document: doc,
    location,
    window: {
      addEventListener(type, fn) {
        (win.listeners[type] = win.listeners[type] || []).push(fn);
      },
    },
    navigator: { clipboard: { writeText: async () => {} } },
    matchMedia: () => ({ matches: false }),
    fetch: fetchImpl,
    setTimeout,
    clearTimeout,
    setInterval: () => 0, // the 60 s refresh is not part of these tests
    URLSearchParams,
    Date,
    JSON,
    console,
  };
  const source = fs.readFileSync(process.env.APP_JS, "utf8");
  vm.runInNewContext(source, sandbox, { filename: "app.js" });
  return {
    doc,
    root,
    location,
    key(key, extra = {}) {
      const target = doc.activeElement || doc.body;
      const event = { key, target, repeat: false, metaKey: false, ctrlKey: false, altKey: false, preventDefault() {}, ...extra };
      (doc.listeners.keydown || []).forEach((fn) => fn(event));
    },
    button(text) {
      return [...root.walk()].find((e) => e.tagName === "BUTTON" && e.textContent.startsWith(text)) || null;
    },
    text() {
      return root.textContent;
    },
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function json(status, body) {
  return { status, ok: status >= 200 && status < 300, json: async () => body };
}

module.exports = { makePage, sleep, json };
