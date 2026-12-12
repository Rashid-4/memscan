/* memscan Team. No framework and no innerHTML: memory text, names and everything else a repository or a
   person sent reaches the page through textContent, because that text is what this tool treats as hostile. */
(() => {
  "use strict";

  const root = document.getElementById("app");
  const TYPES = ["note", "convention", "warning", "workflow", "decision", "fact", "preference", "reference"];
  const ROLES = ["member", "reviewer", "admin"];
  const ROLE_NAMES = { member: "Member", reviewer: "Reviewer", admin: "Administrator" };
  const STATUS = {
    open: ["Waiting for review", "uv"],
    approved: ["Approved, waiting for the repository", "ok"],
    applied: ["Approved, in a pull request", "ok"],
    merged: ["In effect", "ok"],
    rejected: ["Rejected", "alarm"],
    withdrawn: ["Withdrawn in the repository", "none"],
    overridden: ["Rejected here, but in effect in the repository", "alarm"],
  };
  // The same states, in the two or three words a list row has room for.
  const STATUS_SHORT = {
    approved: "Approved",
    applied: "In a pull request",
    merged: "In effect",
    rejected: "Rejected",
    withdrawn: "Withdrawn",
    overridden: "Overridden",
  };
  // How many proposals or memories one request asks for. The server says how many there are in all.
  const PAGE = 100;
  const MAX_PAGES = 20;

  const ui = {
    ready: false,
    me: null,
    csrf: "",
    sso: false,
    version: "",
    view: "inbox",
    arg: "",
    overview: null,
    open: null, // the proposals fetched so far; lists.open says how many there are and where the next page starts
    decided: null,
    lists: { open: null, decided: null }, // { total, more, cursor } for each list
    memoryTotal: 0,
    tab: "open",
    filter: "",
    mode: "", // "", "reject", "propose", "edit", "connect", "confirm-remove"
    ssoOnly: false, // people sign in through the identity provider only: there is no key to ask for
    person: null, // the person whose access and keys an administrator has open: { user, keys }
    ruleId: 0, // the rule being changed in the rules form; 0 when the form adds one
    repo: null,
    memories: null,
    rules: null,
    users: null,
    keys: null,
    events: null,
    eventsDone: false,
    secret: null, // { title, lead, value, note, steps }
    form: {},
    invalid: {}, // what is wrong with a field, by the field's key
    busy: false,
    error: "",
    errorAt: "", // which form the error belongs to; "" is the page
    toast: "",
  };

  const SIGNED_OUT = {
    me: null,
    csrf: "",
    overview: null,
    open: null,
    decided: null,
    memoryTotal: 0,
    repo: null,
    memories: null,
    rules: null,
    users: null,
    keys: null,
    events: null,
    secret: null,
    form: {},
    invalid: {},
    mode: "",
    filter: "",
    error: "",
    errorAt: "",
    toast: "",
  };

  /** Forget everything the last person saw, including a key or token that was on screen. */
  function forget() {
    Object.assign(ui, SIGNED_OUT, { form: {}, invalid: {}, lists: { open: null, decided: null }, person: null, ruleId: 0 });
    for (const node of ghosts) node.remove();
    ghosts.clear();
    under.clear();
  }

  // A decision is only taken for a proposal that has been on screen for a moment. Without this, holding
  // the approve key (or double-clicking the button) would also approve whatever is selected next.
  const ARMING_MS = 700;
  let armedAt = 0;
  const arm = () => (armedAt = Date.now() + ARMING_MS);
  const armed = () => Date.now() >= armedAt;

  // ---------- DOM ----------

  function h(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === false || value == null) continue;
      if (key === "class") node.className = value;
      else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else if (key === "value") node.value = value;
      else if (key === "checked") node.checked = Boolean(value);
      else node.setAttribute(key, value === true ? "" : value);
    }
    for (const child of children.flat(Infinity)) {
      if (child == null || child === false) continue;
      node.append(child.nodeType ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  // Icons are constant shapes in index.html; this only ever points at one of them by a name written here.
  const SVG = "http://www.w3.org/2000/svg";
  function icon(name, cls) {
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("class", cls || "icon");
    svg.setAttribute("viewBox", cls ? "0 0 32 32" : "0 0 16 16");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS(SVG, "use");
    use.setAttribute("href", "#i-" + name);
    svg.append(use);
    return svg;
  }

  const tag = (text, tone) => h("span", { class: "tag" + (tone ? " " + tone : "") }, text);
  const code = (text) => h("span", { class: "code" }, text);
  const status = (text, tone) => h("span", { class: "status" + (tone ? " " + tone : "") }, text);
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;
  const cap = (text) => String(text).charAt(0).toUpperCase() + String(text).slice(1);
  const isAdmin = () => ui.me && ui.me.role === "admin";
  const canReview = () => ui.me && (ui.me.role === "admin" || ui.me.role === "reviewer");
  const slugPath = (slug) => slug.split("/").map(encodeURIComponent).join("/");

  function ago(iso) {
    const then = Date.parse(iso || "");
    if (!then) return "never";
    const s = Math.max(0, (Date.now() - then) / 1000);
    if (s < 90) return "just now";
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    if (s < 86400 * 30) return plural(Math.round(s / 86400), "day") + " ago";
    return new Date(then).toISOString().slice(0, 10);
  }

  const when = (iso) => h("time", { datetime: iso || "", title: iso || "" }, ago(iso));
  // In a list row there is no room for "ago", and the column says it.
  const whenBrief = (iso) => h("time", { datetime: iso || "", title: iso || "" }, ago(iso).replace(" ago", "").replace("just now", "now"));

  const SEVERITY_TONE = { critical: "solid", high: "alarm", medium: "caution" };
  const severity = (level) => tag(level, SEVERITY_TONE[level] || "");

  /** The text with every occurrence of the search words marked. Still only text nodes and elements. */
  function marked(text, words) {
    const lower = text.toLowerCase();
    if (!words.length || lower.length !== text.length) return text;
    const cuts = [];
    for (const word of words) {
      for (let at = lower.indexOf(word); at !== -1; at = lower.indexOf(word, at + word.length)) cuts.push([at, at + word.length]);
    }
    if (!cuts.length) return text;
    cuts.sort((a, b) => a[0] - b[0]);
    const out = [];
    let pos = 0;
    for (const [from, to] of cuts) {
      if (from < pos) continue;
      if (from > pos) out.push(text.slice(pos, from));
      out.push(h("mark", null, text.slice(from, to)));
      pos = to;
    }
    if (pos < text.length) out.push(text.slice(pos));
    return out;
  }

  /** An input bound to ui.form[key]. Typing never re-renders, so the caret stays where it is. */
  function field(label, key, props, hint) {
    const { tag: kind = "input", options, optional, after, ...rest } = props || {};
    const problem = ui.invalid[key] || "";
    const note = hint || problem ? h("small", { class: problem ? "problem" : null, id: "note-" + key }, problem || hint) : null;
    let control = null;
    const onInput = (e) => {
      ui.form[key] = e.target.type === "checkbox" ? e.target.checked : e.target.value;
      if (ui.invalid[key]) {
        // Taken back in place, as soon as the person starts to put it right.
        delete ui.invalid[key];
        control.removeAttribute("aria-invalid");
        if (hint) {
          note.className = "";
          note.textContent = hint;
        } else {
          note.remove();
        }
      }
      if (after) after(e.target.value);
    };
    const described = { "aria-describedby": note ? "note-" + key : null, "aria-invalid": problem ? "true" : null };
    if (kind === "select") {
      control = h(
        "select",
        { "data-k": key, onchange: onInput, ...described, ...rest },
        options.map(([value, text]) => h("option", { value, selected: (ui.form[key] ?? "") === value }, text))
      );
    } else {
      control = h(kind, { "data-k": key, oninput: onInput, value: ui.form[key] ?? "", ...described, ...rest });
    }
    return h(
      "label",
      { class: "field" },
      h("span", { class: "label" }, label, optional ? h("i", null, " (optional)") : null),
      kind === "select" ? h("span", { class: "select" }, control) : control,
      note
    );
  }

  /** Say what is wrong beside the field it is wrong in. True when nothing is. */
  function check(problems) {
    ui.invalid = {};
    for (const [key, message] of Object.entries(problems)) if (message) ui.invalid[key] = message;
    const first = Object.keys(ui.invalid)[0];
    if (!first) return true;
    ui.error = "";
    render();
    focusKey(first);
    return false;
  }

  // ---------- Motion ----------
  // The page is rebuilt on every change, so movement is worked out afterwards: where something was before
  // the rebuild, where it is now, and a short animation from the one to the other (transform and opacity
  // only). Nothing here decides anything; with reduced motion asked for, none of it runs.

  const EASE = "cubic-bezier(0.22, 0.8, 0.24, 1)";
  const still = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
  const ghosts = new Set();
  const shown = { detail: "", at: -1, waiting: null, mode: "", tab: "open" };
  const under = new Map(); // selector -> what is playing on the nodes it finds, and since when

  /** Animate a node. Given the selector that finds it again, the animation survives a rebuild of the page. */
  function play(node, frames, options, selector) {
    if (!node || still()) return null;
    const timing = { duration: 180, easing: EASE, ...options };
    if (selector) under.set(selector, { frames, timing, started: Date.now() });
    return node.animate(frames, timing);
  }

  /** After a rebuild: pick up, on the new nodes, whatever was still playing on the ones they replaced. */
  function resume() {
    for (const [selector, run] of under) {
      const elapsed = Date.now() - run.started;
      if (elapsed >= run.timing.duration || still()) {
        under.delete(selector);
        continue;
      }
      for (const node of root.querySelectorAll(selector)) node.animate(run.frames, run.timing).currentTime = elapsed;
    }
  }

  const ENTER = {
    fade: [{ opacity: 0 }, { opacity: 1 }],
    rise: [
      { opacity: 0, transform: "translateY(6px)" },
      { opacity: 1, transform: "none" },
    ],
    drop: [
      { opacity: 0, transform: "translateY(-8px) scale(0.985)" },
      { opacity: 1, transform: "none" },
    ],
  };

  /** Bring a node into view by scrolling the one container it lives in, and nothing else. The page itself is
      never scrolled, nor a page that frames this one (which is what scrollIntoView and a plain focus() do). */
  function reveal(node, box, under) {
    if (!node || !box) return;
    const a = node.getBoundingClientRect();
    const b = box.getBoundingClientRect();
    const top = b.top + (under || 0);
    if (a.top < top) box.scrollTop -= top - a.top;
    else if (a.bottom > b.bottom) box.scrollTop += a.bottom - b.bottom;
    if (a.left < b.left) box.scrollLeft -= b.left - a.left;
    else if (a.right > b.right) box.scrollLeft += a.right - b.right;
  }

  /** Focus without letting the browser scroll anything to get there; then show it, inside its own pane. */
  function focusOn(node) {
    if (!node) return;
    node.focus({ preventScroll: true });
    for (const id of ["detail", "list", "main"]) {
      const box = document.getElementById(id);
      if (box && box.contains(node)) return reveal(node, box);
    }
  }

  /** Where every keyed thing is, before the page is rebuilt. */
  function measure() {
    const seen = new Map();
    if (still()) return seen;
    for (const node of root.querySelectorAll("[data-flip]")) seen.set(node.dataset.flip, { node, box: node.getBoundingClientRect() });
    return seen;
  }

  /** After the rebuild: what moved slides from where it was, what is new comes in, what left goes out. */
  function settle(before, same, sameList) {
    if (still()) return;
    for (const node of root.querySelectorAll("[data-flip]")) {
      const key = node.dataset.flip;
      const old = before.get(key);
      before.delete(key);
      if (!same && key !== "nav-pill") continue;
      if (!old) {
        if (node.dataset.enter) play(node, ENTER[node.dataset.enter], { duration: node.dataset.enter === "drop" ? 220 : 160 }, `[data-flip="${key}"]`);
        continue;
      }
      const box = node.getBoundingClientRect();
      if (!box.width || !old.box.width) continue;
      const dx = old.box.left - box.left;
      const dy = old.box.top - box.top;
      const sx = node.dataset.stretch ? old.box.width / box.width : 1;
      // Further than a glance can follow is not movement any more.
      if ((!dx && !dy && sx === 1) || Math.abs(dy) > 640 || Math.abs(dx) > 640) continue;
      node.animate([{ transformOrigin: "0 0", transform: `translate(${dx}px, ${dy}px) scaleX(${sx})` }, { transformOrigin: "0 0", transform: "none" }], {
        duration: 200,
        easing: EASE,
      });
    }
    // Only a row that was decided leaves like this. Another tab or another filter is another list.
    if (!sameList || !ui.me) return;
    for (const old of before.values()) if (old.node.dataset.exit && old.box.width) leave(old.node, old.box);
  }

  /** A row that was decided: the node itself, lifted out of the list and let go where it lay. */
  function leave(node, box) {
    const frame = document.getElementById("list");
    const within = frame ? frame.getBoundingClientRect() : box;
    const top = Math.max(0, within.top - box.top);
    const bottom = Math.max(0, box.bottom - within.bottom);
    if (top + bottom >= box.height) return;
    node.removeAttribute("data-flip");
    node.setAttribute("aria-hidden", "true");
    Object.assign(node.style, {
      position: "fixed",
      zIndex: "5",
      left: box.left + "px",
      top: box.top + "px",
      width: box.width + "px",
      height: box.height + "px",
      margin: "0",
      pointerEvents: "none",
      clipPath: `inset(${top}px 0 ${bottom}px 0)`,
    });
    ghosts.add(node);
    document.body.append(node);
    const done = () => {
      node.remove();
      ghosts.delete(node);
    };
    node.animate([{ opacity: 1, transform: "none" }, { opacity: 0, transform: "translateX(-24px)" }], { duration: 150, easing: "cubic-bezier(0.5, 0, 1, 1)" }).finished.then(done, done);
  }

  let armTimer = 0;

  /** Everything that follows from what the last rebuild changed. Runs after every render. */
  function animate(before, same) {
    // Bring what is current into view first, so that what follows is measured where it ends up.
    const key = detailKey();
    const at = key ? inboxList().findIndex((p) => "p" + p.id === key) : -1;
    const turned = same && key && key !== shown.detail;
    // The 40 px is the name of the repository, which stays at the top of the list while its rows scroll.
    if (turned) reveal(root.querySelector('[aria-current="true"]'), document.getElementById("list"), 40);
    if (!same) reveal(root.querySelector('[aria-current="page"]'), root.querySelector(".nav"));
    settle(before, same, same && shown.tab === ui.tab);
    shown.tab = ui.tab;

    // The proposal on the sheet changed: the new one comes in from the direction the list moved.
    if (turned) {
      const from = shown.at < 0 || at < 0 ? 0 : at > shown.at ? 10 : at < shown.at ? -10 : 0;
      play(root.querySelector(".sheet-body"), [{ opacity: 0, transform: `translateY(${from}px)` }, { opacity: 1, transform: "none" }], { duration: 190 }, ".sheet-body");
    }
    shown.detail = key;
    shown.at = at;

    // A different page, or the first one: it arrives once, as a whole.
    if (!same) {
      const first = ui.me ? (root.querySelector(".page") ? ".page" : ".split") : ".signin-card";
      play(root.querySelector(first), ui.me ? ENTER.fade : ENTER.rise, { duration: ui.me ? 140 : 240 }, first);
    }

    // The number of proposals waiting changed: the new figure rolls in, down when fewer, up when more.
    const waiting = ui.open ? totalOf("open") : null;
    if (shown.waiting !== null && waiting !== null && waiting !== shown.waiting) {
      const from = waiting < shown.waiting ? -7 : 7;
      for (const node of root.querySelectorAll(".tick")) play(node, [{ opacity: 0, transform: `translateY(${from}px)` }, { opacity: 1, transform: "none" }], { duration: 240 }, ".tick");
    }
    shown.waiting = waiting;

    // A form opened where the buttons were.
    if (same && ui.mode !== shown.mode && (ui.mode === "reject" || ui.mode === "confirm-remove")) play(root.querySelector(".swap"), ENTER.rise, { duration: 160 }, ".swap");
    shown.mode = ui.mode;

    if (ui.toast && toast.fresh) {
      toast.fresh = false;
      play(root.querySelector(".toast"), [{ opacity: 0, transform: "translateY(10px) scale(0.98)" }, { opacity: 1, transform: "none" }], { duration: 220 }, ".toast");
    }

    // The moment a proposal has to be on screen before it can be decided, drawn on the button it holds back.
    const left = armedAt - Date.now();
    if (left > 0 && root.querySelector(".unarmed")) {
      play(
        root.querySelector(".arming"),
        [
          { opacity: 1, transform: "scaleX(0)" },
          { opacity: 1, transform: "scaleX(1)", offset: 0.86 },
          { opacity: 0, transform: "scaleX(1)" },
        ],
        { duration: left + 110, easing: "linear" }
      );
      clearTimeout(armTimer);
      armTimer = setTimeout(() => {
        for (const node of root.querySelectorAll(".unarmed")) node.className = node.className.replace(" unarmed", "");
      }, left);
    }
  }

  function detailKey() {
    if (!ui.me || ui.view !== "inbox") return "";
    if (ui.mode === "propose") return "propose";
    const p = currentProposal();
    return p ? "p" + p.id : "";
  }

  // ---------- Server ----------

  async function api(method, path, body) {
    const headers = {};
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (method !== "GET") headers["X-Memscan-CSRF"] = ui.csrf;
    let res;
    try {
      res = await fetch(path, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        credentials: "same-origin",
        cache: "no-store",
      });
    } catch {
      throw new Error("The server could not be reached. Check your connection and try again.");
    }
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    if (res.status === 401 && path !== "/api/session") {
      forget();
      throw new Error("You have been signed out. Sign in again.");
    }
    if (!res.ok || !data || data.ok !== true) {
      throw new Error((data && typeof data.error === "string" && data.error) || `The server answered ${res.status}.`);
    }
    return data;
  }

  /** Run a change, showing what went wrong in place instead of losing it. `where` names the form it is for. */
  async function act(fn, where) {
    if (ui.busy) return;
    ui.busy = true;
    ui.error = "";
    ui.errorAt = where || "";
    render();
    try {
      await fn();
    } catch (e) {
      ui.error = sentence(e.message);
      if (!ui.me) ui.errorAt = "";
    }
    ui.busy = false;
    render();
  }

  function sentence(text) {
    const s = String(text || "Something went wrong.").trim();
    const upper = s.charAt(0).toUpperCase() + s.slice(1);
    return /[.!?]$/.test(upper) ? upper : upper + ".";
  }

  function toast(text) {
    ui.toast = text;
    toast.fresh = true;
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => {
      ui.toast = "";
      // Taken out in place: rebuilding the page for this could swallow a click that is under way.
      for (const node of root.querySelectorAll(".toast")) {
        const gone = play(node, [{ opacity: 1, transform: "none" }, { opacity: 0, transform: "translateY(6px)" }], { duration: 150, easing: "ease-in", fill: "forwards" });
        if (gone) gone.finished.then(() => node.remove(), () => node.remove());
        else node.remove();
      }
    }, 3500);
  }

  // ---------- Routing and loading ----------

  const VIEWS = ["inbox", "repos", "memory", "rules", "people", "activity"];
  const SLUG = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}(?:\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}){0,3}$/;

  function readRoute() {
    const parts = location.hash.replace(/^#\/?/, "").split("/").filter(Boolean);
    const view = VIEWS.includes(parts[0]) ? parts[0] : "inbox";
    let arg = "";
    try {
      arg = parts.slice(1).map(decodeURIComponent).join("/");
    } catch {
      arg = "";
    }
    // It becomes part of a request path, so '..' or anything else that is not a name is dropped.
    const wanted = view === "repos" ? SLUG : view === "inbox" ? /^\d{1,12}$/ : /^$/;
    return [view, wanted.test(arg) ? arg : ""];
  }

  function go(view, arg) {
    const target = "#/" + view + (arg ? "/" + (view === "repos" ? slugPath(String(arg)) : arg) : "");
    if (location.hash === target) route();
    else location.hash = target;
  }

  async function route() {
    const [view, arg] = readRoute();
    const moved = view !== ui.view || (view === "repos" && arg !== ui.arg);
    const turned = view !== ui.view || arg !== ui.arg;
    if (turned) arm();
    ui.view = view;
    ui.arg = arg;
    if (moved) {
      ui.mode = "";
      ui.person = null;
      ui.ruleId = 0;
      ui.error = "";
      ui.errorAt = "";
      ui.secret = null;
      ui.form = {};
      ui.invalid = {};
      ui.filter = "";
    }
    render();
    if (!ui.me) return;
    try {
      await load();
    } catch (e) {
      ui.error = sentence(e.message);
      ui.errorAt = "";
    }
    // An address that names a decision opens the list that decision is in.
    const named = turned && ui.me && ui.view === "inbox" ? currentProposal() : null;
    if (named) ui.tab = named.status === "open" ? "open" : "decided";
    render();
  }

  /** One page of a list of proposals. `cursor` is the id the page starts below; 0 is the top of the list. */
  const proposalsPage = (which, cursor) => api("GET", `/api/proposals?status=${which}&limit=${PAGE}` + (cursor ? `&before=${cursor}` : ""));

  /** Fetch a list of proposals from its top: as many as are already on screen, in pages, and how many there are in all. */
  async function loadProposals(which) {
    const want = Math.max(PAGE, (ui[which] || []).length);
    let items = [];
    let page = null;
    let cursor = 0;
    for (let i = 0; i < MAX_PAGES && (i === 0 || (page.more && items.length < want)); i++) {
      page = await proposalsPage(which, cursor);
      items = items.concat(page.proposals);
      cursor = page.proposals.length ? page.proposals[page.proposals.length - 1].id : cursor;
    }
    ui[which] = items;
    ui.lists[which] = { total: Number(page.total) || items.length, more: page.more === true, cursor };
  }

  /** The next page of the list that is on screen, added below what is already there. */
  function moreProposals() {
    const which = ui.tab === "open" ? "open" : "decided";
    return act(async () => {
      const page = await proposalsPage(which, ui.lists[which] ? ui.lists[which].cursor : 0);
      const have = new Set((ui[which] || []).map((p) => p.id));
      ui[which] = (ui[which] || []).concat(page.proposals.filter((p) => !have.has(p.id)));
      const cursor = page.proposals.length ? page.proposals[page.proposals.length - 1].id : ui.lists[which].cursor;
      ui.lists[which] = { total: Number(page.total) || ui[which].length, more: page.more === true, cursor };
    });
  }

  /** How many proposals a list holds on the server, which can be more than have been fetched. */
  const totalOf = (which) => (ui.lists[which] ? Math.max(ui.lists[which].total, (ui[which] || []).length) : (ui[which] || []).length);

  async function loadShared() {
    const [overview] = await Promise.all([api("GET", "/api/overview"), loadProposals("open")]);
    ui.overview = overview;
  }

  async function load() {
    const jobs = [loadShared()];
    if (ui.view === "inbox") {
      jobs.push(loadProposals("decided"));
    } else if (ui.view === "repos" && ui.arg) {
      ui.repo = ui.repo && ui.repo.repo.slug === ui.arg ? ui.repo : null;
      jobs.push(api("GET", "/api/repos/" + slugPath(ui.arg)).then((d) => (ui.repo = d)));
    } else if (ui.view === "memory") {
      jobs.push(search());
    } else if (ui.view === "rules") {
      jobs.push(api("GET", "/api/rules").then((d) => (ui.rules = d.rules)));
    } else if (ui.view === "people") {
      jobs.push(api("GET", "/api/keys").then((d) => (ui.keys = d.keys)));
      if (isAdmin()) jobs.push(api("GET", "/api/users").then((d) => (ui.users = d.users)));
    } else if (ui.view === "activity" && isAdmin()) {
      jobs.push(
        api("GET", "/api/events?limit=100").then((d) => {
          ui.events = d.events;
          ui.eventsDone = d.events.length < 100;
        })
      );
    }
    await Promise.all(jobs);
    // A link to an older decision: the lists hold the most recent proposals only.
    const id = ui.view === "inbox" ? Number(ui.arg) : 0;
    if (id && ![...ui.open, ...ui.decided].some((p) => p.id === id)) {
      try {
        const one = (await api("GET", `/api/proposals/${id}`)).proposal;
        if (one.status === "open") ui.open = [...ui.open, one];
        else ui.decided = [...ui.decided, one];
      } catch {
        /* it is gone; the page says so */
      }
    }
  }

  /** Search the memory in effect. With `more`, fetch the next page of the search that is on screen. */
  async function search(more) {
    const q = new URLSearchParams({ q: ui.form.q || "", repo: ui.form.repo || "" });
    const asked = q.toString();
    const offset = more === true && search.shown === asked ? (ui.memories || []).length : 0;
    search.latest = asked;
    const data = await api("GET", "/api/memories?" + asked + `&limit=${PAGE}` + (offset ? `&offset=${offset}` : ""));
    if (search.latest !== asked) return; // a slower, older answer never replaces a newer one
    ui.memories = offset ? ui.memories.concat(data.memories) : data.memories;
    ui.memoryTotal = Math.max(Number(data.total) || 0, ui.memories.length);
    search.shown = asked;
  }

  async function start() {
    let signedIn = false;
    try {
      // One request that is never an error: it says how to sign in, and whether this browser already is.
      const config = await api("GET", "/api/config");
      Object.assign(ui, { sso: config.sso, ssoOnly: config.sso_only === true, version: config.version });
      signedIn = Boolean(config.user);
      if (signedIn) Object.assign(ui, { me: config.user, csrf: config.csrf });
    } catch (e) {
      ui.error = sentence(e.message);
    }
    ui.ready = true;
    await route();
    // This page cannot be framed (the server forbids it), so taking the focus here moves nobody's page.
    if (!signedIn) focusKey("key");
  }

  // ---------- Sign-in ----------

  function viewSignin() {
    const submit = (e) => {
      e.preventDefault();
      if (ui.ssoOnly) return;
      const key = (ui.form.key || "").trim();
      if (!check({ key: key ? "" : "Paste your sign-in key to continue." })) return;
      act(async () => {
        const data = await api("POST", "/api/session", { key });
        Object.assign(ui, { me: data.user, csrf: data.csrf, form: {} });
        await load();
      });
    };
    return h(
      "main",
      { class: "signin" },
      h(
        "form",
        { class: "signin-card", novalidate: true, onsubmit: submit },
        icon("mark", "mark"),
        h("div", null, h("h1", null, "Sign in to memscan Team"), h("p", null, "Review what your organisation's agents are told, before they are told it.")),
        errorBox(),
        ui.ssoOnly
          ? h("a", { class: "button large", href: "/auth/oidc/start" }, "Continue with single sign-on")
          : [
              field(
                "Sign-in key",
                "key",
                { type: "password", autocomplete: "off", spellcheck: "false", required: true, placeholder: "mst_u_…" },
                "An administrator creates one for you on the People page."
              ),
              h("button", { class: "button large", type: "submit", disabled: ui.busy }, ui.busy ? "Signing in…" : "Sign in"),
              ui.sso ? [h("div", { class: "or" }, "or"), h("a", { class: "button secondary large", href: "/auth/oidc/start" }, "Continue with single sign-on")] : null,
            ]
      ),
      h("p", { class: "signin-foot" }, ui.version ? `memscan Team ${ui.version} on ` : "", h("span", { class: "mono" }, location.host))
    );
  }

  async function signOut() {
    try {
      await api("DELETE", "/api/session");
    } catch {
      /* the session is gone either way */
    }
    forget();
    render();
    focusKey("key"); // they pressed Sign out, so this follows something they did; on load nothing takes the focus
  }

  // ---------- Frame ----------

  function frame(content) {
    const totals = (ui.overview && ui.overview.totals) || { repos: 0, open: 0, failing: 0 };
    const waiting = ui.open ? totalOf("open") : totals.open;
    const items = [
      [
        "inbox",
        "Inbox",
        "inbox",
        waiting ? h("span", { class: "count waiting", title: `${plural(waiting, "proposal")} waiting for review` }, h("span", { class: "tick" }, waiting)) : null,
      ],
      [
        "repos",
        "Repositories",
        "repo",
        totals.failing
          ? h("span", { class: "count failing", title: `${plural(totals.failing, "repository is", "repositories are")} failing the scan` }, totals.failing)
          : ui.overview
            ? h("span", { class: "count" }, totals.repos)
            : null,
      ],
      ["memory", "Memory", "memory", null],
      ["rules", "Rules", "rules", null],
      ["people", isAdmin() ? "People" : "Your keys", isAdmin() ? "people" : "key", null],
      isAdmin() ? ["activity", "Activity", "activity", null] : null,
    ].filter(Boolean);
    return [
      h(
        "header",
        { class: "rail" },
        h(
          "div",
          { class: "brand" },
          icon("mark", "mark"),
          h("div", { class: "brand-text" }, h("span", { class: "brand-name" }, "memscan Team"), h("span", { class: "brand-place" }, location.host))
        ),
        h(
          "nav",
          { class: "nav", "aria-label": "Sections" },
          items.map(([view, label, glyph, badge]) =>
            h(
              "button",
              { type: "button", "aria-current": ui.view === view ? "page" : null, onclick: () => go(view) },
              ui.view === view ? h("i", { class: "nav-pill", "data-flip": "nav-pill", "data-stretch": "1" }) : null,
              icon(glyph),
              h("span", { class: "label" }, label),
              badge
            )
          )
        ),
        h(
          "div",
          { class: "rail-foot" },
          h(
            "div",
            { class: "user" },
            h(
              "div",
              { class: "user-text" },
              h("span", { class: "user-name", title: ui.me.email }, ui.me.name || ui.me.email),
              h("span", { class: "user-role" }, ROLE_NAMES[ui.me.role] || ui.me.role)
            ),
            h("button", { class: "button ghost small", type: "button", onclick: signOut }, "Sign out")
          ),
          h("p", { class: "version" }, `memscan Team ${ui.version}`)
        )
      ),
      h("main", { class: "main", id: "main" }, content),
      ui.toast ? h("div", { class: "toast", role: "status" }, icon("check"), h("span", null, ui.toast)) : null,
    ];
  }

  const errorBox = (where) =>
    ui.error && ui.errorAt === (where || "") ? h("p", { class: "error", role: "alert" }, icon("alert"), h("span", null, ui.error)) : null;

  const skeleton = (n) => Array.from({ length: n }, () => h("div", { class: "skeleton", "aria-hidden": "true" }, h("i"), h("i")));

  /** A button that copies a value and says so on itself. */
  function copyButton(value, cls) {
    const face = (glyph, text) => [icon(glyph), h("span", null, text)];
    const button = h(
      "button",
      {
        class: "button copy " + (cls || ""),
        type: "button",
        onclick: async () => {
          try {
            await navigator.clipboard.writeText(value);
          } catch {
            toast("Select the text and copy it by hand.");
            render();
            return;
          }
          // Changed in place: rebuilding the page for this could swallow a click that is under way.
          const [tick, word] = face("check", "Copied");
          button.replaceChildren(tick, word);
          play(tick, [{ opacity: 0, transform: "scale(0.4)" }, { opacity: 1, transform: "none" }], { duration: 260, easing: "cubic-bezier(0.3, 1.5, 0.5, 1)" });
          clearTimeout(button.timer);
          button.timer = setTimeout(() => button.replaceChildren(...face("copy", "Copy")), 1800);
        },
      },
      face("copy", "Copy")
    );
    return button;
  }

  function secretSheet() {
    const s = ui.secret;
    if (!s) return null;
    return h(
      "section",
      { class: "secret", "aria-label": "Shown once", "data-flip": "secret", "data-enter": "drop" },
      h("h2", null, s.title),
      h("p", null, s.lead, " It is shown once and stored only as a hash, so copy it now."),
      h("div", { class: "secret-value" }, h("code", null, s.value), copyButton(s.value)),
      s.steps
        ? h(
            "ol",
            { class: "steps" },
            s.steps.map((step) =>
              h(
                "li",
                null,
                h("span", null, step.text, step.name ? [" ", h("code", null, step.name), step.after] : null),
                step.command ? h("div", { class: "secret-value" }, h("code", null, step.command), copyButton(step.command, "ghost")) : null
              )
            )
          )
        : null,
      h(
        "div",
        { class: "secret-foot" },
        h("span", null, s.note || "It cannot be shown again. If it is lost, make a new one."),
        h(
          "button",
          {
            class: "button ghost",
            type: "button",
            onclick: () => {
              ui.secret = null;
              render();
            },
          },
          "I have saved it"
        )
      )
    );
  }

  // ---------- Inbox ----------

  function matches(p) {
    const q = ui.filter.trim().toLowerCase();
    return !q || [p.body, p.repo, p.type, p.author].some((v) => String(v || "").toLowerCase().includes(q));
  }

  /** In the order they are shown: grouped by repository, the repositories by name. J, K and "next" follow it. */
  const shownOrder = (list) => [...list].sort((a, b) => (a.repo < b.repo ? -1 : a.repo > b.repo ? 1 : 0));

  function inboxList() {
    const all = (ui.tab === "open" ? ui.open : ui.decided) || [];
    return shownOrder(all.filter(matches));
  }

  function currentProposal() {
    const id = Number(ui.arg);
    if (!id) return null;
    return [...(ui.open || []), ...(ui.decided || [])].find((p) => p.id === id) || null;
  }

  // The server cuts titles at a fixed length; the row cuts at its own width instead, with an ellipsis.
  const firstLine = (p) => String(p.body || "").split("\n", 1)[0].trim() || p.title || "(empty)";

  function pips(p) {
    const needed = p.requirements.reduce((n, r) => n + r.needed, 0);
    const have = p.requirements.reduce((n, r) => n + Math.min(r.have, r.needed), 0);
    const label = `${have} of ${plural(needed, "approval")}`;
    if (needed > 5) return h("span", { title: label }, `${have} of ${needed}`);
    const dots = [];
    for (let i = 0; i < needed; i++) dots.push(h("i", { class: i < have ? "on" : null }));
    return h("span", { class: "pips", role: "img", "aria-label": label, title: label }, dots);
  }

  function inboxRow(p, current) {
    const open = p.status === "open";
    const [, tone] = STATUS[p.status] || ["", ""];
    return h(
      "button",
      {
        class: "row" + (open ? "" : " settled"),
        type: "button",
        "aria-current": current ? "true" : null,
        "data-flip": "p" + p.id,
        "data-enter": "fade",
        "data-exit": "1",
        onclick: () => {
          ui.mode = "";
          ui.error = "";
          ui.form = {};
          ui.invalid = {};
          go("inbox", p.id);
        },
      },
      current ? h("i", { class: "row-mark", "data-flip": "row-mark" }) : null,
      h("span", { class: "row-title" }, firstLine(p)),
      h(
        "span",
        { class: "row-meta" },
        open ? h("span", null, p.type) : status(STATUS_SHORT[p.status] || p.status, tone),
        open ? null : h("span", { class: "clip" }, p.type),
        p.blocked ? h("span", { class: "flag alarm" }, icon("alert"), "Flagged") : null,
        p.skipped ? h("span", { class: "flag caution" }, icon("alert"), "Skipped by the repository") : null,
        h("span", { class: "end" }, open ? pips(p) : null, whenBrief(open ? p.created : p.decided || p.created))
      )
    );
  }

  function viewInbox() {
    const list = inboxList();
    const selected = ui.mode === "propose" ? null : currentProposal();
    const loaded = ui.tab === "open" ? ui.open : ui.decided;
    const groups = new Map();
    for (const p of list) {
      if (!groups.has(p.repo)) groups.set(p.repo, []);
      groups.get(p.repo).push(p);
    }
    const waiting = totalOf("open");
    const which = ui.tab === "open" ? "open" : "decided";
    const tab = (id, label, n) =>
      h(
        "button",
        {
          type: "button",
          role: "tab",
          "aria-selected": String(ui.tab === id),
          onclick: () => {
            ui.tab = id;
            render();
          },
        },
        ui.tab === id ? h("i", { class: "seg-thumb", "data-flip": "seg-thumb", "data-stretch": "1" }) : null,
        h("span", { class: "label" }, label),
        n ? h("span", { class: "n" }, h("span", { class: "tick" }, n)) : null
      );
    const rows = [];
    for (const [repo, items] of groups) {
      rows.push(
        h(
          "section",
          { "aria-label": repo },
          h("h2", { class: "group", "data-flip": `g:${ui.tab}:${repo}`, "data-enter": "fade" }, h("span", null, repo), h("span", null, items.length)),
          items.map((p) => inboxRow(p, Boolean(selected && selected.id === p.id)))
        )
      );
    }
    // The server holds more of this list than has been fetched: say how many, and offer the rest.
    if (loaded && ui.lists[which] && ui.lists[which].more) {
      rows.push(
        h(
          "div",
          { class: "more" },
          h("p", { class: "tally" }, `Showing ${loaded.length} of ${totalOf(which)}.` + (ui.filter ? " The filter looks at these only." : "")),
          h("button", { class: "button secondary", type: "button", disabled: ui.busy, onclick: moreProposals }, "Show more")
        )
      );
    }
    let body = rows;
    if (!loaded) body = skeleton(6);
    else if (!list.length && !(ui.lists[which] && ui.lists[which].more)) {
      const none = ui.overview && !ui.overview.repos.length;
      body = h(
        "div",
        { class: "queue-empty" },
        ui.filter
          ? [h("strong", null, "Nothing matches that filter"), "It looks in the text, the repository, the kind and the proposer."]
          : ui.tab === "open"
            ? [h("strong", null, "Nothing is waiting for review"), none ? "Proposals arrive from connected repositories." : "New proposals show up here on their own."]
            : [h("strong", null, "No decisions yet"), "Approved and rejected proposals are kept here."]
      );
    }
    return h(
      "div",
      { class: "split" + (selected || ui.mode === "propose" ? " picked" : "") },
      h(
        "section",
        { class: "queue", "aria-label": "Proposals" },
        h(
          "div",
          { class: "queue-head" },
          h(
            "div",
            { class: "queue-title" },
            h("h1", null, "Inbox"),
            h(
              "button",
              {
                class: "button secondary small",
                type: "button",
                onclick: () => {
                  ui.mode = "propose";
                  ui.error = "";
                  ui.form = {};
                  ui.invalid = {};
                  render();
                  focusKey("text");
                },
              },
              icon("plus"),
              "Propose memory"
            )
          ),
          h("div", { class: "seg", role: "tablist", "aria-label": "Which proposals" }, tab("open", "Waiting", waiting), tab("decided", "Decided", 0)),
          h(
            "label",
            { class: "search" },
            icon("search"),
            h("input", {
              type: "search",
              placeholder: "Filter by text, repository or kind",
              "aria-label": "Filter proposals",
              "data-k": "filter",
              value: ui.filter,
              oninput: (e) => {
                ui.filter = e.target.value;
                render(true);
              },
            }),
            h("kbd", { "aria-hidden": "true" }, "/")
          )
        ),
        h("div", { class: "queue-body", id: "list" }, body)
      ),
      ui.mode === "propose" || (ui.mode === "edit" && selected) ? proposePane(ui.mode === "edit" ? selected : null) : selected ? proposalPane(selected, list) : restPane(waiting)
    );
  }

  const backButton = () =>
    h(
      "button",
      {
        class: "icon-button back",
        type: "button",
        "aria-label": "Back to the list",
        title: "Back to the list",
        onclick: () => {
          ui.mode = "";
          go("inbox");
        },
      },
      icon("back")
    );

  /** The sheet when no proposal is on it. */
  function restPane(waiting) {
    let content;
    if (ui.arg && !(ui.open && ui.decided)) {
      content = h("div", { class: "sheet-body", "aria-hidden": "true" }, h("i", { class: "bone" }), h("i", { class: "bone big" }), h("i", { class: "bone big" }), h("i", { class: "bone" }));
    } else if (ui.arg && ui.open && ui.decided) {
      content = h("div", { class: "empty" }, h("h2", null, "That proposal is not here"), h("p", null, "It may have been removed with its repository."));
    } else if (!ui.open) {
      content = null;
    } else if (waiting) {
      content = h(
        "div",
        { class: "empty" },
        h("h2", null, "Choose a proposal"),
        h("p", null, "Each one is a memory an agent or a teammate wants every agent in that repository to be told. Nothing reaches an agent until it is approved here and merged in the repository."),
        h(
          "dl",
          { class: "legend" },
          h("dt", null, h("kbd", null, "J"), h("kbd", null, "K")),
          h("dd", null, "Move down and up the list"),
          canReview() ? [h("dt", null, h("kbd", null, "A")), h("dd", null, "Approve the proposal on the sheet"), h("dt", null, h("kbd", null, "R")), h("dd", null, "Reject it, with a reason")] : null,
          h("dt", null, h("kbd", null, "/")),
          h("dd", null, "Filter the list")
        )
      );
    } else {
      const none = ui.overview && !ui.overview.repos.length;
      content = h(
        "div",
        { class: "empty" },
        h("h2", null, none ? "Connect your first repository" : "The inbox is clear"),
        none
          ? h("p", null, "Proposals arrive from connected repositories. An administrator connects one under Repositories.")
          : h("p", null, "New proposals arrive when a repository's CI pushes, or when someone runs 'memscan team propose'."),
        none && isAdmin() ? h("button", { class: "button", type: "button", onclick: () => go("repos") }, "Go to Repositories") : null
      );
    }
    return h("section", { class: "sheet-pane", "aria-label": "Proposal" }, h("div", { class: "sheet-scroll", id: "detail" }, ui.error && !ui.errorAt ? h("div", { class: "sheet-body" }, errorBox()) : null, content));
  }

  function requirementLine(r) {
    const slots = [];
    for (let i = 0; i < r.needed; i++) slots.push(h("i", { class: i < r.have ? "on" : null }));
    const who = r.reviewers.length ? "from " + r.reviewers.join(", ") : "from any reviewer";
    const where = r.rule
      ? `Rule for ${r.repo === "*" ? "every repository" : r.repo}${r.path ? ", for agents working in " + r.path : ""}`
      : "No rule applies, so the default does";
    return h(
      "li",
      null,
      h("span", { class: "pips" + (r.met ? " met" : ""), "aria-hidden": "true" }, slots),
      h("span", null, `${Math.min(r.have, r.needed)} of ${plural(r.needed, "approval")} ${who}`),
      h("small", null, where + (r.allow_self ? ". The proposer may approve" : ". The proposer cannot approve") + (r.note ? `. ${r.note}` : "."))
    );
  }

  /** The rules and the reviews, with one left edge for all their text: as wide as the longest row of pips. */
  function approvals(p, ...content) {
    const box = h("div", { class: "wide approvals" }, content);
    box.style.setProperty("--lead", Math.max(16, ...p.requirements.map((r) => r.needed * 11 - 3)) + "px");
    return box;
  }

  const notice = (tone, glyph, ...content) => h("p", { class: "notice" + (tone ? " " + tone : "") }, icon(glyph), h("span", null, content));

  function proposalPane(p, list) {
    let [label, tone] = STATUS[p.status] || [p.status, ""];
    // The repository said it could not carry the decision out: that is the state to show, with its reason.
    if (p.skipped) [label, tone] = [p.status === "rejected" ? "Rejected, but the repository skipped it" : "Approved, but the repository skipped it", "caution"];
    const mine = p.reviews.find((v) => v.email.toLowerCase() === ui.me.email.toLowerCase());
    const at = list.findIndex((x) => x.id === p.id);
    const step = (by) => {
      const next = list[at + by];
      if (!next) return;
      ui.mode = "";
      go("inbox", next.id);
    };
    const facts = [
      p.agents.length ? ["Only for agents", p.agents.join(", ")] : null,
      p.expires ? ["Expires", p.expires] : null,
      p.tags.length ? ["Tags", p.tags.join(", ")] : null,
      ["Proposed by", [p.author || "unknown", p.author_verified ? null : h("small", null, " as the repository states it")]],
      p.source ? ["Written by", p.source + (p.session ? `, session ${p.session}` : "")] : null,
      p.taken_from ? ["Taken from", code(p.taken_from)] : null,
      p.evidence ? ["Evidence", p.evidence] : null,
      ["Came from", p.origin === "inbox" ? ["The repository's own inbox ", p.entry_id ? code(p.entry_id) : null] : "Sent to this server"],
      ["Proposed", when(p.created)],
      p.decided ? ["Decided", when(p.decided)] : null,
    ].filter(Boolean);

    const next = {
      approved: "The repository's CI will write this into a pull request on its next run.",
      applied: "The repository's CI has put this in a pull request. It takes effect when that is merged.",
      merged: "Agents in this repository are told this.",
      rejected: p.applied ? "The repository has recorded the rejection, so the same text is not proposed again." : "The repository's CI will record the rejection on its next run.",
      withdrawn: "The entry left the repository's inbox before it was approved there.",
      overridden: "Agents in this repository are told this, although it was rejected here.",
    }[p.status];
    const stage = ["approved", "applied", "merged"].indexOf(p.status);

    const notices = [
      p.blocked
        ? notice("alarm", "alert", h("strong", null, "This cannot be approved here. "), "The scanner flagged it, or part of it cannot be shown as written. Reject it, or fix it in the repository.")
        : null,
      p.replaces.length
        ? notice(
            "caution",
            "swap",
            "Approving this retires ",
            p.replaces.map((r, i) => [i ? ", and " : "", code(r.id), r.title ? [" ", h("strong", null, `“${r.title}”`)] : null])
          )
        : null,
      p.revived ? notice("caution", "undo", "This text was rejected or retired in this repository before. Approving it brings it back.") : null,
      p.status === "overridden" ? notice("alarm", "alert", h("strong", null, "The repository did not follow this rejection. "), p.note) : null,
      p.skipped ? notice("caution", "alert", h("strong", null, "The repository could not carry this out: "), p.note) : null,
      next && stage < 0 ? notice("", "info", next) : null,
    ].filter(Boolean);

    return h(
      "section",
      { class: "sheet-pane", "aria-label": "Proposal" },
      h(
        "div",
        { class: "sheet-bar" },
        backButton(),
        h(
          "div",
          { class: "crumbs" },
          h("button", { class: "link", type: "button", onclick: () => go("repos", p.repo) }, p.repo),
          h("span", { class: "sep", "aria-hidden": "true" }, "/"),
          h("span", { class: "id" }, `#${p.id}`)
        ),
        h("span", { class: "grow" }),
        at >= 0
          ? h(
              "div",
              { class: "pager" },
              h("span", null, `${at + 1} of ${list.length}`),
              h("button", { class: "icon-button", type: "button", "aria-label": "Previous proposal", title: "Previous (K)", disabled: at === 0, onclick: () => step(-1) }, icon("up")),
              h("button", { class: "icon-button", type: "button", "aria-label": "Next proposal", title: "Next (J)", disabled: at === list.length - 1, onclick: () => step(1) }, icon("down"))
            )
          : null
      ),
      h(
        "div",
        { class: "sheet-scroll", id: "detail" },
        h(
          "article",
          { class: "sheet-body" },
          errorBox(),
          h(
            "div",
            { class: "sheet-kind" },
            tag(cap(p.type)),
            h("span", null, p.paths.length ? "for" : "for the whole repository"),
            p.paths.map((g) => code(g)),
            status(label, tone)
          ),
          h("p", { class: "told" + (p.body.length > 240 ? " long" : "") + (p.status === "open" ? "" : " " + (tone === "none" ? "settled" : tone)) }, p.body),
          notices.length ? h("div", { class: "notices" }, notices) : null,
          stage >= 0
            ? h(
                "div",
                { class: "notices" },
                h(
                  "ol",
                  { class: "track", "aria-label": "Where this memory is" },
                  ["Approved here", "In a pull request", "In effect"].map((name, i) => h("li", { class: i < stage ? "done" : i === stage ? "now" : null, "aria-current": i === stage ? "step" : null }, name))
                ),
                h("p", { class: "hint" }, next)
              )
            : null,
          h(
            "dl",
            { class: "facts" },
            facts.map(([k, v]) => [h("dt", null, k), h("dd", null, v)])
          ),
          h(
            "div",
            { class: "facts" },
            h("h2", null, "Security scan"),
            h(
              "div",
              { class: "wide" },
              p.findings.length
                ? p.findings.map((f) =>
                    h(
                      "div",
                      { class: "finding" },
                      severity(f.severity),
                      h("b", null, f.message),
                      h("span", { class: "snippet mono" }, `${f.rule_id} ${f.rule}`)
                    )
                  )
                : h("p", { class: "clear" }, icon("shield"), "The scanner found nothing in this text.")
            )
          ),
          h(
            "div",
            { class: "facts" },
            h("h2", null, "Approvals"),
            approvals(
              p,
              h("ul", { class: "ledger" }, p.requirements.map(requirementLine)),
              p.reviews.length
                ? h(
                    "ul",
                    { class: "verdicts" },
                    p.reviews.map((v) =>
                      h(
                        "li",
                        { class: v.verdict === "approve" ? "approve" : "reject" },
                        icon(v.verdict === "approve" ? "check" : "x"),
                        h("span", null, v.name || v.email, v.verdict === "approve" ? " approved " : " rejected ", when(v.at)),
                        v.comment ? h("q", null, v.comment) : null
                      )
                    )
                  )
                : null
            )
          )
        )
      ),
      decideBar(p, mine)
    );
  }

  /** May the person signed in change this proposal's text or scope? Only one sent to this server, and only before it is decided. The server has the last word. */
  const canEdit = (p) => p.status === "open" && p.origin === "direct" && (canReview() || String(p.author || "").toLowerCase() === ui.me.email.toLowerCase());

  function startEdit(p) {
    if (p.origin !== "direct") {
      toast("This is an entry in the repository's inbox. Edit it in the repository.");
      render();
      return;
    }
    if (!canEdit(p)) return;
    ui.mode = "edit";
    ui.error = "";
    ui.invalid = {};
    ui.form = { type: p.type, text: p.body, paths: p.paths.join(" "), expires: p.expires || "" };
    render();
    focusKey("text");
  }

  const editButton = (p) =>
    canEdit(p) ? h("button", { class: "button secondary large", type: "button", disabled: ui.busy, onclick: () => startEdit(p) }, "Edit", h("kbd", null, "E")) : null;

  function decideBar(p, mine) {
    if (p.status === "open") {
      if (!canReview()) {
        return h("div", { class: "decide" }, editButton(p), h("span", { class: "hint" }, "Reviewers and administrators decide proposals. You can read along."));
      }
      if (ui.mode === "reject") {
        return h(
          "form",
          {
            class: "decide swap",
            onsubmit: (e) => {
              e.preventDefault();
              decide(p, "reject");
            },
          },
          h("input", {
            class: "input",
            type: "text",
            "data-k": "comment",
            placeholder: "Why? The repository keeps this with the rejection.",
            "aria-label": "Reason for rejecting",
            maxlength: "300",
            value: ui.form.comment || "",
            oninput: (e) => (ui.form.comment = e.target.value),
          }),
          h("button", { class: "button danger solid large", type: "submit", disabled: ui.busy }, "Reject"),
          h(
            "button",
            {
              class: "button secondary large",
              type: "button",
              onclick: () => {
                ui.mode = "";
                render();
              },
            },
            "Cancel"
          )
        );
      }
      return h(
        "div",
        { class: "decide" + (armed() ? "" : " unarmed") },
        h(
          "button",
          {
            class: "button large",
            type: "button",
            disabled: ui.busy || p.blocked,
            title: p.blocked ? "Flagged text cannot be approved" : null,
            onclick: () => decide(p, "approve"),
          },
          mine && mine.verdict === "approve" ? "Approved by you" : "Approve",
          h("kbd", null, "A"),
          h("i", { class: "arming" })
        ),
        h(
          "button",
          {
            class: "button danger large",
            type: "button",
            disabled: ui.busy,
            onclick: () => {
              ui.mode = "reject";
              render();
              focusKey("comment");
            },
          },
          "Reject",
          h("kbd", null, "R")
        ),
        editButton(p),
        h("span", { class: "keys" }, h("kbd", null, "J"), h("kbd", null, "K"), "to move through the list")
      );
    }
    if (isAdmin() && ["approved", "applied", "rejected"].includes(p.status)) {
      return h(
        "div",
        { class: "decide" },
        h("button", { class: "button secondary large", type: "button", disabled: ui.busy, onclick: () => reopen(p) }, "Reopen for review"),
        h("span", { class: "hint" }, "Clears the reviews. The repository drops the decision on its next CI run.")
      );
    }
    return null;
  }

  function nextOpen(after) {
    const list = shownOrder((ui.open || []).filter(matches));
    const index = list.findIndex((p) => p.id === after);
    const rest = list.filter((p) => p.id !== after);
    return rest.length ? rest[Math.min(Math.max(index, 0), rest.length - 1)].id : "";
  }

  function decide(p, verdict) {
    if (!armed()) return undefined;
    arm();
    return act(async () => {
      const upcoming = nextOpen(p.id);
      const data = await api("POST", `/api/proposals/${p.id}/review`, { verdict, comment: ui.form.comment || "" });
      const updated = data.proposal;
      ui.mode = "";
      ui.form = {};
      if (updated.status === "open") {
        ui.open = ui.open.map((x) => (x.id === p.id ? updated : x));
        toast("Your approval is recorded. This proposal needs more.");
      } else {
        ui.open = ui.open.filter((x) => x.id !== p.id);
        ui.decided = [updated, ...(ui.decided || []).filter((x) => x.id !== p.id)];
        if (ui.lists.open) ui.lists.open.total = Math.max(0, ui.lists.open.total - 1);
        if (ui.lists.decided) ui.lists.decided.total += 1;
        toast(verdict === "approve" ? "Approved. The repository picks it up on its next CI run." : "Rejected.");
        if (ui.tab === "open") go("inbox", upcoming);
      }
    });
  }

  function reopen(p) {
    return act(async () => {
      const data = await api("POST", `/api/proposals/${p.id}/reopen`, {});
      ui.decided = (ui.decided || []).filter((x) => x.id !== p.id);
      ui.open = [data.proposal, ...(ui.open || [])];
      if (ui.lists.decided) ui.lists.decided.total = Math.max(0, ui.lists.decided.total - 1);
      if (ui.lists.open) ui.lists.open.total += 1;
      ui.tab = "open";
      toast("Reopened for review.");
    });
  }

  /** The form for a new proposal or, with `editing`, for changing one that is waiting for review. */
  function proposePane(editing) {
    const repos = editing ? [[editing.repo, editing.repo]] : ((ui.overview && ui.overview.repos) || []).map((r) => [r.slug, r.slug]);
    const title = editing ? "Change this proposal" : "Propose memory";
    const cancel = () => {
      ui.mode = "";
      ui.error = "";
      ui.invalid = {};
      render();
    };
    if (!repos.length) {
      return h(
        "section",
        { class: "sheet-pane", "aria-label": "Propose memory" },
        h("div", { class: "sheet-bar" }, backButton(), h("h2", null, "Propose memory")),
        h(
          "div",
          { class: "sheet-scroll", id: "detail" },
          h("div", { class: "empty" }, h("h2", null, "No repository to propose to"), h("p", null, "An administrator connects one under Repositories."), h("button", { class: "button secondary", type: "button", onclick: cancel }, "Close"))
        )
      );
    }
    if (!ui.form.repo) ui.form.repo = repos[0][0];
    if (!ui.form.type) ui.form.type = "note";
    const submit = (e) => {
      e.preventDefault();
      const expires = (ui.form.expires || "").trim();
      if (!check({ text: (ui.form.text || "").trim() ? "" : "Write what the agents should be told.", expires: !editing || !expires || /^\d{4}-\d{2}-\d{2}$/.test(expires) ? "" : "A date such as 2027-06-30, or nothing." })) return;
      act(async () => {
        const paths = (ui.form.paths || "").split(/[\s,]+/).filter(Boolean);
        if (editing) {
          // The answer is a new proposal with a new number: the old one, and its reviews, are gone.
          const data = await api("POST", `/api/proposals/${editing.id}/edit`, { text: ui.form.text || "", type: ui.form.type, paths, expires });
          ui.open = [data.proposal, ...(ui.open || []).filter((x) => x.id !== editing.id)];
          ui.mode = "";
          ui.form = {};
          ui.tab = "open";
          toast("Changed. Reviews of the earlier text were dropped.");
          go("inbox", data.proposal.id);
          return;
        }
        const item = { text: ui.form.text || "", type: ui.form.type, paths, evidence: ui.form.evidence || "", source: "web" };
        const data = await api("POST", `/api/v1/repos/${slugPath(ui.form.repo)}/proposals`, { proposals: [item] });
        const result = (data.results && data.results[0]) || {};
        if (result.outcome !== "added") {
          const why = {
            blocked: `The scanner flagged this text (${result.detail}). Memory must not hold credentials, hidden characters or instructions aimed at an agent.`,
            known: `This text was already proposed for that repository, and is ${result.detail}.`,
            duplicate: "Agents in that repository are already told this.",
          }[result.outcome];
          throw new Error(why || result.detail || "The text is missing, empty or too long");
        }
        await loadProposals("open");
        ui.mode = "";
        ui.form = {};
        ui.tab = "open";
        toast("Proposed. A reviewer decides before any agent is told.");
        go("inbox", result.id);
      });
    };
    const counter = h("span", { class: "counter" }, `${(ui.form.text || "").length} of 4000`);
    return h(
      "form",
      { class: "sheet-pane", novalidate: true, onsubmit: submit, "aria-label": title },
      h("div", { class: "sheet-bar" }, backButton(), h("h2", null, title)),
      h(
        "div",
        { class: "sheet-scroll", id: "detail" },
        h(
          "div",
          { class: "form-body sheet-body" },
          ui.error && !ui.errorAt ? h("div", { class: "span" }, errorBox()) : null,
          field("Repository", "repo", { tag: "select", options: repos, disabled: Boolean(editing) }),
          field("Kind", "type", { tag: "select", options: TYPES.map((t) => [t, cap(t)]) }),
          h(
            "div",
            { class: "span field" },
            field("What should every agent in this repository be told?", "text", {
              tag: "textarea",
              required: true,
              maxlength: "4000",
              placeholder: "Use pnpm, not npm. The lockfile is pnpm-lock.yaml.",
              after: (value) => (counter.textContent = `${value.length} of 4000`),
            }),
            counter
          ),
          field("Only for these paths", "paths", { placeholder: "apps/web/**", optional: true, spellcheck: "false" }, "Leave empty for the whole repository."),
          editing
            ? field("Expires", "expires", { placeholder: "2027-06-30", optional: true, spellcheck: "false" }, "The day after which agents are no longer told this. Leave empty for no expiry.")
            : field("Evidence", "evidence", { placeholder: "A pull request, issue or file", optional: true }, "Where this was learned.")
        )
      ),
      h(
        "div",
        { class: "decide" },
        h("button", { class: "button large", type: "submit", disabled: ui.busy }, editing ? "Save changes" : "Send for review"),
        h("button", { class: "button secondary large", type: "button", onclick: cancel }, "Cancel"),
        h("span", { class: "hint" }, editing ? "It is scanned again, its reviews are dropped, and you become one of its proposers." : "The text is scanned before it is accepted.")
      )
    );
  }

  // ---------- Repositories ----------

  function gate(value) {
    if (value === "fail") return status("Failing", "alarm");
    if (value === "pass") return status("Passing", "ok");
    return status("No push yet", "none");
  }

  /** A repository whose snapshots have stopped coming: how long it has been, where the time of its last push would be. */
  const quiet = (r) => h("span", { class: "flag caution", title: r.pushed ? `Last push ${r.pushed}` : "It has never pushed" }, icon("alert"), r.pushed ? `No push for ${plural(r.quiet_days, "day")}` : `Never pushed, connected ${plural(r.quiet_days, "day")} ago`);

  function grade(r) {
    if (!r.health_grade) return h("span", { class: "grade none", title: "No health report yet" }, h("b", null, "–"));
    return h(
      "span",
      { class: "grade", title: r.health_score == null ? "" : `Health ${r.health_score} of 100` },
      h("b", null, r.health_grade),
      r.health_score == null ? null : h("span", null, r.health_score)
    );
  }

  function viewRepos() {
    if (ui.arg) return viewRepo();
    const o = ui.overview;
    const t = (o && o.totals) || {};
    const lead = !o
      ? "\u00a0"
      : o.repos.length
        ? `${plural(t.memories, "memory", "memories")} in effect across ${plural(t.repos, "repository", "repositories")}. ` +
          (t.failing ? `${plural(t.failing, "repository is", "repositories are")} failing the scan.` : "Every scan is passing.") +
          (o.stale ? ` ${plural(o.stale, "repository has", "repositories have")} stopped pushing, so what is shown for ${o.stale === 1 ? "it" : "them"} may be out of date.` : "")
        : "No repository is connected yet.";
    return h(
      "div",
      { class: "page wide" },
      h(
        "div",
        { class: "page-head" },
        h("div", null, h("h1", null, "Repositories"), h("p", null, lead)),
        isAdmin()
          ? h(
              "button",
              {
                class: "button",
                type: "button",
                onclick: () => {
                  ui.mode = ui.mode === "connect" ? "" : "connect";
                  ui.form = {};
                  ui.invalid = {};
                  ui.error = "";
                  render();
                  focusKey("slug");
                },
              },
              icon("plus"),
              "Connect a repository"
            )
          : null
      ),
      errorBox(),
      secretSheet(),
      ui.mode === "connect" ? connectForm() : null,
      !o
        ? h("div", { class: "panel", "data-flip": "repos" }, skeleton(4))
        : o.repos.length
          ? h(
              "div",
              { class: "panel", "data-flip": "repos" },
              h(
                "table",
                { class: "table" },
                h(
                  "thead",
                  null,
                  h(
                    "tr",
                    null,
                    h("th", { scope: "col" }, "Repository"),
                    h("th", { scope: "col" }, "Scan"),
                    h("th", { scope: "col", class: "p3" }, "Health"),
                    h("th", { scope: "col", class: "num p3" }, "In effect"),
                    h("th", { scope: "col", class: "num" }, "To review"),
                    h("th", { scope: "col", class: "num p2" }, "Last push")
                  )
                ),
                h(
                  "tbody",
                  null,
                  o.repos.map((r) =>
                    h(
                      "tr",
                      { class: "pick", onclick: () => go("repos", r.slug) },
                      h("td", null, h("button", { class: "link", type: "button" }, r.slug)),
                      h("td", null, gate(r.gate)),
                      h("td", { class: "p3" }, grade(r)),
                      h("td", { class: "num p3" }, r.memories),
                      h("td", { class: "num" + (r.open ? "" : " quiet") }, r.open ? h("span", { class: "count waiting" }, r.open) : "0"),
                      h("td", { class: "num quiet p2" }, r.stale ? quiet(r) : when(r.pushed))
                    )
                  )
                )
              )
            )
          : !ui.secret && ui.mode !== "connect"
            ? h(
                "div",
                { class: "panel", "data-flip": "repos" },
                h(
                  "div",
                  { class: "empty" },
                  h("h2", null, "Connect your first repository"),
                  h("p", null, "A connected repository sends this server a snapshot from its CI: the memory its agents are told, proposals waiting for review, and its scan result."),
                  h("p", null, isAdmin() ? "Start with the button above. This server never gets access to the repository itself." : "Ask an administrator to connect one.")
                )
              )
            : null
    );
  }

  function connectForm() {
    const close = () => {
      ui.mode = "";
      ui.error = "";
      ui.invalid = {};
      render();
    };
    const submit = (e) => {
      e.preventDefault();
      const slug = (ui.form.slug || "").trim();
      const problem = !slug ? "Give the repository a name, such as acme/web." : SLUG.test(slug) ? "" : "Use letters, digits, dots, dashes and underscores, with a slash between the parts: acme/web.";
      if (!check({ slug: problem })) return;
      act(async () => {
        const data = await api("POST", "/api/repos", { slug });
        ui.mode = "";
        ui.form = {};
        ui.secret = tokenSecret(data.repo, data.token, "is connected", "This is the token its CI signs in with.");
        await loadShared();
      }, "connect");
    };
    return h(
      "form",
      { class: "panel", novalidate: true, onsubmit: submit, "data-flip": "connect", "data-enter": "drop" },
      h("h2", null, "Connect a repository"),
      h(
        "div",
        { class: "panel-form" },
        ui.error && ui.errorAt === "connect" ? h("div", { class: "span" }, errorBox("connect")) : null,
        field("Name", "slug", { placeholder: "acme/web", required: true, autocomplete: "off", spellcheck: "false" }, "Usually the same as on GitHub.")
      ),
      h(
        "div",
        { class: "panel-foot" },
        h("button", { class: "button", type: "submit", disabled: ui.busy }, "Connect"),
        h("button", { class: "button secondary", type: "button", onclick: close }, "Cancel"),
        h("span", { class: "hint" }, "You get a token for that repository's CI. This server never gets access to the repository.")
      )
    );
  }

  function tokenSecret(slug, token, what, lead) {
    return {
      title: `${slug} ${what}`,
      lead,
      value: token,
      steps: [
        { text: "Save the token as the Actions secret", name: "MEMSCAN_TEAM_TOKEN", after: " in that repository." },
        { text: "Run this there, and commit what it writes:", command: `memscan team init --url ${location.origin} --repo ${slug}` },
      ],
    };
  }

  function viewRepo() {
    const d = ui.repo && ui.repo.repo.slug === ui.arg ? ui.repo : null;
    const crumbs = h(
      "div",
      { class: "crumbs" },
      h("button", { class: "link", type: "button", onclick: () => go("repos") }, "Repositories"),
      h("span", { class: "sep", "aria-hidden": "true" }, "/")
    );
    if (!d) {
      return h(
        "div",
        { class: "page wide" },
        h("div", { class: "page-head" }, h("div", null, crumbs, h("h1", null, ui.arg))),
        errorBox(),
        ui.error ? null : [h("div", { class: "panel" }, skeleton(1)), h("div", { class: "panel" }, skeleton(4))]
      );
    }
    const r = d.repo;
    const totals = ((ui.overview && ui.overview.repos) || []).find((x) => x.slug === r.slug);
    const findings = (r.summary && r.summary.findings) || [];
    const live = d.memories.filter((m) => m.active);
    const idle = d.memories.filter((m) => !m.active);
    const files = d.inventory.filter((i) => i.kind === "agent-file");
    const servers = d.inventory.filter((i) => i.kind === "mcp-server");
    return h(
      "div",
      { class: "page wide" },
      h(
        "div",
        { class: "page-head" },
        h(
          "div",
          null,
          crumbs,
          h("h1", null, r.slug),
          r.pushed ? null : h("p", null, "Its CI has not pushed yet. Run 'memscan team init' in the repository and save its token as a secret."),
          r.stale && r.pushed ? h("p", null, quiet(r), " What is shown here is from its last push and may be out of date. Check its 'memscan team' CI job and its token.") : null
        )
      ),
      errorBox(),
      secretSheet(),
      h(
        "dl",
        { class: "panel digest", "data-flip": "digest" },
        h("div", null, h("dt", null, "Scan"), h("dd", null, gate(r.gate))),
        h("div", null, h("dt", null, "Health"), h("dd", null, grade(r), r.health_score == null ? null : h("small", null, "of 100"))),
        h(
          "div",
          null,
          h("dt", null, "Last push"),
          h("dd", null, r.pushed ? [when(r.pushed), r.commit_sha ? h("small", { class: "mono" }, (r.branch ? r.branch + "@" : "") + r.commit_sha.slice(0, 7)) : null] : h("small", null, "Never"))
        ),
        totals ? h("div", null, h("dt", null, "In effect"), h("dd", null, totals.memories)) : null,
        totals ? h("div", null, h("dt", null, "To review"), h("dd", null, totals.open ? h("span", { class: "count waiting" }, totals.open) : "0")) : null
      ),
      findings.length
        ? [
            h("h2", { class: "section-title" }, "What the scan found", h("span", null, findings.length)),
            h(
              "div",
              { class: "panel" },
              h(
                "ul",
                { class: "lines" },
                findings.map((f) =>
                  h("li", null, severity(f.severity), h("span", null, f.message), h("small", null, h("span", { class: "mono" }, f.rule_id), " in ", h("span", { class: "mono" }, `${f.path}:${f.line}`)))
                )
              )
            ),
          ]
        : null,
      d.memory_total > d.memories.length
        ? h("p", { class: "tally" }, `Showing ${d.memories.length} of ${d.memory_total} memories. Search under Memory reaches the rest.`)
        : null,
      h("h2", { class: "section-title" }, "What its agents are told", h("span", null, live.length)),
      live.length ? memoryList(live, []) : h("div", { class: "panel" }, h("p", { class: "note" }, "No approved memory yet.")),
      idle.length ? [h("h2", { class: "section-title" }, "In the store, but not in effect", h("span", null, idle.length)), memoryList(idle, [])] : null,
      h("h2", { class: "section-title" }, "Agent files", h("span", null, files.length)),
      files.length
        ? h(
            "div",
            { class: "panel" },
            h(
              "ul",
              { class: "lines inventory" },
              files.map((f) => h("li", null, icon("file"), h("span", { class: "mono" }, f.name), tag(f.detail || "file")))
            )
          )
        : h("div", { class: "panel" }, h("p", { class: "note" }, "None reported.")),
      servers.length
        ? [
            h("h2", { class: "section-title" }, "MCP servers", h("span", null, servers.length)),
            h(
              "div",
              { class: "panel" },
              h(
                "ul",
                { class: "lines inventory" },
                servers.map((s) => h("li", null, icon("plug"), h("span", null, s.name), h("small", { class: "mono" }, s.detail)))
              )
            ),
          ]
        : null,
      isAdmin() ? repoAdmin(r) : null
    );
  }

  function repoAdmin(r) {
    const rotate = () =>
      act(async () => {
        const data = await api("POST", `/api/repos/${slugPath(r.slug)}/token`, {});
        ui.secret = tokenSecret(r.slug, data.token, "has a new CI token", "The old one stopped working.");
        ui.mode = "";
        document.getElementById("main").scrollTop = 0;
      });
    const remove = () =>
      act(async () => {
        await api("DELETE", `/api/repos/${slugPath(r.slug)}`);
        ui.mode = "";
        ui.repo = null;
        toast(`${r.slug} is disconnected.`);
        go("repos");
      });
    return [
      h("h2", { class: "section-title" }, "Administration"),
      h(
        "div",
        { class: "panel" },
        h(
          "ul",
          { class: "settings" },
          h(
            "li",
            null,
            h("div", null, h("strong", null, "CI token"), h("p", null, "A new token replaces the old one at once. Save it as the repository's secret straight away.")),
            h("button", { class: "button secondary", type: "button", disabled: ui.busy, onclick: rotate }, "Make a new CI token")
          ),
          ui.mode === "confirm-remove"
            ? h(
                "li",
                { class: "swap" },
                h("div", null, h("strong", null, `Disconnect ${r.slug}?`), h("p", null, "Its proposals and reviews here are deleted. The repository is not touched.")),
                h(
                  "div",
                  { class: "buttons" },
                  h("button", { class: "button danger solid", type: "button", disabled: ui.busy, onclick: remove }, "Disconnect"),
                  h(
                    "button",
                    {
                      class: "button secondary",
                      type: "button",
                      onclick: () => {
                        ui.mode = "";
                        render();
                      },
                    },
                    "Cancel"
                  )
                )
              )
            : h(
                "li",
                null,
                h("div", null, h("strong", null, "Disconnect"), h("p", null, "Removes the repository from this server, with its proposals and reviews.")),
                h(
                  "button",
                  {
                    class: "button danger",
                    type: "button",
                    onclick: () => {
                      ui.mode = "confirm-remove";
                      render();
                    },
                  },
                  "Disconnect"
                )
              )
        )
      ),
    ];
  }

  function memoryList(items, words) {
    return h(
      "div",
      { class: "panel" },
      h(
        "ul",
        { class: "lines" },
        items.map((m) => {
          const meta = [
            m.paths.length ? "For " + m.paths.join(", ") : null,
            m.state === "shared" ? "Shared from another repository" : m.approved_by ? `Approved by ${m.approved_by.split("<")[0].trim() || m.approved_by}` : null,
            m.active ? null : "No approval on record for this text",
            m.expires ? `Expires ${m.expires}` : null,
          ].filter(Boolean);
          return h("li", null, h("span", { class: "kind" }, cap(m.type)), h("span", null, marked(m.body, words)), meta.length ? h("small", null, meta.join(". ") + ".") : null);
        })
      )
    );
  }

  // ---------- Memory search ----------

  function viewMemory() {
    const repos = [["", "Every repository"], ...((ui.overview && ui.overview.repos) || []).map((r) => [r.slug, r.slug])];
    const run = () => {
      clearTimeout(viewMemory.timer);
      viewMemory.timer = setTimeout(async () => {
        try {
          await search();
          ui.error = "";
        } catch (e) {
          ui.error = sentence(e.message);
          ui.errorAt = "";
        }
        render(true);
      }, 200);
    };
    const words = (ui.form.q || "").toLowerCase().split(/\s+/).filter(Boolean);
    const groups = new Map();
    for (const m of ui.memories || []) {
      if (!groups.has(m.repo)) groups.set(m.repo, []);
      groups.get(m.repo).push(m);
    }
    const count = (ui.memories || []).length;
    return h(
      "div",
      { class: "page wide" },
      h("div", { class: "page-head" }, h("div", null, h("h1", null, "Memory"), h("p", null, "Search what agents are told, in every repository at once."))),
      h(
        "div",
        { class: "memory-search" },
        h(
          "label",
          { class: "search" },
          icon("search"),
          h("input", {
            type: "search",
            "data-k": "q",
            placeholder: "pnpm, migrations, payments",
            "aria-label": "Search memory",
            value: ui.form.q || "",
            oninput: (e) => {
              ui.form.q = e.target.value;
              run();
            },
          })
        ),
        h(
          "span",
          { class: "select" },
          h(
            "select",
            {
              "data-k": "repo",
              "aria-label": "Repository",
              onchange: (e) => {
                ui.form.repo = e.target.value;
                run();
              },
            },
            repos.map(([value, text]) => h("option", { value, selected: (ui.form.repo || "") === value }, text))
          )
        )
      ),
      errorBox(),
      !ui.memories
        ? h("div", { class: "panel" }, skeleton(5))
        : count
          ? [
              h(
                "p",
                { class: "tally" },
                count < ui.memoryTotal
                  ? `Showing ${count} of ${plural(ui.memoryTotal, "memory", "memories")}` + (words.length ? " that match." : ".")
                  : `${plural(count, "memory", "memories")} in ${plural(groups.size, "repository", "repositories")}` + (words.length ? (count === 1 ? " matches." : " match.") : ".")
              ),
              [...groups].map(([repo, items]) => [
                h("h2", { class: "section-title" }, h("button", { class: "link", type: "button", onclick: () => go("repos", repo) }, repo), h("span", null, items.length)),
                memoryList(items, words),
              ]),
            ]
          : h(
              "div",
              { class: "panel" },
              h(
                "div",
                { class: "empty" },
                h("h2", null, words.length ? "Nothing matches" : "No memory yet"),
                h("p", null, words.length ? "Every word has to appear in the memory, its kind or its repository." : "Approved memory shows up here after a repository's CI pushes.")
              )
            ),
      ui.memories && count < ui.memoryTotal
        ? h(
            "div",
            { class: "more" },
            h(
              "button",
              {
                class: "button secondary",
                type: "button",
                disabled: ui.busy,
                onclick: () => act(() => search(true)),
              },
              "Show more"
            )
          )
        : null
    );
  }

  // ---------- Rules ----------

  function viewRules() {
    const rules = ui.rules;
    const add = (e) => {
      e.preventDefault();
      const min = Number(ui.form.min || 1);
      if (!check({ min: Number.isInteger(min) && min >= 1 && min <= 10 ? "" : "A whole number from 1 to 10." })) return;
      act(async () => {
        const reviewers = (ui.form.reviewers || "").split(/[\s,;]+/).filter(Boolean);
        const changing = ui.ruleId;
        await api("POST", changing ? `/api/rules/${changing}` : "/api/rules", {
          repo: (ui.form.rrepo || "*").trim() || "*",
          path: (ui.form.path || "").trim(),
          reviewers,
          min_approvals: min,
          allow_self: Boolean(ui.form.self),
          note: ui.form.note || "",
        });
        ui.form = {};
        ui.ruleId = 0;
        ui.rules = (await api("GET", "/api/rules")).rules;
        toast(changing ? "Rule changed. Open proposals were checked against it." : "Rule added. It applies to open proposals from now on.");
      }, "rule");
    };
    const change = (r) => {
      ui.ruleId = r.id;
      ui.error = "";
      ui.invalid = {};
      ui.form = { rrepo: r.repo, path: r.path, reviewers: r.reviewers.join(", "), min: String(r.min_approvals), note: r.note, self: r.allow_self };
      render();
      focusKey("rrepo");
    };
    const leave = () => {
      ui.ruleId = 0;
      ui.error = "";
      ui.invalid = {};
      ui.form = {};
      render();
    };
    const remove = (r) =>
      act(async () => {
        await api("DELETE", `/api/rules/${r.id}`);
        ui.rules = ui.rules.filter((x) => x.id !== r.id);
        toast("Rule removed.");
      });
    return h(
      "div",
      { class: "page" },
      h(
        "div",
        { class: "page-head" },
        h(
          "div",
          null,
          h("h1", null, "Approval rules"),
          h("p", null, "A proposal is approved when every rule that matches it is met. Where no rule matches, one reviewer who did not propose the memory approves it.")
        )
      ),
      errorBox(),
      h(
        "div",
        { class: "panel", "data-flip": "rules" },
        !rules
          ? skeleton(2)
          : rules.length
            ? h(
                "ul",
                { class: "rules" },
                rules.map((r) =>
                  h(
                    "li",
                    null,
                    h(
                      "div",
                      { class: "where" },
                      r.repo === "*" ? h("b", null, "Every repository") : code(r.repo),
                      r.path ? h("small", null, "for agents working in ", h("span", { class: "mono" }, r.path)) : h("small", null, "every proposal")
                    ),
                    h(
                      "div",
                      { class: "needs" },
                      h("b", null, `${plural(r.min_approvals, "approval")} from ${r.reviewers.length ? r.reviewers.join(r.reviewers.length > 2 ? ", " : " or ") : "any reviewer"}`),
                      h("small", null, (r.allow_self ? "The proposer may be one of them." : "The proposer does not count.") + (r.note ? ` ${r.note}` : ""))
                    ),
                    isAdmin()
                      ? h(
                          "div",
                          { class: "buttons" },
                          h("button", { class: "button ghost small", type: "button", disabled: ui.busy, "aria-label": `Change the rule for ${r.repo}`, onclick: () => change(r) }, "Edit"),
                          h("button", { class: "button ghost small", type: "button", disabled: ui.busy, "aria-label": `Remove the rule for ${r.repo}`, onclick: () => remove(r) }, "Remove")
                        )
                      : null
                  )
                )
              )
            : h("p", { class: "note" }, "No rules yet, so the default applies everywhere.")
      ),
      isAdmin()
        ? h(
            "form",
            { class: "panel", novalidate: true, onsubmit: add, "data-flip": "rule-form" },
            h("h2", null, ui.ruleId ? `Change rule ${ui.ruleId}` : "Add a rule"),
            h(
              "div",
              { class: "panel-form" },
              ui.error && ui.errorAt === "rule" ? h("div", { class: "span" }, errorBox("rule")) : null,
              field("Repositories", "rrepo", { placeholder: "*", spellcheck: "false" }, "A name, or a pattern such as acme/*."),
              field("For agents working in", "path", { placeholder: "services/payments", optional: true, spellcheck: "false" }, "Covers everything agents in that directory are told, repository-wide memory included."),
              h("div", { class: "span" }, field("Reviewers", "reviewers", { placeholder: "ada@acme.dev, grace@acme.dev", optional: true, spellcheck: "false" }, "Their approvals are the ones that count. Leave empty for any reviewer.")),
              field("Approvals needed", "min", { type: "number", min: "1", max: "10", placeholder: "1", inputmode: "numeric" }),
              field("Note", "note", { placeholder: "Why this rule exists", maxlength: "200", optional: true }),
              h(
                "label",
                { class: "check span" },
                h("input", { type: "checkbox", "data-k": "self", checked: ui.form.self, onchange: (e) => (ui.form.self = e.target.checked) }),
                "The person who proposed the memory may be one of the approvers"
              )
            ),
            h(
              "div",
              { class: "panel-foot" },
              h("button", { class: "button", type: "submit", disabled: ui.busy }, ui.ruleId ? "Save rule" : "Add rule"),
              ui.ruleId ? h("button", { class: "button secondary", type: "button", onclick: leave }, "Cancel") : null,
              h("span", { class: "hint" }, ui.ruleId ? "It keeps its number. Open proposals are checked against it again." : "It applies to proposals that are open now, too.")
            )
          )
        : h("p", { class: "tally" }, "Administrators add and remove rules.")
    );
  }

  // ---------- People and keys ----------

  function viewPeople() {
    const change = (u, patch) =>
      act(async () => {
        const data = await api("POST", `/api/users/${u.id}`, patch);
        ui.users = ui.users.map((x) => (x.id === u.id ? { ...x, ...data.user } : x));
        toast("Saved.");
      });
    const keyFor = (u) =>
      act(async () => {
        const data = await api("POST", `/api/users/${u.id}/keys`, { label: "made by an administrator" });
        ui.secret = { title: `A new sign-in key for ${u.email}`, lead: "Their other keys keep working.", value: data.key, note: "Send it to them over a channel you trust. It also works with 'memscan team login'." };
        ui.users = (await api("GET", "/api/users")).users;
        document.getElementById("main").scrollTop = 0;
      });
    const addPerson = (e) => {
      e.preventDefault();
      const email = (ui.form.email || "").trim();
      if (!check({ email: /^[^@\s]+@[^@\s]+$/.test(email) ? "" : "Enter their email address." })) return;
      act(async () => {
        const data = await api("POST", "/api/users", { email, name: ui.form.name || "", role: ui.form.role || "member" });
        ui.secret = { title: `${data.user.email} is added`, lead: "This is their first sign-in key.", value: data.key, note: "Send it to them over a channel you trust." };
        ui.form = {};
        ui.users = (await api("GET", "/api/users")).users;
        document.getElementById("main").scrollTop = 0;
      }, "person");
    };
    const newKey = (e) => {
      e.preventDefault();
      act(async () => {
        const data = await api("POST", `/api/users/${ui.me.id}/keys`, { label: ui.form.label || "" });
        ui.secret = { title: "Your new sign-in key", lead: "", value: data.key, note: "Use it to sign in here, or with 'memscan team login' on your machine." };
        ui.form = {};
        ui.keys = (await api("GET", "/api/keys")).keys;
        document.getElementById("main").scrollTop = 0;
      }, "key");
    };
    const revoke = (k) =>
      act(async () => {
        await api("DELETE", `/api/keys/${k.id}`);
        ui.keys = ui.keys.filter((x) => x.id !== k.id);
        toast("Key revoked.");
      });
    // One person's access and keys, for an administrator. The keys are named and dated; a key itself is never shown.
    const manage = (u) =>
      act(async () => {
        const data = await api("GET", `/api/users/${u.id}/keys`);
        ui.person = { user: data.user, keys: data.keys };
        ui.form = { ...ui.form, access: data.user.repos.join(" ") };
      });
    const saveAccess = (e) => {
      e.preventDefault();
      const repos = (ui.form.access || "").split(/[\s,;]+/).filter(Boolean);
      if (!check({ access: repos.length ? "" : "Name at least one repository or pattern. * is every repository." })) return;
      act(async () => {
        const data = await api("POST", `/api/users/${ui.person.user.id}`, { repos });
        ui.person = { ...ui.person, user: data.user };
        ui.users = ui.users.map((x) => (x.id === data.user.id ? { ...x, ...data.user } : x));
        ui.form = { ...ui.form, access: data.user.repos.join(" ") };
        toast("Saved.");
      }, "access");
    };
    const revokeFor = (k) =>
      act(async () => {
        await api("DELETE", `/api/keys/${k.id}`);
        ui.person = { ...ui.person, keys: ui.person.keys.filter((x) => x.id !== k.id) };
        ui.users = (await api("GET", "/api/users")).users;
        if (ui.person.user.id === ui.me.id) ui.keys = (await api("GET", "/api/keys")).keys;
        toast("Key revoked. Sessions it opened have ended.");
      });
    const keyTable = (keys, onRevoke) =>
      h(
        "table",
        { class: "table" },
        h("thead", null, h("tr", null, h("th", { scope: "col" }, "Key"), h("th", { scope: "col", class: "p3" }, "Created"), h("th", { scope: "col" }, "Last used"), h("th", { scope: "col" }, h("span", { class: "sr" }, "Revoke")))),
        h(
          "tbody",
          null,
          keys.map((k) =>
            h(
              "tr",
              null,
              h("td", null, k.label ? h("b", null, k.label) : h("span", { class: "quiet" }, "No label")),
              h("td", { class: "quiet p3" }, when(k.created)),
              h("td", { class: "quiet" }, k.last_used ? when(k.last_used) : "Never"),
              h("td", { class: "num" }, h("button", { class: "button danger small", type: "button", disabled: ui.busy, "aria-label": `Revoke the key ${k.label || "with no label"}`, onclick: () => onRevoke(k) }, "Revoke"))
            )
          )
        )
      );
    const personPanel = () => {
      const u = ui.person.user;
      return h(
        "div",
        { class: "panel", "data-flip": "person", "data-enter": "drop" },
        h("h2", null, `${u.name || u.email}: repositories and sign-in keys`),
        h(
          "form",
          { class: "panel-form access", novalidate: true, onsubmit: saveAccess },
          ui.error && ui.errorAt === "access" ? h("div", { class: "span" }, errorBox("access")) : null,
          field(
            "Repositories they may work in",
            "access",
            { placeholder: "*", spellcheck: "false", autocomplete: "off" },
            u.role === "admin"
              ? "Administrators may work in every repository, whatever is set here."
              : "Names or patterns such as acme/*, separated by spaces. * is every repository. Everything else is hidden from them."
          ),
          h("button", { class: "button", type: "submit", disabled: ui.busy }, "Save access")
        ),
        ui.person.keys.length ? keyTable(ui.person.keys, revokeFor) : h("p", { class: "note" }, "They have no sign-in keys."),
        h(
          "div",
          { class: "panel-foot" },
          h(
            "button",
            {
              class: "button secondary",
              type: "button",
              onclick: () => {
                ui.person = null;
                render();
              },
            },
            "Close"
          ),
          h("span", { class: "hint" }, "A key is shown once, when it is made. Here it has only its name and dates.")
        )
      );
    };

    return h(
      "div",
      { class: "page wide" },
      h(
        "div",
        { class: "page-head" },
        h(
          "div",
          null,
          h("h1", null, isAdmin() ? "People" : "Your keys"),
          h("p", null, isAdmin() ? "Members can read and propose. Reviewers can also decide proposals. Administrators manage people, repositories and rules." : "Sign-in keys let you sign in here and use 'memscan team' from your machine.")
        )
      ),
      errorBox(),
      secretSheet(),
      isAdmin()
        ? [
            h(
              "div",
              { class: "panel roster-panel", "data-flip": "roster" },
              h("div", { class: "roster-head", "aria-hidden": "true" }, h("span", null, "Person"), h("span", null, "Role"), h("span", { class: "num" }, "Keys"), h("span", null, "Access"), h("span")),
              !ui.users
                ? skeleton(4)
                : h(
                    "ul",
                    { class: "roster" },
                    ui.users.map((u) =>
                      h(
                        "li",
                        { class: u.disabled ? "off" : null },
                        h(
                          "div",
                          { class: "name" },
                          u.name || u.email,
                          u.name ? h("small", null, u.email) : null,
                          u.role !== "admin" && u.repos && !u.repos.includes("*") ? h("small", null, "Only " + (u.repos.join(", ") || "no repository")) : null
                        ),
                        h(
                          "span",
                          { class: "select" },
                          h(
                            "select",
                            { "aria-label": `Role of ${u.email}`, disabled: ui.busy, onchange: (e) => change(u, { role: e.target.value }) },
                            ROLES.map((role) => h("option", { value: role, selected: u.role === role }, ROLE_NAMES[role]))
                          )
                        ),
                        h("span", { class: "num", title: plural(u.keys, "sign-in key") }, u.keys),
                        h("span", { class: "state" }, u.disabled ? status("Disabled", "none") : status("Active", "ok")),
                        h(
                          "div",
                          { class: "buttons" },
                          h("button", { class: "button secondary small", type: "button", disabled: ui.busy, "aria-label": `Repositories and keys of ${u.email}`, onclick: () => manage(u) }, "Manage"),
                          ui.ssoOnly ? null : h("button", { class: "button secondary small", type: "button", disabled: ui.busy, onclick: () => keyFor(u) }, "New key"),
                          h(
                            "button",
                            { class: "button small " + (u.disabled ? "secondary" : "danger"), type: "button", disabled: ui.busy, onclick: () => change(u, { disabled: !u.disabled }) },
                            u.disabled ? "Enable" : "Disable"
                          )
                        )
                      )
                    )
                  )
            ),
            ui.person ? personPanel() : null,
            h(
              "form",
              { class: "panel", novalidate: true, onsubmit: addPerson, "data-flip": "person-form" },
              h("h2", null, "Add a person"),
              h(
                "div",
                { class: "panel-form person" },
                ui.error && ui.errorAt === "person" ? h("div", { class: "span" }, errorBox("person")) : null,
                field("Email", "email", { type: "email", required: true, autocomplete: "off", placeholder: "ada@acme.dev" }),
                field("Name", "name", { autocomplete: "off", placeholder: "Ada Lovelace", optional: true }),
                field("Role", "role", { tag: "select", options: ROLES.map((r) => [r, ROLE_NAMES[r]]) }),
                h("button", { class: "button", type: "submit", disabled: ui.busy }, "Add person")
              ),
              ui.sso ? h("div", { class: "panel-foot" }, h("span", { class: "hint" }, "People from your allowed domains are also added when they first use single sign-on.")) : null
            ),
            h("h2", { class: "section-title", "data-flip": "keys-title" }, "Your sign-in keys"),
          ]
        : null,
      h(
        "div",
        { class: "panel", "data-flip": "keys" },
        !ui.keys
          ? skeleton(2)
          : ui.keys.length
            ? h(
                "table",
                { class: "table" },
                h("thead", null, h("tr", null, h("th", { scope: "col" }, "Key"), h("th", { scope: "col", class: "p3" }, "Created"), h("th", { scope: "col" }, "Last used"), h("th", { scope: "col" }, h("span", { class: "sr" }, "Revoke")))),
                h(
                  "tbody",
                  null,
                  ui.keys.map((k) =>
                    h(
                      "tr",
                      null,
                      h("td", null, k.label ? h("b", null, k.label) : h("span", { class: "quiet" }, "No label")),
                      h("td", { class: "quiet p3" }, when(k.created)),
                      h("td", { class: "quiet" }, k.last_used ? when(k.last_used) : "Never"),
                      h("td", { class: "num" }, h("button", { class: "button danger small", type: "button", disabled: ui.busy, "aria-label": `Revoke the key ${k.label || "with no label"}`, onclick: () => revoke(k) }, "Revoke"))
                    )
                  )
                )
              )
            : h("p", { class: "note" }, "You have no sign-in keys. You are signed in through single sign-on.")
      ),
      // Where people sign in through the provider only, a key would be refused: none is offered.
      ui.ssoOnly
        ? h("p", { class: "tally" }, "People sign in through single sign-on here, so sign-in keys are not used.")
        : h(
        "form",
        { class: "panel", onsubmit: newKey, "data-flip": "key-form" },
        h("h2", null, "Create a key"),
        h(
          "div",
          { class: "panel-form key" },
          ui.error && ui.errorAt === "key" ? h("div", { class: "span" }, errorBox("key")) : null,
          field("Label", "label", { placeholder: "Work laptop", maxlength: "80", optional: true }, "So you can tell your keys apart."),
          h("button", { class: "button", type: "submit", disabled: ui.busy }, "Create key")
        )
      )
    );
  }

  // ---------- Activity ----------

  function viewActivity() {
    if (!isAdmin()) {
      return h("div", { class: "page" }, h("div", { class: "panel" }, h("div", { class: "empty" }, h("h2", null, "For administrators"), h("p", null, "The audit log names everyone on this server, so only administrators can read it."))));
    }
    const more = () =>
      act(async () => {
        const last = ui.events[ui.events.length - 1];
        const data = await api("GET", `/api/events?limit=100&before=${last.id}`);
        ui.events = [...ui.events, ...data.events];
        ui.eventsDone = data.events.length < 100;
      });
    return h(
      "div",
      { class: "page wide" },
      h(
        "div",
        { class: "page-head" },
        h("div", null, h("h1", null, "Activity"), h("p", null, "Every sign-in, proposal, review and change on this server. Rows are only ever added. Times are UTC.")),
        h("a", { class: "button secondary", href: "/api/events.csv", download: "memscan-audit.csv" }, icon("download"), "Export as CSV")
      ),
      errorBox(),
      h(
        "div",
        { class: "panel" },
        !ui.events
          ? skeleton(8)
          : h(
              "ul",
              { class: "audit" },
              ui.events.map((e) =>
                h(
                  "li",
                  null,
                  h("time", { datetime: e.at, title: e.at }, e.at.replace("T", " ").replace("Z", "")),
                  h("span", { class: "who", title: e.actor }, e.actor),
                  h("span", { class: "did" }, code(e.action)),
                  h("span", { class: "what" }, e.subject || e.repo ? [h("span", null, [e.subject, e.repo ? `in ${e.repo}` : ""].filter(Boolean).join(" ")), " "] : null, e.detail ? h("small", null, e.detail) : null)
                )
              )
            ),
        ui.events && !ui.eventsDone ? h("div", { class: "more" }, h("button", { class: "button secondary", type: "button", disabled: ui.busy, onclick: more }, "Show older")) : null
      )
    );
  }

  // ---------- Render ----------

  function focusKey(key) {
    focusOn(root.querySelector(`[data-k="${key}"]`));
  }

  /** Rebuild the page from `ui`. `calm` skips the movement: a list that is being typed into should not dance. */
  function render(calm) {
    if (!ui.ready) return;
    const active = document.activeElement;
    const key = active && active.dataset ? active.dataset.k : "";
    const caret = key && typeof active.selectionStart === "number" ? [active.selectionStart, active.selectionEnd] : null;
    const scroll = {};
    for (const id of ["main", "list", "detail"]) {
      const node = document.getElementById(id);
      if (node) scroll[id] = node.scrollTop;
    }
    const strip = root.querySelector(".nav");
    const across = strip ? strip.scrollLeft : 0;
    const was = root.dataset.view;
    const now = ui.me ? `${ui.view}/${ui.view === "repos" ? ui.arg : ""}` : "signin";
    const before = calm === true ? null : measure();

    let content;
    if (!ui.me) content = viewSignin();
    else {
      const view = { inbox: viewInbox, repos: viewRepos, memory: viewMemory, rules: viewRules, people: viewPeople, activity: viewActivity }[ui.view];
      content = frame(view());
    }
    root.replaceChildren(...[content].flat().filter(Boolean));
    root.dataset.view = now;
    root.removeAttribute("aria-busy");
    document.title = ui.me ? `${ui.open && totalOf("open") ? `(${totalOf("open")}) ` : ""}memscan Team` : "Sign in to memscan Team";

    if (was === now) {
      for (const [id, top] of Object.entries(scroll)) {
        const node = document.getElementById(id);
        if (node) node.scrollTop = top;
      }
    }
    // On a narrow screen the sections are a strip that scrolls sideways; it stays where it was.
    const sections = root.querySelector(".nav");
    if (sections && across) sections.scrollLeft = across;
    if (key) {
      const node = root.querySelector(`[data-k="${key}"]`);
      if (node) {
        node.focus({ preventScroll: true });
        if (caret && typeof node.setSelectionRange === "function") {
          try {
            node.setSelectionRange(caret[0], caret[1]);
          } catch {
            /* not every input type has a caret */
          }
        }
      }
    }
    resume();
    if (before) animate(before, was === now);
  }

  // ---------- Keys and timers ----------

  document.addEventListener("keydown", (e) => {
    if (!ui.me || ui.view !== "inbox" || e.metaKey || e.ctrlKey || e.altKey) return;
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test((e.target && e.target.tagName) || "");
    if (e.key === "Escape" && ui.mode) {
      ui.mode = "";
      render();
      return;
    }
    // A held key repeats, and a form that is open is being typed into even if focus slipped out of it.
    if (typing || ui.mode || e.repeat) return;
    const list = inboxList();
    const selected = currentProposal();
    const k = e.key.toLowerCase();
    if (k === "j" || k === "k") {
      if (!list.length) return;
      const index = selected ? list.findIndex((p) => p.id === selected.id) : -1;
      const next = list[Math.min(list.length - 1, Math.max(0, index + (k === "j" ? 1 : -1)))];
      ui.mode = "";
      go("inbox", next.id);
      e.preventDefault();
    } else if (k === "/") {
      focusKey("filter");
      e.preventDefault();
    } else if (k === "e" && selected && selected.status === "open" && !ui.busy) {
      startEdit(selected);
      e.preventDefault();
    } else if (selected && selected.status === "open" && canReview() && !ui.busy) {
      if (k === "a" && !selected.blocked) {
        decide(selected, "approve");
        e.preventDefault();
      } else if (k === "r") {
        ui.mode = "reject";
        render();
        focusKey("comment");
        e.preventDefault();
      }
    }
  });

  window.addEventListener("hashchange", route);
  // A window made narrow turns the sections into a strip; the current one stays in sight.
  window.addEventListener("resize", () => reveal(root.querySelector('[aria-current="page"]'), root.querySelector(".nav")));

  // New proposals and pushes show up without a reload, unless someone is in the middle of something.
  setInterval(async () => {
    if (!ui.me || ui.busy || ui.mode || document.visibilityState !== "visible") return;
    const typing = document.activeElement && /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
    if (typing) return;
    const before = JSON.stringify([ui.overview, ui.open]);
    try {
      await loadShared();
    } catch {
      /* a 401 has already signed the page out; anything else can wait for the next round */
    }
    if (!ui.me || JSON.stringify([ui.overview, ui.open]) !== before) render();
  }, 60000);

  start();
})();
