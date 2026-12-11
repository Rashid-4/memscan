/* memscan console. No framework and no innerHTML: every piece of memory text reaches the page through
   textContent, because that text is exactly what this tool treats as hostile. */
(() => {
  "use strict";

  const root = document.getElementById("app");
  const TYPES = ["warning", "convention", "workflow", "decision", "fact", "preference", "reference", "note"];
  const TYPE_TITLES = {
    warning: "Warnings",
    convention: "Conventions",
    workflow: "Workflows",
    decision: "Decisions",
    fact: "Facts",
    preference: "Preferences",
    reference: "References",
    note: "Notes",
  };
  const VIEWS = [
    ["inbox", "Inbox"],
    ["memory", "Memory"],
    ["agents", "Agents"],
    ["health", "Health"],
    ["history", "History"],
  ];

  const ui = {
    state: null,
    view: "inbox",
    selected: { inbox: null, memory: null },
    picked: false, // on a narrow screen: whether the sheet is showing, or the list
    filter: "",
    mode: "", // "", "edit", "reject", "retire"
    draft: null, // what is typed into the edit form, kept across a failed save
    openFile: "",
    busy: false,
    error: "",
    toast: "",
  };

  // ---------- DOM ----------

  function h(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === false || value == null) continue;
      if (key === "class") node.className = value;
      else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else if (key === "value") node.value = value;
      else node.setAttribute(key, value === true ? "" : value);
    }
    for (const child of children.flat(Infinity)) {
      if (child == null || child === false) continue;
      node.append(child.nodeType ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  // Icons are constant shapes in index.html; this only ever points at one of them by a name written here.
  const SVG = document.getElementById("icons").namespaceURI;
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
  const flag = (text, tone) => h("span", { class: "flag " + tone }, icon("alert"), text);
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;
  const cap = (text) => String(text).charAt(0).toUpperCase() + String(text).slice(1);
  const SEVERITY_TONE = { critical: "solid", high: "alarm", medium: "caution" };
  const sev = (level) => tag(level, SEVERITY_TONE[level] || "");

  function person(value) {
    const text = String(value || "");
    return text.split("<")[0].trim() || text || "unknown";
  }

  function tokens(text) {
    return Math.ceil((text || "").length / 4);
  }

  // The title the store sends is cut at a fixed length. The row cuts at its own width instead.
  function rowTitle(entry) {
    if (!String(entry.title).endsWith("…")) return entry.title;
    const line = String(entry.body || "").split("\n").map((l) => l.trim()).find(Boolean);
    return line && line.startsWith(entry.title.slice(0, -1)) ? line : entry.title;
  }

  // ---------- Motion ----------
  // The page is rebuilt on every change, so movement is worked out afterwards: where something was before
  // the rebuild, where it is now, and a short animation from the one to the other (transform and opacity
  // only). Nothing here decides anything; with reduced motion asked for, none of it runs.

  const EASE = "cubic-bezier(0.22, 0.8, 0.24, 1)";
  const still = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
  const shown = { detail: "", at: -1, waiting: null, mode: "", filter: "", openFile: "" };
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
        if (node.dataset.enter) play(node, ENTER[node.dataset.enter], { duration: 160 }, `[data-flip="${key}"]`);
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
    // Only a row that was decided leaves like this. Another filter is another list.
    if (!sameList) return;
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
    document.body.append(node);
    const done = () => node.remove();
    node.animate([{ opacity: 1, transform: "none" }, { opacity: 0, transform: "translateX(-24px)" }], { duration: 150, easing: "cubic-bezier(0.5, 0, 1, 1)" }).finished.then(done, done);
  }

  function detailKey() {
    const kind = ui.view === "inbox" || ui.view === "memory" ? ui.view : "";
    return kind && ui.selected[kind] ? `${kind}:${ui.selected[kind]}:${ui.mode === "edit" ? "edit" : ""}` : "";
  }

  /** Everything that follows from what the last rebuild changed. Runs after every render. */
  function animate(before, same) {
    // Bring what is current into view first, so that what follows is measured where it ends up.
    const key = detailKey();
    const rows = [...root.querySelectorAll(".row")];
    const at = rows.findIndex((row) => row.getAttribute("aria-selected") === "true");
    const turned = same && key && key !== shown.detail;
    // The 40 px is the name of the group, which stays at the top of the list while its rows scroll.
    if (turned && at >= 0) reveal(rows[at], document.getElementById("list"), 40);
    if (!same) reveal(root.querySelector('[aria-current="page"]'), root.querySelector(".nav"));
    settle(before, same, same && shown.filter === ui.filter);
    shown.filter = ui.filter;

    // What is on the sheet changed: the new one comes in from the direction the list moved.
    if (turned) {
      const from = shown.at < 0 || at < 0 ? 0 : at > shown.at ? 10 : at < shown.at ? -10 : 0;
      play(root.querySelector(".sheet-body"), [{ opacity: 0, transform: `translateY(${from}px)` }, { opacity: 1, transform: "none" }], { duration: 190 }, ".sheet-body");
    }
    shown.detail = key;
    shown.at = at;

    // A different page, or the first one: it arrives once, as a whole.
    if (!same) {
      const first = root.querySelector(".page") ? ".page" : ".split";
      play(root.querySelector(first), ENTER.fade, { duration: 140 }, first);
    }

    // The number of proposals waiting changed: the new figure rolls in, down when fewer, up when more.
    const waiting = ui.state.inbox.length;
    if (shown.waiting !== null && waiting !== shown.waiting) {
      const from = waiting < shown.waiting ? -7 : 7;
      for (const node of root.querySelectorAll(".tick")) play(node, [{ opacity: 0, transform: `translateY(${from}px)` }, { opacity: 1, transform: "none" }], { duration: 240 }, ".tick");
    }
    shown.waiting = waiting;

    // A form opened where the buttons were.
    if (same && ui.mode !== shown.mode && (ui.mode === "reject" || ui.mode === "retire")) play(root.querySelector(".swap"), ENTER.rise, { duration: 160 }, ".swap");
    shown.mode = ui.mode;

    // A file opened: its arrow turns to point at what it opened.
    if (same && ui.openFile && ui.openFile !== shown.openFile) {
      play(root.querySelector('[aria-expanded="true"] .icon'), [{ transform: "rotate(0deg)" }, { transform: "rotate(90deg)" }], { duration: 180 }, '[aria-expanded="true"] .icon');
    }
    shown.openFile = ui.openFile;

    if (ui.toast && toast.fresh) {
      toast.fresh = false;
      play(root.querySelector(".toast"), [{ opacity: 0, transform: "translateY(10px) scale(0.98)" }, { opacity: 1, transform: "none" }], { duration: 220 }, ".toast");
    }
  }

  // ---------- Transport ----------

  function httpTransport() {
    // The session token arrives in the URL fragment, which browsers never send to a server or log.
    function takeToken() {
      const match = location.hash.match(/t=([\w-]+)/);
      if (!match) return false;
      sessionStorage.setItem("memscan-token", match[1]);
      history.replaceState(null, "", location.pathname);
      return true;
    }
    takeToken();
    window.addEventListener("hashchange", () => {
      if (takeToken()) start();
    });
    async function call(path, body) {
      const headers = { "X-Memscan-Token": sessionStorage.getItem("memscan-token") || "" };
      if (body) headers["Content-Type"] = "application/json";
      const res = await fetch("api/" + path, {
        method: body ? "POST" : "GET",
        headers,
        body: body ? JSON.stringify(body) : undefined,
      });
      let data = null;
      try {
        data = await res.json();
      } catch (e) {
        throw new Error("The console server did not answer. Is 'memscan console' still running?");
      }
      if (!data.ok) throw new Error(data.error || "The request failed.");
      return data.state;
    }
    return { load: () => call("state"), act: (action, body) => call(action, body), live: true };
  }

  // The same app runs as a demo on the website, against a snapshot produced by the real store.
  function demoTransport(url) {
    let state = null;
    const stamp = () => new Date().toISOString().slice(0, 19) + "Z";
    function log(decision, entry, reason) {
      state.decisions.unshift({ at: stamp(), by: state.me, decision, id: entry.id, reason: reason || "", source: entry.source });
    }
    function find(id) {
      const entry = [...state.inbox, ...state.approved].find((e) => e.id === id);
      if (!entry) throw new Error("That memory is no longer here.");
      return entry;
    }
    function reload(entry, sign) {
      for (const agent of state.agents) {
        if (!entry.paths.length && (!entry.agents.length || entry.agents.includes(agent.id))) {
          agent.tokens = Math.max(0, agent.tokens + sign * (tokens(entry.body) + 1));
        }
      }
    }
    const actions = {
      approve(body) {
        const entry = find(body.id);
        if (entry.blocked) throw new Error(entry.id + " has findings that block approval; edit or reject it.");
        state.inbox = state.inbox.filter((e) => e !== entry);
        Object.assign(entry, { state: "approved", approved_by: state.me, approved: state.today, active: true });
        state.approved.push(entry);
        reload(entry, 1);
        log("approved", entry);
      },
      reject(body) {
        const entry = find(body.id);
        state.inbox = state.inbox.filter((e) => e !== entry);
        log("rejected", entry, body.reason);
      },
      retire(body) {
        const entry = find(body.id);
        state.approved = state.approved.filter((e) => e !== entry);
        reload(entry, -1);
        log("retired", entry, body.reason);
      },
      renew(body) {
        const entry = find(body.id);
        entry.expires = body.expires;
        entry.expired = false;
        log("renewed", entry, body.expires ? "until " + body.expires : "no expiry");
      },
      edit(body) {
        const entry = find(body.id);
        if (!body.body.trim()) throw new Error("the entry has no text");
        Object.assign(entry, { body: body.body.trim(), type: body.type, paths: body.paths });
        entry.title = entry.body.split("\n")[0].slice(0, 90);
      },
      sync() {
        state.sync = { in_sync: true, changes: [], error: "" };
      },
    };
    return {
      async load() {
        if (!state) state = await (await fetch(url)).json();
        return state;
      },
      async act(action, body) {
        actions[action](body || {});
        return state;
      },
      live: false,
    };
  }

  const transport = root.dataset.demo ? demoTransport(root.dataset.demo) : httpTransport();

  // ---------- Actions ----------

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
    }, 2800);
  }

  async function run(action, body, done) {
    if (ui.busy) return;
    ui.busy = true;
    ui.error = "";
    render();
    // After a decision, move to the proposal that followed the one just decided.
    const order = ui.state.inbox.map((e) => e.id);
    const at = order.indexOf(body && body.id);
    try {
      ui.state = await transport.act(action, body);
      ui.mode = "";
      ui.draft = null;
      if (at >= 0 && !ui.state.inbox.some((e) => e.id === body.id)) {
        const left = order.filter((id) => ui.state.inbox.some((e) => e.id === id));
        ui.selected.inbox = left.find((id) => order.indexOf(id) > at) || left[left.length - 1] || null;
      }
      if (done) toast(done);
    } catch (e) {
      ui.error = e.message;
    }
    ui.busy = false;
    render();
  }

  async function refresh() {
    if (ui.busy || ui.mode || document.hidden) return;
    try {
      const next = await transport.load();
      if (JSON.stringify(next) !== JSON.stringify(ui.state)) {
        ui.state = next;
        render();
      }
    } catch (e) {
      ui.error = e.message;
      render();
    }
  }

  function show(view) {
    ui.view = view;
    ui.mode = "";
    ui.draft = null;
    ui.error = "";
    ui.picked = false;
    render();
  }

  function select(kind, id) {
    ui.selected[kind] = id;
    ui.mode = "";
    ui.draft = null;
    ui.error = "";
    ui.picked = true;
    render();
  }

  function setMode(mode, focus) {
    ui.mode = mode;
    if (!mode) ui.draft = null;
    render();
    if (focus) focusOn(document.getElementById(focus));
  }

  // ---------- Pieces ----------

  function scope(entry) {
    return entry.paths.length ? entry.paths.join(", ") : "everywhere";
  }

  function loadedBy(entry) {
    const s = ui.state;
    const names = s.agents.filter((a) => !entry.agents.length || entry.agents.includes(a.id)).map((a) => a.name);
    return names.length ? names.join(", ") : "no configured agent";
  }

  function provenance(entry) {
    const rows = [["Proposed by", entry.author || "unknown"]];
    if (entry.source) rows.push(["Through", entry.source + (entry.session ? " (session " + entry.session + ")" : "")]);
    if (entry.origin) rows.push(["Taken from", code(entry.origin)]);
    if (entry.created) rows.push(["On", entry.created]);
    if (entry.evidence) rows.push(["Evidence", entry.evidence]);
    return rows;
  }

  function facts(title, rows) {
    return h("dl", { class: "facts" }, h("h2", { class: "span" }, title), rows.map(([k, v]) => [h("dt", null, k), h("dd", null, v)]));
  }

  function findingsBlock(entry) {
    const items = [];
    for (const problem of entry.problems || []) {
      items.push(h("div", { class: "finding" }, sev("high"), h("b", null, "This entry is not valid"), h("span", { class: "snippet" }, problem)));
    }
    for (const f of entry.findings || []) {
      items.push(
        h(
          "div",
          { class: "finding" },
          sev(f.severity),
          h("b", null, f.message),
          h("span", { class: "snippet mono" }, f.rule_id + " " + f.rule),
          f.snippet ? h("span", { class: "snippet mono quote" }, f.snippet) : null
        )
      );
    }
    for (const r of entry.related || []) {
      const repeats = r.kind === "repeats";
      items.push(
        h(
          "div",
          { class: "finding" },
          sev(repeats ? "low" : "medium"),
          h("b", null, repeats ? "Repeats memory that is already approved" : "This " + r.kind + " approved memory"),
          h("span", { class: "snippet" }, code(r.id), " ", r.text)
        )
      );
    }
    return h(
      "div",
      { class: "facts" },
      h("h2", null, "Checks"),
      h("div", { class: "wide" }, items.length ? items : h("p", { class: "clear" }, icon("shield"), "The scanner found nothing, and it does not repeat or contradict approved memory."))
    );
  }

  const told = (entry, tone) => h("p", { class: "told" + (entry.body.length > 240 ? " long" : "") + (tone ? " " + tone : "") }, entry.body);
  const errorBlock = () => (ui.error ? h("p", { class: "error", role: "alert" }, icon("alert"), h("span", null, ui.error)) : null);
  const notice = (tone, glyph, ...content) => h("p", { class: "notice" + (tone ? " " + tone : "") }, icon(glyph), h("span", null, content));
  const command = (text) => h("pre", { class: "cmd" }, h("code", null, text));
  const keysHint = () => h("span", { class: "keys" }, h("kbd", null, "J"), h("kbd", null, "K"), "to move through the list");

  function kindLine(entry, word, tone) {
    return h(
      "div",
      { class: "sheet-kind" },
      tag(cap(entry.type)),
      h("span", null, entry.paths.length ? "for" : "for every request"),
      entry.paths.map((g) => code(g)),
      status(word, tone)
    );
  }

  /** The bar across the top of the sheet: where you are in the list, and the way back on a narrow screen. */
  function sheetBar(kind, entry, order, title) {
    const at = order.indexOf(entry.id);
    const step = (by) => {
      if (order[at + by]) select(kind, order[at + by]);
    };
    return h(
      "div",
      { class: "sheet-bar" },
      h(
        "button",
        {
          class: "icon-button back",
          type: "button",
          "aria-label": "Back to the list",
          title: "Back to the list",
          onclick: () => {
            ui.picked = false;
            ui.mode = "";
            ui.draft = null;
            render();
          },
        },
        icon("back")
      ),
      h(
        "div",
        { class: "crumbs" },
        title ? h("h2", null, title) : [h("span", null, kind === "inbox" ? "Proposal" : "Memory"), h("span", { class: "sep", "aria-hidden": "true" }, "/")],
        h("span", { class: "id mono" }, entry.id)
      ),
      h("span", { class: "grow" }),
      at >= 0 && !title
        ? h(
            "div",
            { class: "pager" },
            h("span", null, `${at + 1} of ${order.length}`),
            h("button", { class: "icon-button", type: "button", "aria-label": "Previous", title: "Previous (K)", disabled: at === 0, onclick: () => step(-1) }, icon("up")),
            h("button", { class: "icon-button", type: "button", "aria-label": "Next", title: "Next (J)", disabled: at === order.length - 1, onclick: () => step(1) }, icon("down"))
          )
        : null
    );
  }

  const reasonInput = (label) =>
    h("input", {
      class: "input",
      id: "reason",
      type: "text",
      placeholder: "Why? It is kept in the decision log.",
      "aria-label": label,
      maxlength: "300",
      onkeydown: (e) => {
        if (e.key === "Enter") e.target.nextElementSibling.click();
      },
    });

  const cancelButton = () => h("button", { class: "button secondary large", type: "button", onclick: () => setMode("") }, "Cancel");

  // ---------- Inbox ----------

  function inboxRow(entry, selected) {
    const marks = [];
    if (entry.blocked) marks.push(flag("Blocked", "alarm"));
    else if ((entry.findings || []).length) marks.push(flag("Flagged", "caution"));
    for (const r of entry.related || []) marks.push(flag(r.kind === "repeats" ? "Repeat" : "Conflict", r.kind === "repeats" ? "quiet" : "caution"));
    return h(
      "button",
      { class: "row", type: "button", role: "option", "aria-selected": String(selected), "data-flip": "e:" + entry.id, "data-enter": "fade", "data-exit": "1", onclick: () => select("inbox", entry.id) },
      selected ? h("i", { class: "row-mark", "data-flip": "row-mark" }) : null,
      h("span", { class: "row-title" }, rowTitle(entry)),
      h("span", { class: "row-meta" }, h("span", null, entry.type), h("span", { class: "clip" }, entry.source || person(entry.author)), marks, h("span", { class: "end" }, h("time", null, entry.created)))
    );
  }

  function inboxPane(entry, order) {
    if (ui.mode === "edit") return editPane(entry);
    const perRequest = entry.paths.length ? "only when an agent works on " + scope(entry) : "on every request, about " + (tokens(entry.body) + 1) + " tokens";
    const invalid = (entry.problems || []).length > 0;
    const bar =
      ui.mode === "reject"
        ? h(
            "div",
            { class: "decide swap" },
            reasonInput("Reason for rejecting"),
            h(
              "button",
              {
                class: "button danger solid large",
                type: "button",
                disabled: ui.busy,
                onclick: () => run("reject", { id: entry.id, rev: entry.rev, reason: document.getElementById("reason").value }, "Rejected. The same text will not be proposed again."),
              },
              "Reject"
            ),
            cancelButton()
          )
        : h(
            "div",
            { class: "decide" },
            h(
              "button",
              { class: "button large", type: "button", disabled: ui.busy || entry.blocked || invalid, onclick: () => run("approve", { id: entry.id, rev: entry.rev }, "Approved and written to agent files.") },
              "Approve",
              h("kbd", null, "A")
            ),
            h(
              "button",
              {
                class: "button secondary large",
                type: "button",
                disabled: ui.busy || !entry.editable,
                onclick: () => setMode("edit", "edit-body"),
              },
              "Edit",
              h("kbd", null, "E")
            ),
            h("button", { class: "button danger large", type: "button", disabled: ui.busy, onclick: () => setMode("reject", "reason") }, "Reject", h("kbd", null, "R")),
            keysHint()
          );
    return h(
      "section",
      { class: "sheet-pane", "aria-label": "Proposal" },
      sheetBar("inbox", entry, order),
      h(
        "div",
        { class: "sheet-scroll", id: "detail" },
        h(
          "article",
          { class: "sheet-body" },
          errorBlock(),
          kindLine(entry, "Waiting for review", "uv"),
          told(entry),
          entry.blocked
            ? h(
                "div",
                { class: "notices" },
                notice(
                  "alarm",
                  "alert",
                  h("strong", null, "Blocked by the scanner. "),
                  entry.editable ? "Edit it or reject it." : "It holds a secret or invisible characters, so it cannot be edited here: reject it."
                )
              )
            : null,
          facts("Where it came from", provenance(entry)),
          facts("If you approve", [
            ["Loaded by", loadedBy(entry)],
            ["Applies", perRequest],
            ["Expires", entry.expires || "never"],
            ...(entry.supersedes.length ? [["Replaces", entry.supersedes.map((id) => [code(id), " "])]] : []),
          ]),
          findingsBlock(entry)
        )
      ),
      bar
    );
  }

  function editPane(entry) {
    if (!ui.draft) ui.draft = { body: entry.body, type: entry.type, paths: entry.paths.join(", ") };
    const draft = ui.draft;
    const save = () =>
      run(
        "edit",
        {
          id: entry.id,
          rev: entry.rev,
          body: document.getElementById("edit-body").value,
          type: document.getElementById("edit-type").value,
          paths: document.getElementById("edit-paths").value.split(",").map((s) => s.trim()).filter(Boolean),
        },
        "Saved."
      );
    return h(
      "section",
      { class: "sheet-pane", "aria-label": "Edit the proposal" },
      sheetBar("inbox", entry, [], "Edit before approving"),
      h(
        "div",
        { class: "sheet-scroll", id: "detail" },
        h(
          "div",
          { class: "form-body sheet-body" },
          ui.error ? h("div", { class: "span" }, errorBlock()) : null,
          h(
            "label",
            { class: "field span" },
            h("span", { class: "label" }, "Memory"),
            h("textarea", { id: "edit-body", maxlength: "4000", value: draft.body, oninput: (e) => (draft.body = e.target.value) })
          ),
          h(
            "label",
            { class: "field" },
            h("span", { class: "label" }, "Kind"),
            h(
              "span",
              { class: "select" },
              h("select", { id: "edit-type", onchange: (e) => (draft.type = e.target.value) }, TYPES.map((t) => h("option", { value: t, selected: t === draft.type }, cap(t))))
            )
          ),
          h(
            "label",
            { class: "field" },
            h("span", { class: "label" }, "Only for these paths"),
            h("input", { id: "edit-paths", type: "text", value: draft.paths, placeholder: "apps/web/**", spellcheck: "false", oninput: (e) => (draft.paths = e.target.value) }),
            h("small", null, "Globs, separated by commas. Leave empty for everywhere.")
          )
        )
      ),
      h("div", { class: "decide" }, h("button", { class: "button large", type: "button", disabled: ui.busy, onclick: save }, "Save"), cancelButton())
    );
  }

  function inboxView() {
    const items = ui.state.inbox;
    if (!items.length) {
      return h(
        "div",
        { class: "page" },
        h(
          "div",
          { class: "empty" },
          h("h2", null, "Nothing is waiting for review"),
          h("p", null, "Agents propose memory through the memscan MCP server. To collect what they have already saved on this machine, run:"),
          command("memscan capture")
        )
      );
    }
    const current = items.find((e) => e.id === ui.selected.inbox) || items[0];
    ui.selected.inbox = current.id;
    return h(
      "div",
      { class: "split" + (ui.picked ? " picked" : "") },
      h(
        "section",
        { class: "queue", "aria-label": "Proposals" },
        h(
          "div",
          { class: "queue-head" },
          h("div", { class: "queue-title" }, h("h1", null, "Inbox"), h("p", null, plural(items.length, "proposal") + " waiting")),
          h("p", { class: "queue-note" }, "None of this reaches an agent until you approve it.")
        ),
        h("div", { class: "queue-body", id: "list", role: "listbox", "aria-label": "Proposals" }, items.map((e) => inboxRow(e, e === current)))
      ),
      inboxPane(
        current,
        items.map((e) => e.id)
      )
    );
  }

  // ---------- Memory ----------

  function memoryPane(entry, order) {
    const shared = entry.state === "shared";
    const inactive = entry.active === false;
    const rows = [
      [inactive ? "Claims approval by" : "Approved by", entry.approved_by ? entry.approved_by + " on " + entry.approved : "nobody"],
      ["Loaded by", loadedBy(entry)],
      ["Applies to", scope(entry)],
      ["Expires", (entry.expires || "never") + (entry.expired ? " (expired)" : "")],
      ["File", code(entry.path)],
    ];
    const retire = (label) => h("button", { class: "button danger large", type: "button", disabled: ui.busy, onclick: () => setMode("retire", "reason") }, label);
    let bar;
    if (ui.mode === "retire") {
      bar = h(
        "div",
        { class: "decide swap" },
        reasonInput("Reason for retiring"),
        h(
          "button",
          { class: "button danger solid large", type: "button", disabled: ui.busy, onclick: () => run("retire", { id: entry.id, rev: entry.rev, reason: document.getElementById("reason").value }, "Retired and removed from agent files.") },
          "Retire"
        ),
        cancelButton()
      );
    } else if (shared) {
      bar = h(
        "div",
        { class: "decide" },
        h("span", { class: "hint" }, inactive ? "This source no longer matches its lock, so none of it is written to agents. Run memscan pull." : "Shared memory is changed at its source, then refreshed with memscan pull.")
      );
    } else if (inactive) {
      bar = h(
        "div",
        { class: "decide" },
        h(
          "button",
          { class: "button large", type: "button", disabled: ui.busy || (entry.problems || []).length > 0, onclick: () => run("approve", { id: entry.id, rev: entry.rev }, "Approved and written to agent files.") },
          "Approve this text"
        ),
        retire("Remove"),
        h("span", { class: "hint" }, "There is no approval on record for this text. It was edited after approval, or put here by hand.")
      );
    } else {
      bar = h(
        "div",
        { class: "decide" },
        retire("Retire"),
        entry.expires
          ? h("button", { class: "button secondary large", type: "button", disabled: ui.busy, onclick: () => run("renew", { id: entry.id, rev: entry.rev, expires: "" }, "This memory no longer expires.") }, "Remove expiry")
          : null,
        h("span", { class: "hint" }, "To change the text, edit the file, then approve the new text.")
      );
    }
    return h(
      "section",
      { class: "sheet-pane", "aria-label": "Memory" },
      sheetBar("memory", entry, order),
      h(
        "div",
        { class: "sheet-scroll", id: "detail" },
        h(
          "article",
          { class: "sheet-body" },
          errorBlock(),
          kindLine(entry, inactive ? "Not in effect" : shared ? "Shared from another repository" : "Approved", inactive ? "alarm" : "ok"),
          told(entry, inactive ? "alarm" : "ok"),
          inactive ? h("div", { class: "notices" }, notice("alarm", "alert", h("strong", null, "No agent is told this. "), "The text in the store has no approval on record.")) : null,
          entry.expired && !inactive ? h("div", { class: "notices" }, notice("caution", "alert", h("strong", null, "This memory has expired. "), "Retire it, or remove its expiry to keep it.")) : null,
          facts("Where it came from", provenance(entry)),
          facts(inactive ? "If it were approved" : "In effect", rows),
          (entry.problems || []).length ? findingsBlock(entry) : null
        )
      ),
      bar
    );
  }

  function memoryView() {
    const all = [...ui.state.approved, ...ui.state.shared];
    if (!all.length) {
      return h(
        "div",
        { class: "page" },
        h(
          "div",
          { class: "empty" },
          h("h2", null, "No approved memory yet"),
          h("p", null, "Approve a proposal from the inbox, or add one from the terminal:"),
          command('memscan add "Use pnpm, not npm." --type convention')
        )
      );
    }
    const needle = ui.filter.trim().toLowerCase();
    const shownEntries = all.filter((e) => !needle || (e.body + " " + e.type + " " + e.paths.join(" ") + " " + e.tags.join(" ")).toLowerCase().includes(needle));
    const ordered = TYPES.flatMap((type) => shownEntries.filter((e) => e.type === type).sort((a, b) => a.title.localeCompare(b.title)));
    const current = ordered.find((e) => e.id === ui.selected.memory) || ordered[0];
    if (current) ui.selected.memory = current.id;
    const groups = [];
    for (const type of TYPES) {
      const group = ordered.filter((e) => e.type === type);
      if (!group.length) continue;
      groups.push(
        h(
          "section",
          { "aria-label": TYPE_TITLES[type] },
          h("h2", { class: "group", "data-flip": "g:" + type }, h("span", null, TYPE_TITLES[type]), h("span", null, group.length)),
          group.map((e) =>
            h(
              "button",
              { class: "row settled", type: "button", role: "option", "aria-selected": String(e === current), "data-flip": "m:" + e.id, "data-enter": "fade", "data-exit": "1", onclick: () => select("memory", e.id) },
              e === current ? h("i", { class: "row-mark", "data-flip": "row-mark" }) : null,
              h("span", { class: "row-title" }, rowTitle(e)),
              h(
                "span",
                { class: "row-meta" },
                e.paths.length ? h("span", { class: "clip mono" }, scope(e)) : h("span", null, "Everywhere"),
                e.state === "shared" ? h("span", null, "Shared") : null,
                e.expired ? flag("Expired", "caution") : null,
                e.active === false ? flag("Not in effect", "alarm") : null,
                h("span", { class: "end clip" }, person(e.approved_by || e.author))
              )
            )
          )
        )
      );
    }
    const live = all.filter((e) => e.active !== false).length;
    return h(
      "div",
      { class: "split" + (ui.picked && current ? " picked" : "") },
      h(
        "section",
        { class: "queue", "aria-label": "Approved memory" },
        h(
          "div",
          { class: "queue-head" },
          h("div", { class: "queue-title" }, h("h1", null, "Memory"), h("p", null, live + " in effect")),
          h(
            "label",
            { class: "search" },
            icon("search"),
            h("input", {
              type: "search",
              placeholder: "Filter what your agents are told",
              "aria-label": "Filter memory",
              "data-k": "filter",
              value: ui.filter,
              oninput: (e) => {
                ui.filter = e.target.value;
                render(true);
              },
            })
          )
        ),
        h(
          "div",
          { class: "queue-body", id: "list", role: "listbox", "aria-label": "Approved memory" },
          groups.length ? groups : h("div", { class: "queue-empty" }, h("strong", null, "Nothing matches that filter"), "It looks in the text, the kind, the paths and the tags.")
        )
      ),
      current
        ? memoryPane(
            current,
            ordered.map((e) => e.id)
          )
        : h("section", { class: "sheet-pane" })
    );
  }

  // ---------- Agents, health, history ----------

  function agentsView() {
    const s = ui.state;
    const budget = s.settings.budget;
    return h(
      "div",
      { class: "page" },
      h(
        "div",
        { class: "page-head" },
        h("div", null, h("h1", null, "Agents"), h("p", null, "Each agent reads memory from its own files. memscan writes them from the approved entries, and CI fails if they drift."))
      ),
      errorBlock(),
      s.agents.map((agent) => {
        const over = agent.tokens > budget;
        const share = Math.min(1, agent.tokens / budget);
        return h(
          "section",
          { class: "panel", "data-flip": "agent:" + agent.id },
          h(
            "div",
            { class: "agent-head" },
            h(
              "div",
              null,
              h("h2", null, agent.name),
              agent.note ? h("p", null, agent.note) : null,
              agent.also_reads.length ? h("p", null, "Also reads " + agent.also_reads.join(", ") + ", so nothing is written twice.") : null
            ),
            h(
              "div",
              { class: "budget" + (over ? " over" : "") },
              h("span", null, h("b", null, agent.tokens.toLocaleString("en")), ` of ${budget.toLocaleString("en")} tokens on every request`),
              h("span", { class: "meter", role: "img", "aria-label": Math.round((agent.tokens / budget) * 100) + "% of the budget" }, h("i", { "data-share": String(share) }))
            )
          ),
          agent.outputs.length
            ? h(
                "div",
                { class: "files" },
                agent.outputs.map((o) => {
                  const key = agent.id + ":" + o.path;
                  const open = ui.openFile === key;
                  return [
                    h(
                      "button",
                      {
                        type: "button",
                        "aria-expanded": String(open),
                        "data-flip": "file:" + key,
                        onclick: () => {
                          ui.openFile = open ? "" : key;
                          render();
                        },
                      },
                      icon("right"),
                      h("span", { class: "mono" }, o.path),
                      h("span", { class: "file-meta" }, o.scope.length ? tag(o.scope.join(", ")) : tag("Always loaded", "ok"), h("span", null, o.kind === "block" ? "Marked block" : "Whole file"))
                    ),
                    open ? h("pre", { "data-flip": "text:" + key, "data-enter": "fade" }, o.text) : null,
                  ];
                })
              )
            : h("p", { class: "note" }, "No approved memory applies to this agent yet.")
        );
      })
    );
  }

  function healthView() {
    const r = ui.state.health;
    const tallies = [
      ["Memories", r.total, false],
      ["Tokens", r.tokens, false],
      ["Repeats", r.duplicates, true],
      ["Conflicts", r.conflicts, true],
      ["Stale references", r.stale_references, true],
      ["Low value", r.low_value, true],
      ["Expired", r.expired, true],
      ["Security findings", r.security_findings, true],
    ];
    const verdict = r.score >= 90 ? "Memory is in good shape." : r.score >= 70 ? "Worth a tidy-up." : "Agents are being told things that are stale, repeated or contradictory.";
    const titles = {};
    for (const e of [...ui.state.approved, ...ui.state.shared]) titles[e.id] = e.title;
    return h(
      "div",
      { class: "page" },
      h(
        "div",
        { class: "page-head" },
        h(
          "div",
          null,
          h("h1", null, "Health"),
          h("p", null, "What your agents are told, checked for repeats, contradictions, references to things that no longer exist, and entries that are unlikely to help.")
        )
      ),
      h(
        "section",
        { class: "panel" },
        h("div", { class: "verdict" }, h("b", { "aria-label": "Grade " + r.grade }, r.grade), h("p", null, h("strong", null, r.score + " out of 100"), verdict)),
        h(
          "dl",
          { class: "tallies" },
          tallies.map(([label, value, bad]) => h("div", { class: bad ? (value ? "some" : "none") : null }, h("dt", null, label), h("dd", null, Number(value).toLocaleString("en"))))
        )
      ),
      r.issues.length
        ? [
            h("h2", { class: "section-title" }, "What to look at", h("span", null, r.issues.length)),
            h(
              "section",
              { class: "panel" },
              h(
                "ul",
                { class: "lines" },
                r.issues.map((i) =>
                  h(
                    "li",
                    null,
                    sev(i.severity),
                    h("span", null, i.message),
                    h("small", null, h("span", { class: "mono" }, i.rule_id), " in ", titles[i.id] ? `“${titles[i.id]}” ` : "", h("span", { class: "mono" }, i.id))
                  )
                )
              )
            ),
          ]
        : null
    );
  }

  function historyView() {
    const log = ui.state.decisions;
    const tone = { approved: "ok", rejected: "alarm", retired: "caution", superseded: "caution", renewed: "none" };
    const titles = {};
    for (const e of [...ui.state.approved, ...ui.state.shared]) titles[e.id] = e.title;
    return h(
      "div",
      { class: "page" },
      h("div", { class: "page-head" }, h("div", null, h("h1", null, "History"), h("p", null, "Every decision, newest first. The same record is in .memory/decisions.log, in git."))),
      log.length
        ? h(
            "section",
            { class: "panel" },
            h(
              "ul",
              { class: "log" },
              log.map((d) =>
                h(
                  "li",
                  null,
                  h("time", { datetime: d.at, title: d.at }, String(d.at).replace("T", " ").replace("Z", "")),
                  status(cap(d.decision), tone[d.decision] || "none"),
                  h("span", { class: "what" }, titles[d.id] ? h("span", null, titles[d.id] + " ") : null, h("span", { class: "mono id" }, d.id), d.reason ? h("small", null, d.reason) : null),
                  h("span", { class: "who" }, person(d.by))
                )
              )
            )
          )
        : h("section", { class: "panel" }, h("div", { class: "empty" }, h("h2", null, "No decisions yet"), h("p", null, "Approvals, rejections and retirements are listed here as they happen.")))
    );
  }

  // ---------- Shell ----------

  function syncState(s) {
    if (s.sync.error) return h("span", { class: "sync warn", title: s.sync.error }, icon("alert"), h("span", null, "Cannot check agent files"));
    if (s.sync.in_sync) return h("span", { class: "sync" }, status("Agent files match the store", "ok"));
    const n = s.sync.changes.length;
    return h(
      "button",
      { class: "sync warn act", type: "button", disabled: ui.busy, title: "Write the agent files again from the store", onclick: () => run("sync", {}, "Agent files updated.") },
      icon("sync"),
      h("span", null, `${plural(n, "agent file is", "agent files are")} out of date`),
      h("b", null, "Sync now")
    );
  }

  function shell(content) {
    const s = ui.state;
    const counts = { inbox: s.inbox.length, memory: s.approved.length + s.shared.length, agents: s.agents.length, health: s.health.grade, history: "" };
    const warnings = s.warnings || [];
    const mail = (/<([^<>]+)>/.exec(String(s.me || "")) || [])[1];
    return [
      h(
        "header",
        { class: "rail" },
        h("div", { class: "brand" }, icon("mark", "mark"), h("div", { class: "brand-text" }, h("span", { class: "brand-name" }, "memscan"), h("span", { class: "brand-place" }, s.repository))),
        h(
          "nav",
          { class: "nav", "aria-label": "Sections" },
          VIEWS.map(([id, label]) =>
            h(
              "button",
              { type: "button", "aria-current": ui.view === id ? "page" : null, onclick: () => show(id) },
              ui.view === id ? h("i", { class: "nav-pill", "data-flip": "nav-pill", "data-stretch": "1" }) : null,
              icon(id),
              h("span", { class: "label" }, label),
              counts[id] !== "" ? h("span", { class: "count" + (id === "inbox" && counts.inbox ? " waiting" : "") }, id === "inbox" ? h("span", { class: "tick" }, counts[id]) : counts[id]) : null
            )
          )
        ),
        h(
          "div",
          { class: "rail-foot" },
          warnings.length
            ? h("span", { class: "sync warn", title: warnings.join("\n") }, icon("alert"), h("span", null, `${plural(warnings.length, "problem")} with the store. Run memscan to see ${warnings.length === 1 ? "it" : "them"}.`))
            : null,
          syncState(s),
          h("p", { class: "rail-note" }, transport.live ? "Changes are written to your working tree. Commit them when you are done." : "This is a demo. Nothing you do here is saved."),
          h(
            "div",
            { class: "user" },
            h("div", { class: "user-text" }, h("span", { class: "user-name", title: s.me }, person(s.me)), mail ? h("span", { class: "user-role" }, mail) : null)
          )
        )
      ),
      h("main", { class: "main", id: "main" }, content),
      ui.toast ? h("div", { class: "toast", role: "status" }, icon("check"), h("span", null, ui.toast)) : null,
    ];
  }

  /** Rebuild the page from `ui`. `calm` skips the movement: a list that is being typed into should not dance. */
  function render(calm) {
    const s = ui.state;
    if (!s) {
      root.replaceChildren(
        ui.error
          ? h("div", { class: "page" }, h("div", { class: "empty" }, h("h2", null, "The console is not connected"), h("p", null, ui.error)))
          : h("p", { class: "boot", role: "status" }, icon("mark", "boot-mark"), h("span", null, "Loading the memory store"))
      );
      return;
    }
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
    const before = calm === true ? null : measure();

    const views = { inbox: inboxView, memory: memoryView, agents: agentsView, health: healthView, history: historyView };
    root.replaceChildren(...shell(views[ui.view]()).filter(Boolean));
    root.dataset.view = ui.view;
    root.removeAttribute("aria-busy");
    for (const bar of root.querySelectorAll(".meter i")) bar.style.transform = `scaleX(${bar.dataset.share})`;

    if (was === ui.view) {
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
        if (caret) node.setSelectionRange(caret[0], caret[1]);
      }
    }
    resume();
    if (before) animate(before, was === ui.view);
  }

  document.addEventListener("keydown", (e) => {
    if (!ui.state || e.metaKey || e.ctrlKey || e.altKey) return;
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
    if (e.key === "Escape" && ui.mode) {
      setMode("");
      return;
    }
    if (typing || ui.mode) return;
    const kind = ui.view === "inbox" ? "inbox" : ui.view === "memory" ? "memory" : null;
    if (!kind) return;
    const rows = [...root.querySelectorAll(".row")];
    const at = rows.findIndex((b) => b.getAttribute("aria-selected") === "true");
    const down = e.key === "j" || e.key === "ArrowDown";
    if (down || e.key === "k" || e.key === "ArrowUp") {
      // Always taken, even at either end of the list: an arrow key left to the browser would scroll the
      // page instead, and in a frame the page that frames this one.
      e.preventDefault();
      const next = rows[at + (down ? 1 : -1)];
      if (next) next.click();
    } else if (kind === "inbox" && ["a", "e", "r"].includes(e.key)) {
      const label = { a: "Approve", e: "Edit", r: "Reject" }[e.key];
      const button = [...root.querySelectorAll(".decide .button")].find((b) => b.textContent.startsWith(label));
      if (button && !button.disabled) {
        e.preventDefault();
        button.click();
      }
    }
  });

  // A window made narrow turns the sections into a strip; the current one stays in sight.
  window.addEventListener("resize", () => reveal(root.querySelector('[aria-current="page"]'), root.querySelector(".nav")));

  let polling = 0;

  function start() {
    transport.load().then(
      (state) => {
        ui.state = state;
        ui.error = "";
        if (!state.inbox.length && state.approved.length) ui.view = "memory";
        render();
        if (transport.live && !polling) polling = setInterval(refresh, 4000);
      },
      (e) => {
        ui.error = e.message;
        render();
      }
    );
  }

  start();
})();
