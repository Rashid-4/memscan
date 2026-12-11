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
    filter: "",
    mode: "", // "", "edit", "reject", "retire"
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

  const chip = (text, tone) => h("span", { class: "chip" + (tone ? " " + tone : "") }, text);
  const bit = (text) => (text ? h("span", null, text) : null);
  const sev = (level) => h("span", { class: "sev " + level }, level);

  function person(value) {
    const text = String(value || "");
    return text.split("<")[0].trim() || text || "unknown";
  }

  function tokens(text) {
    return Math.ceil((text || "").length / 4);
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
      if (at >= 0 && !ui.state.inbox.some((e) => e.id === body.id)) {
        const left = order.filter((id) => ui.state.inbox.some((e) => e.id === id));
        ui.selected.inbox = left.find((id) => order.indexOf(id) > at) || left[left.length - 1] || null;
      }
      if (done) ui.toast = done;
    } catch (e) {
      ui.error = e.message;
    }
    ui.busy = false;
    render();
    if (ui.toast) {
      const shown = ui.toast;
      setTimeout(() => {
        if (ui.toast === shown) {
          ui.toast = "";
          render();
        }
      }, 2600);
    }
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
    ui.error = "";
    render();
  }

  function select(kind, id) {
    ui.selected[kind] = id;
    ui.mode = "";
    ui.error = "";
    render();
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
    if (entry.origin) rows.push(["Taken from", entry.origin]);
    if (entry.created) rows.push(["On", entry.created]);
    if (entry.evidence) rows.push(["Evidence", entry.evidence]);
    return rows;
  }

  function facts(title, rows) {
    return h("dl", { class: "facts" }, h("h2", null, title), rows.map(([k, v]) => [h("dt", null, k), h("dd", null, v)]));
  }

  function findingsBlock(entry) {
    const items = [];
    for (const problem of entry.problems || []) {
      items.push(h("div", { class: "finding" }, sev("high"), h("span", null, "Invalid entry: " + problem)));
    }
    for (const f of entry.findings || []) {
      items.push(
        h("div", { class: "finding" }, sev(f.severity), h("span", null, f.rule_id + " " + f.rule + ". " + f.message),
          f.snippet ? h("span", { class: "snippet" }, f.snippet) : null)
      );
    }
    for (const r of entry.related || []) {
      const tone = r.kind === "repeats" ? "low" : "medium";
      items.push(h("div", { class: "finding" }, sev(tone), h("span", null, "This " + r.kind + " " + r.id + ": " + r.text)));
    }
    return h("div", { class: "facts checks" }, h("h2", null, "Checks"),
      h("div", { class: "wide" }, items.length ? items : h("span", { class: "clear" }, "The scanner found nothing, and it does not repeat or contradict approved memory.")));
  }

  function textBlock(entry) {
    return h("p", { class: "memory-text" + (entry.body.length > 240 ? " long" : "") }, entry.body);
  }

  function errorBlock() {
    return ui.error ? h("p", { class: "error", role: "alert" }, ui.error) : null;
  }

  // ---------- Inbox ----------

  function inboxRow(entry, selected) {
    const marks = [];
    if (entry.blocked) marks.push(chip("blocked", "alarm"));
    else if ((entry.findings || []).length) marks.push(chip("flagged", "caution"));
    for (const r of entry.related || []) marks.push(chip(r.kind === "repeats" ? "repeat" : "conflict", r.kind === "repeats" ? "" : "caution"));
    return h("button", { class: "row", type: "button", role: "option", "aria-selected": String(selected), onclick: () => select("inbox", entry.id) },
      h("span", { class: "title" }, entry.title),
      h("span", { class: "meta" }, chip(entry.type, "uv"), bit(entry.source || person(entry.author)), bit(entry.created), marks));
  }

  function inboxDetail(entry) {
    if (ui.mode === "edit") return editForm(entry);
    const perRequest = entry.paths.length ? "only when an agent works on " + scope(entry) : "on every request, about " + (tokens(entry.body) + 1) + " tokens";
    const actions = ui.mode === "reject"
      ? [
          h("input", { id: "reason", type: "text", placeholder: "Why? (optional, kept in the decision log)", "aria-label": "Reason for rejecting", maxlength: "300" }),
          h("button", { class: "button danger", type: "button", disabled: ui.busy, onclick: () => run("reject", { id: entry.id, rev: entry.rev, reason: document.getElementById("reason").value }, "Rejected. The same text will not be proposed again.") }, "Reject"),
          h("button", { class: "button secondary", type: "button", onclick: () => { ui.mode = ""; render(); } }, "Cancel"),
        ]
      : [
          h("button", { class: "button", type: "button", disabled: ui.busy || entry.blocked || (entry.problems || []).length > 0, onclick: () => run("approve", { id: entry.id, rev: entry.rev }, "Approved and written to agent files.") }, "Approve", h("kbd", null, "A")),
          h("button", { class: "button secondary", type: "button", disabled: ui.busy || !entry.editable, onclick: () => { ui.mode = "edit"; render(); } }, "Edit", h("kbd", null, "E")),
          h("button", { class: "button danger", type: "button", disabled: ui.busy, onclick: () => { ui.mode = "reject"; render(); document.getElementById("reason").focus(); } }, "Reject", h("kbd", null, "R")),
          entry.blocked ? h("span", { class: "hint" }, entry.editable ? "Blocked by the scanner. Edit it or reject it." : "Blocked by the scanner. It holds a secret or invisible characters, so it cannot be edited here: reject it.") : null,
        ];
    return h("div", null, errorBlock(),
      h("article", { class: "sheet" },
        h("div", { class: "sheet-head" }, h("span", { class: "state" }, chip(entry.type, "uv"), "Waiting for review. No agent has been told this."), h("span", { class: "mono" }, entry.id)),
        textBlock(entry),
        facts("Where it came from", provenance(entry)),
        facts("If you approve", [["Loaded by", loadedBy(entry)], ["Applies", perRequest], ["Expires", entry.expires || "never"],
          ...(entry.supersedes.length ? [["Replaces", entry.supersedes.join(", ")]] : [])]),
        findingsBlock(entry),
        h("div", { class: "actions" }, actions)));
  }

  function editForm(entry) {
    const save = () => run("edit", {
      id: entry.id,
      rev: entry.rev,
      body: document.getElementById("edit-body").value,
      type: document.getElementById("edit-type").value,
      paths: document.getElementById("edit-paths").value.split(",").map((s) => s.trim()).filter(Boolean),
    }, "Saved.");
    return h("div", null, errorBlock(),
      h("article", { class: "sheet" },
        h("div", { class: "sheet-head" }, h("span", { class: "state" }, "Edit before approving"), h("span", { class: "mono" }, entry.id)),
        h("div", { class: "form" },
          h("label", { class: "field" }, h("span", null, "Memory"), h("textarea", { id: "edit-body", maxlength: "4000", value: entry.body })),
          h("label", { class: "field" }, h("span", null, "Type"),
            h("select", { id: "edit-type" }, TYPES.map((t) => h("option", { value: t, selected: t === entry.type }, t)))),
          h("label", { class: "field" }, h("span", null, "Only for these paths (comma-separated globs; empty means everywhere)"),
            h("input", { id: "edit-paths", type: "text", value: entry.paths.join(", "), placeholder: "apps/web/**" }))),
        h("div", { class: "actions" },
          h("button", { class: "button", type: "button", disabled: ui.busy, onclick: save }, "Save"),
          h("button", { class: "button secondary", type: "button", onclick: () => { ui.mode = ""; render(); } }, "Cancel"))));
  }

  function inboxView() {
    const items = ui.state.inbox;
    if (!items.length) {
      return h("div", { class: "empty" }, h("h2", null, "Nothing is waiting for review"),
        h("p", null, "Agents propose memory through the memscan MCP server. To collect what they have already saved on this machine, run:"),
        h("p", null, h("code", null, "memscan capture")));
    }
    const current = items.find((e) => e.id === ui.selected.inbox) || items[0];
    ui.selected.inbox = current.id;
    return h("div", { class: "split" },
      h("div", { class: "list", role: "listbox", "aria-label": "Proposals" },
        h("div", { class: "list-head" }, h("h1", null, "Inbox"), h("p", null, items.length + " proposed. None of this reaches an agent until you approve it.")),
        items.map((e) => inboxRow(e, e === current))),
      h("div", { class: "detail" }, inboxDetail(current)));
  }

  // ---------- Memory ----------

  function memoryDetail(entry) {
    const shared = entry.state === "shared";
    const inactive = entry.active === false;
    const rows = [[inactive ? "Claims approval by" : "Approved by", entry.approved_by ? entry.approved_by + " on " + entry.approved : "nobody"],
      ["Loaded by", loadedBy(entry)], ["Applies to", scope(entry)], ["Expires", (entry.expires || "never") + (entry.expired ? " (expired)" : "")], ["File", entry.path]];
    const actions = ui.mode === "retire"
      ? [
          h("input", { id: "reason", type: "text", placeholder: "Why? (optional, kept in the decision log)", "aria-label": "Reason for retiring", maxlength: "300" }),
          h("button", { class: "button danger", type: "button", disabled: ui.busy, onclick: () => run("retire", { id: entry.id, rev: entry.rev, reason: document.getElementById("reason").value }, "Retired and removed from agent files.") }, "Retire"),
          h("button", { class: "button secondary", type: "button", onclick: () => { ui.mode = ""; render(); } }, "Cancel"),
        ]
      : shared
        ? [h("span", { class: "hint" }, inactive ? "This source no longer matches its lock, so none of it is written to agents. Run memscan pull." : "Shared memory is changed at its source, then refreshed with memscan pull.")]
        : inactive
        ? [
            h("button", { class: "button", type: "button", disabled: ui.busy || (entry.problems || []).length > 0, onclick: () => run("approve", { id: entry.id, rev: entry.rev }, "Approved and written to agent files.") }, "Approve this text"),
            h("button", { class: "button danger", type: "button", disabled: ui.busy, onclick: () => { ui.mode = "retire"; render(); document.getElementById("reason").focus(); } }, "Remove"),
            h("span", { class: "hint" }, "There is no approval on record for this text. It was edited after approval, or put here by hand."),
          ]
        : [
            h("button", { class: "button danger", type: "button", disabled: ui.busy, onclick: () => { ui.mode = "retire"; render(); document.getElementById("reason").focus(); } }, "Retire"),
            entry.expires ? h("button", { class: "button secondary", type: "button", disabled: ui.busy, onclick: () => run("renew", { id: entry.id, rev: entry.rev, expires: "" }, "This memory no longer expires.") }, "Remove expiry") : null,
            h("span", { class: "hint" }, "To change the text, edit the file, then approve the new text."),
          ];
    return h("div", null, errorBlock(),
      h("article", { class: "sheet" },
        h("div", { class: "sheet-head" }, h("span", { class: "state" }, chip(entry.type), inactive ? chip("not in effect", "alarm") : null, inactive ? "No agent is told this." : shared ? "Shared from another repository" : "Approved"), h("span", { class: "mono" }, entry.id)),
        textBlock(entry),
        facts("Where it came from", provenance(entry)),
        facts(inactive ? "If it were approved" : "In effect", rows),
        (entry.problems || []).length ? findingsBlock(entry) : null,
        h("div", { class: "actions" }, actions)));
  }

  function memoryView() {
    const all = [...ui.state.approved, ...ui.state.shared];
    if (!all.length) {
      return h("div", { class: "empty" }, h("h2", null, "No approved memory yet"),
        h("p", null, "Approve a proposal from the inbox, or add one from the terminal:"),
        h("p", null, h("code", null, "memscan add \"Use pnpm, not npm.\" --type convention")));
    }
    const needle = ui.filter.trim().toLowerCase();
    const shown = all.filter((e) => !needle || (e.body + " " + e.type + " " + e.paths.join(" ") + " " + e.tags.join(" ")).toLowerCase().includes(needle));
    const ordered = TYPES.flatMap((type) => shown.filter((e) => e.type === type).sort((a, b) => a.title.localeCompare(b.title)));
    const current = ordered.find((e) => e.id === ui.selected.memory) || ordered[0];
    if (current) ui.selected.memory = current.id;
    const rows = [];
    for (const type of TYPES) {
      const group = ordered.filter((e) => e.type === type);
      if (!group.length) continue;
      rows.push(h("div", { class: "group" }, TYPE_TITLES[type] + " (" + group.length + ")"));
      for (const e of group) {
        rows.push(h("button", { class: "row settled", type: "button", role: "option", "aria-selected": String(e === current), onclick: () => select("memory", e.id) },
          h("span", { class: "title" }, e.title),
          h("span", { class: "meta" }, e.paths.length ? chip(scope(e)) : null, e.state === "shared" ? chip("shared") : null,
            e.expired ? chip("expired", "alarm") : null, e.active === false ? chip("not in effect", "alarm") : null, bit(person(e.approved_by || e.author)))));
      }
    }
    return h("div", { class: "split" },
      h("div", { class: "list", role: "listbox", "aria-label": "Approved memory" },
        h("div", { class: "list-head" }, h("h1", null, "Memory"), h("p", null, all.filter((e) => e.active !== false).length + " in effect. This is what your agents are told."),
          h("input", { class: "filter", type: "search", placeholder: "Filter", "aria-label": "Filter memory", value: ui.filter,
            oninput: (e) => { ui.filter = e.target.value; render(); const f = document.querySelector(".filter"); f.focus(); f.setSelectionRange(f.value.length, f.value.length); } })),
        rows.length ? rows : h("p", { class: "group" }, "Nothing matches.")),
      h("div", { class: "detail" }, current ? memoryDetail(current) : null));
  }

  // ---------- Agents, health, history ----------

  function agentsView() {
    const s = ui.state;
    const budget = s.settings.budget;
    return h("div", { class: "page" }, h("h1", null, "Agents"),
      h("p", { class: "lead" }, "Each agent reads memory from its own files. memscan writes them from the approved entries, and CI fails if they drift."),
      errorBlock(),
      s.agents.map((agent) => {
        const over = agent.tokens > budget;
        return h("section", { class: "sheet" },
          h("div", { class: "agent-head" }, h("h2", null, agent.name, agent.note ? h("small", null, agent.note) : null,
              agent.also_reads.length ? h("small", null, "Also reads " + agent.also_reads.join(", ") + ", so nothing is written twice") : null),
            h("span", { class: "mono" }, "about " + agent.tokens + " of " + budget + " tokens on every request"),
            h("span", { class: "meter" + (over ? " over" : ""), role: "img", "aria-label": Math.round((agent.tokens / budget) * 100) + "% of the budget" },
              h("i", { "data-w": String(Math.min(100, (agent.tokens / budget) * 100)) }))),
          h("div", { class: "files" }, agent.outputs.length ? agent.outputs.map((o) => {
            const key = agent.id + ":" + o.path;
            const open = ui.openFile === key;
            return [
              h("button", { type: "button", "aria-expanded": String(open), onclick: () => { ui.openFile = open ? "" : key; render(); } },
                h("span", { class: "mono" }, o.path),
                h("span", { class: "meta" }, o.scope.length ? chip(o.scope.join(", ")) : chip("always loaded", "ok"), chip(o.kind === "block" ? "marked block" : "whole file"))),
              open ? h("pre", null, o.text) : null,
            ];
          }) : h("p", { class: "group" }, "No approved memory applies to this agent yet.")));
      }));
  }

  function healthView() {
    const r = ui.state.health;
    const stats = [["memories", r.total], ["tokens", r.tokens], ["repeats", r.duplicates], ["conflicts", r.conflicts],
      ["stale references", r.stale_references], ["low value", r.low_value], ["expired", r.expired], ["security findings", r.security_findings]];
    const verdict = r.score >= 90 ? "Memory is in good shape." : r.score >= 70 ? "Worth a tidy-up." : "Agents are being told things that are stale, repeated or contradictory.";
    return h("div", { class: "page" }, h("h1", null, "Health"),
      h("p", { class: "lead" }, "What your agents are told, checked for repeats, contradictions, references to things that no longer exist, and entries that are unlikely to help."),
      h("section", { class: "sheet" },
        h("div", { class: "grade" }, h("b", { "aria-label": "Grade " + r.grade }, r.grade), h("p", null, h("strong", null, r.score + " out of 100"), verdict)),
        h("div", { class: "stats" }, stats.map(([label, value]) => h("div", null, h("b", null, value), h("span", null, label))))),
      r.issues.length
        ? h("section", { class: "sheet" }, h("ul", { class: "issues" }, r.issues.map((i) => h("li", null, sev(i.severity), h("span", null, i.message), h("small", { class: "mono" }, i.rule_id + " · " + i.id)))))
        : null);
  }

  function historyView() {
    const log = ui.state.decisions;
    const tone = { approved: "ok", rejected: "alarm", retired: "caution", superseded: "caution", renewed: "" };
    const titles = {};
    for (const e of [...ui.state.approved, ...ui.state.shared]) titles[e.id] = e.title;
    return h("div", { class: "page" }, h("h1", null, "History"),
      h("p", { class: "lead" }, "Every decision, newest first. The same record is in .memory/decisions.log, in git."),
      log.length
        ? h("section", { class: "sheet" }, h("ul", { class: "log" }, log.map((d) => h("li", null, chip(d.decision, tone[d.decision] || ""),
            h("span", null, titles[d.id] ? titles[d.id] + " " : null, h("span", { class: "mono" }, d.id), " by " + person(d.by)),
            h("small", null, String(d.at).replace("T", " ").replace("Z", " UTC") + (d.reason ? " · " + d.reason : ""))))))
        : h("p", { class: "lead" }, "No decisions yet."));
  }

  // ---------- Shell ----------

  function render() {
    const s = ui.state;
    if (!s) {
      root.replaceChildren(h("p", { class: "boot" }, ui.error || "Loading the memory store…"));
      return;
    }
    const counts = { inbox: s.inbox.length, memory: s.approved.length + s.shared.length, agents: s.agents.length, health: s.health.grade, history: "" };
    const sync = s.sync.error
      ? h("span", { class: "pill warn", title: s.sync.error }, "Cannot check agent files")
      : s.sync.in_sync
        ? h("span", { class: "pill" }, "Agent files match the store")
        : h("button", { class: "pill warn", type: "button", disabled: ui.busy, onclick: () => run("sync", {}, "Agent files updated.") }, s.sync.changes.length + " agent file(s) out of date. Sync now");
    const problems = (s.warnings || []).length
      ? h("span", { class: "pill warn", title: s.warnings.join("\n") }, s.warnings.length + " problem(s) with the store. Run memscan to see them")
      : null;
    const views = { inbox: inboxView, memory: memoryView, agents: agentsView, health: healthView, history: historyView };
    root.removeAttribute("aria-busy");
    const parts = [
      h("header", { class: "top" }, h("div", { class: "brand" }, h("strong", null, "memscan"), h("span", null, s.repository)), h("span", { class: "spacer" }), problems, sync, h("span", { class: "who", title: s.me }, person(s.me))),
      h("div", { class: "body" },
        h("nav", { class: "nav", "aria-label": "Sections" },
          VIEWS.map(([id, label]) => h("button", { type: "button", "aria-current": ui.view === id ? "page" : null, onclick: () => show(id) }, label,
            counts[id] !== "" ? h("span", { class: "count" + (id === "inbox" && counts.inbox ? " waiting" : "") }, counts[id]) : null)),
          h("p", { class: "foot" }, transport.live ? "Changes are written to your working tree. Commit them when you are done." : "This is a demo. Nothing you do here is saved.")),
        h("main", { class: "main" }, views[ui.view]())),
      ui.toast ? h("div", { class: "toast", role: "status" }, ui.toast) : null,
    ];
    root.replaceChildren(...parts.filter(Boolean));
    for (const bar of root.querySelectorAll(".meter i")) bar.style.width = bar.dataset.w + "%";
    const reason = document.getElementById("reason");
    if (reason) {
      reason.addEventListener("keydown", (e) => {
        if (e.key === "Enter") reason.nextElementSibling.click();
      });
    }
  }

  document.addEventListener("keydown", (e) => {
    if (!ui.state || e.metaKey || e.ctrlKey || e.altKey) return;
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
    if (e.key === "Escape" && ui.mode) {
      ui.mode = "";
      render();
      return;
    }
    if (typing || ui.mode) return;
    const kind = ui.view === "inbox" ? "inbox" : ui.view === "memory" ? "memory" : null;
    if (!kind) return;
    const ids = [...root.querySelectorAll(".list .row")];
    const at = ids.findIndex((b) => b.getAttribute("aria-selected") === "true");
    if ((e.key === "j" || e.key === "ArrowDown") && at < ids.length - 1) {
      e.preventDefault();
      ids[at + 1].click();
      root.querySelector('.row[aria-selected="true"]').scrollIntoView({ block: "nearest" });
    } else if ((e.key === "k" || e.key === "ArrowUp") && at > 0) {
      e.preventDefault();
      ids[at - 1].click();
      root.querySelector('.row[aria-selected="true"]').scrollIntoView({ block: "nearest" });
    } else if (kind === "inbox" && ["a", "e", "r"].includes(e.key)) {
      const label = { a: "Approve", e: "Edit", r: "Reject" }[e.key];
      const button = [...root.querySelectorAll(".actions .button")].find((b) => b.textContent.startsWith(label));
      if (button && !button.disabled) {
        e.preventDefault();
        button.click();
      }
    }
  });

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
