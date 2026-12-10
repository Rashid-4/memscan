// The playground: an editor that shows where invisible characters are, and results from the real scanner.
// Preset results were produced by memscan at build time; editing runs memscan live in a Web Worker.

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const MAX_CHARS = 300_000;
// Same set as memscan's hidden-text detector, written as escapes so this file contains no hidden characters.
const HIDDEN =
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2028\u2029\u2060-\u2064\u2066-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]+/gu;
const BENIGN = new Set(["\ufe0f", "\ufe0e", "\u200d"]);

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

function showText(s) {
  return escapeHtml(s).replace(/(\u27e8[^\u27e9]{1,40}\u27e9)/g, '<span class="hidden-esc">$1</span>');
}

function safePath(raw) {
  const parts = raw
    .replace(/\\/g, "/")
    .split("/")
    .map((p) => p.trim())
    .filter((p) => p && p !== "." && p !== ".." && /^[\w.\- ]+$/.test(p));
  return parts.join("/") || "CLAUDE.md";
}

function init(root) {
  const presets = JSON.parse(document.getElementById("presets").textContent);
  const el = {
    files: root.querySelector("[data-files]"),
    path: root.querySelector("[data-path]"),
    gutter: root.querySelector("[data-gutter]"),
    layer: root.querySelector("[data-layer]"),
    input: root.querySelector("[data-input]"),
    status: root.querySelector("[data-status]"),
    statusText: root.querySelector("[data-status-text]"),
    summary: root.querySelector("[data-summary]"),
    list: root.querySelector("[data-list]"),
  };
  const state = { report: null, focus: 0, timer: 0, seq: 0, worker: null, live: false };

  // ---- tabs
  presets.forEach((preset, i) => {
    const tab = document.createElement("button");
    tab.type = "button";
    tab.role = "tab";
    tab.id = `pg-tab-${i}`;
    tab.textContent = preset.label;
    tab.setAttribute("aria-selected", "false");
    tab.tabIndex = -1;
    tab.addEventListener("click", () => select(i));
    el.files.append(tab);
  });
  el.files.addEventListener("keydown", (event) => {
    const tabs = [...el.files.children];
    const current = tabs.indexOf(document.activeElement);
    if (current < 0) return;
    const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (!step) return;
    event.preventDefault();
    const next = (current + step + tabs.length) % tabs.length;
    tabs[next].focus();
    select(next);
  });

  function select(i) {
    const preset = presets[i];
    [...el.files.children].forEach((tab, j) => {
      tab.setAttribute("aria-selected", String(i === j));
      tab.tabIndex = i === j ? 0 : -1;
    });
    el.path.value = preset.path;
    el.input.value = preset.text;
    state.focus = 0;
    state.report = preset.report;
    refreshEditor();
    renderResults();
    if (state.live) scheduleScan(0);
    else setStatus("idle", "Results below were computed when this page was built. Edit the file to scan it live.");
  }

  // ---- editor
  function refreshEditor() {
    const text = el.input.value;
    const lines = text.split("\n");
    el.gutter.textContent = lines.map((_, i) => i + 1).join("\n");
    const level = new Map();
    for (const f of state.report?.findings ?? []) {
      const prev = level.get(f.line);
      if (prev === undefined || SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(prev)) level.set(f.line, f.severity);
    }
    el.layer.innerHTML =
      lines
        .map((line, i) => {
          const n = i + 1;
          const cls = ["line", level.get(n) ?? "", n === state.focus ? "focus" : ""].filter(Boolean).join(" ");
          const marked = line.replace(HIDDEN, (run) => (run.length === 1 && BENIGN.has(run) ? run : `\u0001${run}`));
          const html = escapeHtml(marked).replace(/\u0001/g, '<span class="mark"></span>');
          return `<span class="${cls}">${html || " "}</span>`;
        })
        .join("") + '<span class="line"> </span>';
    syncScroll();
  }

  function syncScroll() {
    el.layer.scrollTop = el.input.scrollTop;
    el.layer.scrollLeft = el.input.scrollLeft;
    el.gutter.scrollTop = el.input.scrollTop;
  }

  el.input.addEventListener("scroll", syncScroll, { passive: true });
  el.input.addEventListener("input", () => {
    refreshEditor();
    scheduleScan(450);
  });
  el.path.addEventListener("input", () => scheduleScan(600));
  root.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      scheduleScan(0);
    }
  });

  function focusLine(n) {
    const lines = el.input.value.split("\n");
    const start = lines.slice(0, n - 1).reduce((sum, l) => sum + l.length + 1, 0);
    state.focus = n;
    refreshEditor();
    el.input.focus({ preventScroll: true });
    el.input.setSelectionRange(start, start + (lines[n - 1] ?? "").length);
    el.input.scrollTop = Math.max(0, (n - 1) * 21 - 80);
    syncScroll();
  }

  // ---- results
  function renderResults() {
    const report = state.report;
    el.list.replaceChildren();
    if (!report) {
      el.summary.textContent = "";
      return;
    }
    const counts = SEVERITIES.map((s) => [s, report.summary[s] ?? 0]).filter(([, n]) => n);
    const failing = (report.summary.critical ?? 0) + (report.summary.high ?? 0) > 0;
    el.summary.dataset.verdict = failing ? "fail" : "pass";
    el.summary.textContent = counts.length
      ? `${counts.map(([s, n]) => `${n} ${s}`).join(", ")}${failing ? ". This file would fail CI." : "."}`
      : "No findings. This file would pass CI.";
    for (const f of report.findings) {
      const li = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.className = "pg-finding";
      button.innerHTML =
        `<span class="sev ${f.severity}">${f.severity}</span>` +
        `<span class="meta">${f.rule_id} ${escapeHtml(f.rule)} at line ${f.line}, column ${f.column}</span>` +
        `<span class="text">${showText(f.message)}</span>`;
      button.addEventListener("click", () => focusLine(f.line));
      li.append(button);
      el.list.append(li);
    }
    if (!report.findings.length) {
      const li = document.createElement("li");
      li.className = "pg-empty";
      li.textContent = "Nothing to report. Try pasting a CLAUDE.md or .mcp.json from one of your repositories.";
      el.list.append(li);
    }
  }

  function setStatus(kind, text) {
    el.status.dataset.state = kind;
    el.statusText.textContent = text;
  }

  // ---- live scanning
  function scheduleScan(delay) {
    clearTimeout(state.timer);
    state.timer = setTimeout(scan, delay);
  }

  function getWorker() {
    if (state.worker) return state.worker;
    const worker = new Worker(root.dataset.worker, { type: "module" });
    worker.addEventListener("message", (event) => {
      const msg = event.data;
      if (msg.type === "progress") {
        setStatus("loading", `${msg.text}. This happens once.`);
      } else if (msg.type === "result" && msg.id === state.seq) {
        state.live = true;
        state.report = msg.report;
        refreshEditor();
        renderResults();
        setStatus("ready", `Scanned live in ${msg.ms} ms by memscan ${msg.report.version} running in your browser.`);
      } else if (msg.type === "error" && msg.id === state.seq) {
        setStatus("error", `Live scanning stopped: ${msg.message}. Reload the page to try again.`);
      }
    });
    worker.addEventListener("error", () => {
      setStatus("error", "Live scanning couldn\u2019t start in this browser. The results shown were computed at build time.");
    });
    state.worker = worker;
    return worker;
  }

  function scan() {
    const text = el.input.value;
    if (text.length > MAX_CHARS) {
      setStatus("error", "The playground scans files up to 300 KB. Use the command line for larger files.");
      return;
    }
    const path = safePath(el.path.value);
    state.seq += 1;
    if (!state.live) setStatus("loading", "Starting the scanner");
    getWorker().postMessage({ id: state.seq, path, text, bundleUrl: root.dataset.bundle });
  }

  select(0);
}

const root = document.querySelector("[data-playground]");
if (root) init(root);
