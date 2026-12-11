// Page behaviour shared by every page. No dependencies, no tracking.

const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

// Header gains a rule once the page scrolls.
const header = document.querySelector("[data-header]");
if (header) {
  const onScroll = () => header.toggleAttribute("data-scrolled", window.scrollY > 8);
  onScroll();
  window.addEventListener("scroll", onScroll, { passive: true });
}

// Copy buttons: data-copy="text" or data-copy-from="element id".
for (const button of document.querySelectorAll("[data-copy], [data-copy-from]")) {
  button.addEventListener("click", async () => {
    const source = button.dataset.copyFrom ? document.getElementById(button.dataset.copyFrom) : null;
    const text = source ? source.textContent : button.dataset.copy;
    try {
      await navigator.clipboard.writeText(text);
      button.dataset.copied = "";
      button.textContent = "Copied";
    } catch {
      button.textContent = "Select and copy";
    }
    setTimeout(() => {
      delete button.dataset.copied;
      button.textContent = "Copy";
    }, 1800);
  });
}

// Hero: switch between the rendered file and what the agent reads. The first switch is automatic.
const sheet = document.querySelector("[data-reveal]");
if (sheet) {
  const buttons = sheet.querySelectorAll("[data-view]");
  const panes = {
    rendered: sheet.querySelector('[data-pane="rendered"]'),
    agent: sheet.querySelector('[data-pane="agent"]'),
    verdict: sheet.querySelector('[data-pane="verdict"]'),
    calm: sheet.querySelector('[data-pane="verdict-rendered"]'),
  };
  const sweep = sheet.querySelector(".sweep");
  let touched = false;

  const show = (view, animate) => {
    for (const b of buttons) b.setAttribute("aria-pressed", String(b.dataset.view === view));
    panes.rendered.hidden = view !== "rendered";
    panes.agent.hidden = view !== "agent";
    panes.verdict.hidden = view !== "agent";
    panes.calm.hidden = view === "agent";
    panes.agent.classList.toggle("entering", animate && view === "agent");
  };

  for (const b of buttons) {
    b.addEventListener("click", () => {
      touched = true;
      show(b.dataset.view, !reduceMotion);
    });
  }

  if (reduceMotion) {
    show("agent", false);
  } else {
    const io = new IntersectionObserver(
      (entries) => {
        if (!entries.some((e) => e.isIntersecting)) return;
        io.disconnect();
        setTimeout(() => {
          if (touched) return;
          sweep.classList.add("run");
          setTimeout(() => !touched && show("agent", true), 620);
        }, 1100);
      },
      { threshold: 0.6 },
    );
    io.observe(sheet);
  }
}

// Tabs: [data-tabs] wraps a role="tablist" and its panels. Arrow keys move between tabs.
for (const group of document.querySelectorAll("[data-tabs]")) {
  const tabs = [...group.querySelectorAll('[role="tab"]')];
  const select = (tab, focus) => {
    for (const t of tabs) {
      const on = t === tab;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;
      document.getElementById(t.getAttribute("aria-controls")).hidden = !on;
    }
    if (focus) tab.focus();
  };
  tabs.forEach((tab, i) => {
    tab.addEventListener("click", () => select(tab, false));
    tab.addEventListener("keydown", (e) => {
      const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
      if (!step) return;
      e.preventDefault();
      select(tabs[(i + step + tabs.length) % tabs.length], true);
    });
  });
}

// Early-access form.
const form = document.querySelector("[data-waitlist]");
if (form) {
  const status = form.querySelector("[data-form-status]");
  const submit = form.querySelector('button[type="submit"]');
  const email = form.elements.namedItem("email");
  const say = (text, kind) => {
    status.textContent = text;
    status.dataset.kind = kind;
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const value = email.value.trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) {
      email.setAttribute("aria-invalid", "true");
      email.focus();
      say("Enter a work email address, like you@company.com.", "error");
      return;
    }
    email.removeAttribute("aria-invalid");
    const data = new FormData(form);
    const body = {
      email: value,
      company: String(data.get("company") || "").trim(),
      team_size: String(data.get("team_size") || ""),
      tools: data.getAll("tools").map(String),
      website: String(data.get("website") || ""),
    };
    submit.disabled = true;
    submit.textContent = "Sending";
    say("", "");
    try {
      const response = await fetch(form.dataset.endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(result.error || `The server answered ${response.status}.`);
      form.reset();
      say(`You\u2019re on the list. We\u2019ll email ${value} when Team opens.`, "ok");
      submit.textContent = "Requested";
    } catch (error) {
      say(`Your request wasn\u2019t sent: ${error.message} Try again, or email us.`, "error");
      submit.disabled = false;
      submit.textContent = "Request early access";
    }
  });
}

// Rules page: filter by category.
const filter = document.querySelector("[data-rule-filter]");
if (filter) {
  const rules = document.querySelectorAll("[data-rules] .rule");
  filter.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-filter]");
    if (!button) return;
    for (const b of filter.querySelectorAll("button")) b.setAttribute("aria-pressed", String(b === button));
    const want = button.dataset.filter;
    for (const r of rules) r.hidden = want !== "all" && r.dataset.category !== want;
  });
}

// Docs: mark the section being read in the sidebar.
const docNav = document.querySelector("[data-doc-nav]");
if (docNav) {
  const links = new Map([...docNav.querySelectorAll('a[href^="#"]')].map((a) => [a.getAttribute("href").slice(1), a]));
  const io = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        for (const a of links.values()) a.removeAttribute("aria-current");
        links.get(entry.target.id)?.setAttribute("aria-current", "true");
      }
    },
    { rootMargin: "-20% 0px -70% 0px" },
  );
  for (const id of links.keys()) {
    const el = document.getElementById(id);
    if (el) io.observe(el);
  }
}
