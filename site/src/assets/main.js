// Page behaviour shared by every page. No dependencies, no tracking.

const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const OUT = "cubic-bezier(0.16, 1, 0.3, 1)";

// One polite live region for things that happen without moving focus, such as copying.
const live = document.createElement("div");
live.className = "visually-hidden";
live.setAttribute("role", "status");
document.body.append(live);
const announce = (text) => {
  live.textContent = "";
  setTimeout(() => {
    live.textContent = text;
  }, 60);
};

// ---- Header: the menu on narrow screens, and paper or ink to suit what is under the bar.
const header = document.querySelector("[data-header]");
const page = document.querySelector("main");
const footer = document.querySelector("[data-footer]");
if (header) {
  const toggle = header.querySelector("[data-nav-toggle]");
  const nav = header.querySelector(".nav");
  const setOpen = (open) => {
    header.toggleAttribute("data-nav-open", open);
    toggle.setAttribute("aria-expanded", String(open));
  };
  toggle.addEventListener("click", () => {
    const open = toggle.getAttribute("aria-expanded") !== "true";
    setOpen(open);
    // The links come before the button in the document, so hand focus to them when they open.
    if (open) nav.querySelector("a").focus();
  });
  nav.addEventListener("click", (event) => {
    if (event.target.closest("a")) setOpen(false);
  });
  document.addEventListener("click", (event) => {
    if (!header.contains(event.target)) setOpen(false);
  });
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || !header.hasAttribute("data-nav-open")) return;
    setOpen(false);
    toggle.focus();
  });
  window.matchMedia("(min-width: 901px)").addEventListener("change", () => setOpen(false));

  // The bar is paper over paper and smoked glass over ink. What counts is what lies under its middle line:
  // an ink scene of the page, or, once the page has lifted clear, the footer.
  if (page) {
    const scenes = new Set();
    let clear = false;
    let watching = null;
    const paint = () => header.toggleAttribute("data-ink", clear || scenes.size > 0);
    const watch = () => {
      watching?.disconnect();
      scenes.clear();
      const line = Math.round(header.getBoundingClientRect().top + header.offsetHeight / 2);
      watching = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            if (entry.target === page) clear = !entry.isIntersecting;
            else if (entry.isIntersecting) scenes.add(entry.target);
            else scenes.delete(entry.target);
          }
          paint();
        },
        { rootMargin: `-${line}px 0px -${Math.max(0, window.innerHeight - line - 1)}px 0px` },
      );
      watching.observe(page);
      for (const scene of page.querySelectorAll(".scene")) watching.observe(scene);
    };
    watch();
    let timer = 0;
    window.addEventListener("resize", () => {
      clearTimeout(timer);
      timer = setTimeout(watch, 150);
    });
  }
}

// ---- The closing scene. The footer sits under the page and is uncovered as the page's foot scrolls up;
// that part is CSS. Here: focus moving into the footer brings the footer fully into view, and a pool of
// UV light crosses the wordmark.
if (footer) {
  footer.addEventListener("focusin", (event) => {
    if (!event.target.matches(":focus-visible")) return;
    window.scrollTo({ top: document.documentElement.scrollHeight, behavior: reduceMotion ? "auto" : "smooth" });
  });
  // A link to a section of this page should not keep the footer in front once it has been followed.
  footer.addEventListener("click", (event) => {
    const link = event.target.closest('a[href^="/#"]');
    if (link && window.location.pathname === "/") link.blur();
  });
}

const mark = document.querySelector("[data-wordmark]");
if (mark && page && !reduceMotion) {
  const lens = mark.querySelector("[data-wm-lens]");
  const lit = mark.querySelector("[data-wm-lit]");
  lit.append(mark.querySelector(".wm-base").cloneNode(true));
  let size = { w: 0, h: 0, lw: 0, lh: 0 };
  const pos = { x: -9999, y: 0 };
  let pointer = null;
  let uncovered = 0; // how much of the footer the page has lifted off, 0 to 1
  let frame = 0;
  let near = false;

  const measure = () => {
    const w = mark.clientWidth;
    const h = mark.clientHeight;
    size = { w, h, lw: Math.max(w * 0.46, 240), lh: h * 1.5 };
    lens.style.width = `${size.lw}px`;
    lens.style.height = `${size.lh}px`;
    lit.style.width = `${w}px`;
  };
  // Scrolling the page off the footer carries the light across the word, from before its first letter.
  const fromScroll = () => {
    const eased = 1 - (1 - uncovered) ** 2;
    return { x: size.w * (-0.3 + 0.94 * eased), y: size.h * 0.58 };
  };
  const tick = () => {
    frame = 0;
    const target = pointer ?? fromScroll();
    const dx = target.x - pos.x;
    const dy = target.y - pos.y;
    pos.x += dx * 0.18;
    pos.y += dy * 0.18;
    const x = pos.x - size.lw / 2;
    const y = pos.y - size.lh / 2;
    lens.style.transform = `translate3d(${x}px, ${y}px, 0)`;
    lit.style.transform = `translate3d(${-x}px, ${-y}px, 0)`;
    if (Math.abs(dx) + Math.abs(dy) > 0.5) frame = requestAnimationFrame(tick);
  };
  const kick = () => {
    if (!frame) frame = requestAnimationFrame(tick);
  };
  const read = () => {
    uncovered = Math.min(1, Math.max(0, 1 - page.getBoundingClientRect().bottom / window.innerHeight));
  };

  // Only while the end of the page is on screen or above it, which is when the footer can be seen.
  const end = document.createElement("i");
  end.className = "page-end";
  page.append(end);
  new IntersectionObserver(([entry]) => {
    near = entry.isIntersecting || entry.boundingClientRect.top < 0;
    if (!near) return;
    measure();
    read();
    if (pos.x === -9999) Object.assign(pos, fromScroll());
    kick();
  }).observe(end);
  window.addEventListener(
    "scroll",
    () => {
      if (!near) return;
      read();
      kick();
    },
    { passive: true },
  );
  mark.addEventListener("pointermove", (event) => {
    if (event.pointerType === "touch") return;
    const box = mark.getBoundingClientRect();
    pointer = { x: event.clientX - box.left, y: event.clientY - box.top };
    kick();
  });
  mark.addEventListener("pointerleave", () => {
    pointer = null;
    kick();
  });
  new ResizeObserver(() => {
    measure();
    kick();
  }).observe(mark);
  mark.dataset.lit = "";
}

// ---- Copy buttons: data-copy="text" or data-copy-from="element id".
const COPY_ICON =
  '<span class="copy-icon" aria-hidden="true">' +
  '<svg class="i-copy" viewBox="0 0 14 14"><rect x="4.5" y="4.5" width="8" height="8" rx="1.75"/>' +
  '<path d="M9.5 2.5a1 1 0 0 0-1-1h-6a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1"/></svg>' +
  '<svg class="i-done" viewBox="0 0 14 14"><path d="m2.5 7.5 3 3 6-7"/></svg></span>';

function wireCopy(button, getText) {
  button.insertAdjacentHTML("afterbegin", COPY_ICON);
  const label = button.querySelector("[data-copy-label]");
  let timer = 0;
  button.addEventListener("click", async () => {
    let copied = true;
    try {
      await navigator.clipboard.writeText(getText());
    } catch {
      copied = false;
    }
    button.toggleAttribute("data-copied", copied);
    label.textContent = copied ? "Copied" : "Not copied";
    announce(copied ? "Copied to the clipboard." : "Copying isn’t allowed here. Select the text and copy it.");
    clearTimeout(timer);
    timer = setTimeout(() => {
      button.removeAttribute("data-copied");
      label.textContent = "Copy";
    }, 1800);
  });
}

for (const button of document.querySelectorAll("[data-copy], [data-copy-from]")) {
  const source = button.dataset.copyFrom ? document.getElementById(button.dataset.copyFrom) : null;
  wireCopy(button, () => (source ? source.textContent : button.dataset.copy));
}

// ---- Tabs: [data-tabs] wraps a role="tablist" and its panels. Arrow keys move between tabs.
for (const group of document.querySelectorAll("[data-tabs]")) {
  const list = group.querySelector('[role="tablist"]');
  const tabs = [...list.querySelectorAll('[role="tab"]')];
  const pill = document.createElement("i");
  pill.className = "tab-pill";
  list.prepend(pill);
  list.dataset.pill = "";

  const place = (animate) => {
    const tab = tabs.find((t) => t.getAttribute("aria-selected") === "true");
    pill.style.transitionDuration = animate ? "" : "0s";
    pill.style.width = `${tab.offsetWidth}px`;
    pill.style.transform = `translateX(${tab.offsetLeft}px)`;
  };
  const select = (tab, focus) => {
    for (const t of tabs) {
      const on = t === tab;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;
      const panel = document.getElementById(t.getAttribute("aria-controls"));
      panel.hidden = !on;
      if (on && !reduceMotion) {
        panel.animate(
          [
            { opacity: 0, transform: "translateY(6px)" },
            { opacity: 1, transform: "none" },
          ],
          { duration: 320, easing: OUT },
        );
      }
    }
    place(true);
    tab.scrollIntoView({ block: "nearest", inline: "nearest" });
    if (focus) tab.focus();
  };
  tabs.forEach((tab, i) => {
    tab.addEventListener("click", () => select(tab, false));
    tab.addEventListener("keydown", (event) => {
      const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
      const to = { Home: 0, End: tabs.length - 1 }[event.key];
      if (!step && to === undefined) return;
      event.preventDefault();
      select(tabs[to ?? (i + step + tabs.length) % tabs.length], true);
    });
  });
  place(false);
  new ResizeObserver(() => place(false)).observe(list);
  document.fonts?.ready.then(() => place(false));
}

// ---- The framed console. Between its two layouts the console is cramped, so there it is drawn at its
// comfortable width and scaled to fit the frame.
const view = document.querySelector(".window-view");
if (view) {
  const frame = view.querySelector("iframe");
  const FULL = 1180;
  const fit = () => {
    const width = view.clientWidth;
    // Close to full width the console is left alone: scaling by a hair only blurs it.
    const scale = width >= 900 && width < FULL - 60 ? width / FULL : 1;
    frame.style.width = scale < 1 ? `${FULL}px` : "";
    frame.style.height = scale < 1 ? `${view.clientHeight / scale}px` : "";
    frame.style.transform = scale < 1 ? `scale(${scale})` : "";
  };
  fit();
  new ResizeObserver(fit).observe(view);
}

// ---- Early-access form.
const form = document.querySelector("[data-waitlist]");
if (form) {
  const fields = form.querySelector("[data-form-fields]");
  const done = form.querySelector("[data-form-done]");
  const status = form.querySelector("[data-form-status]");
  const submit = form.querySelector('button[type="submit"]');
  const label = submit.querySelector("[data-submit-label]");
  const email = form.elements.namedItem("email");
  const emailError = form.querySelector('[data-error-for="email"]');

  const invalid = (message) => {
    email.setAttribute("aria-invalid", "true");
    emailError.textContent = message;
    email.classList.remove("is-shaking");
    requestAnimationFrame(() => email.classList.add("is-shaking"));
    email.focus();
  };
  const busy = (on) => {
    form.dataset.state = on ? "sending" : "";
    submit.setAttribute("aria-disabled", String(on));
    label.textContent = on ? "Sending" : "Request early access";
  };

  email.addEventListener("input", () => {
    if (!email.hasAttribute("aria-invalid")) return;
    email.removeAttribute("aria-invalid");
    emailError.textContent = "";
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (form.dataset.state === "sending") return;
    const value = email.value.trim();
    if (!value) return invalid("Enter your work email address.");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) {
      return invalid("That doesn’t look like an email address. Use one like you@company.com.");
    }
    const data = new FormData(form);
    const body = {
      email: value,
      company: String(data.get("company") || "").trim(),
      team_size: String(data.get("team_size") || ""),
      tools: data.getAll("tools").map(String),
      website: String(data.get("website") || ""),
    };
    status.textContent = "";
    busy(true);
    try {
      const response = await fetch(form.dataset.endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(result.error || `The server answered ${response.status}.`);
      form.reset();
      done.querySelector("[data-form-done-text]").textContent = `We’ll email ${value} when Team opens.`;
      fields.hidden = true;
      done.hidden = false;
      done.focus();
    } catch (error) {
      const reason = error instanceof TypeError ? "The server couldn’t be reached." : error.message;
      status.textContent = `Your request wasn’t sent. ${reason} Try again, or email us.`;
    }
    busy(false);
  });
}

// ---- Docs and rules: mark the section being read, fold the contents away on narrow screens,
// and give each code block a copy button and each section a link to itself.
const docNav = document.querySelector("[data-doc-nav]");
if (docNav) {
  const links = new Map([...docNav.querySelectorAll('a[href^="#"]')].map((a) => [a.getAttribute("href").slice(1), a]));
  const spy = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        for (const a of links.values()) a.removeAttribute("aria-current");
        links.get(entry.target.id)?.setAttribute("aria-current", "true");
      }
    },
    { rootMargin: "-15% 0px -75% 0px" },
  );
  for (const id of links.keys()) {
    const target = document.getElementById(id);
    if (target) spy.observe(target);
  }

  const fold = document.querySelector("[data-doc-toggle]");
  if (fold) {
    const setOpen = (open) => fold.setAttribute("aria-expanded", String(open));
    fold.addEventListener("click", () => setOpen(fold.getAttribute("aria-expanded") !== "true"));
    docNav.addEventListener("click", (event) => {
      if (event.target.closest("a")) setOpen(false);
    });
    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape" || fold.getAttribute("aria-expanded") !== "true") return;
      setOpen(false);
      fold.focus();
    });
  }
}

for (const pre of document.querySelectorAll(".prose > pre")) {
  const box = document.createElement("div");
  box.className = "codebox";
  pre.replaceWith(box);
  const button = document.createElement("button");
  button.type = "button";
  button.className = "copy";
  button.innerHTML = "<span data-copy-label>Copy</span>";
  box.append(pre, button);
  wireCopy(button, () => pre.textContent.trimEnd());
}

for (const heading of document.querySelectorAll(".prose > h2[id]")) {
  const link = document.createElement("a");
  link.className = "anchor";
  link.href = `#${heading.id}`;
  link.textContent = "#";
  link.setAttribute("aria-label", `Link to “${heading.textContent.trim()}”`);
  heading.append(link);
}

// ---- 404: say which address was not found.
const missing = document.querySelector("[data-missing-path]");
if (missing) missing.textContent = window.location.pathname.slice(0, 80);

// ---- Section entrances. Only what is still below the fold is held back, so nothing on screen flickers,
// and without scripting or with reduced motion everything is simply there.
if (!reduceMotion && "IntersectionObserver" in window) {
  const enter = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        entry.target.classList.add("is-in");
        enter.unobserve(entry.target);
      }
    },
    { rootMargin: "0px 0px -10% 0px" },
  );
  for (const el of document.querySelectorAll("[data-enter]")) {
    if (el.getBoundingClientRect().top < window.innerHeight) continue;
    el.classList.add("will-enter");
    enter.observe(el);
  }
}
