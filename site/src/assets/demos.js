// The home page's animated demos: the review loop in the hero, the UV reveal, and the Team diagram.
// No dependencies. Everything that moves animates transform or opacity only.
//
// The loop and the diagram are "reels": every moving part is one Web Animations track over the same
// repeating duration, so the whole demo is a function of time. That is what lets a reel be paused, jumped
// to a step, rebuilt on resize without losing its place, and shown as a still frame under reduced motion.

const reduce = window.matchMedia("(prefers-reduced-motion: reduce)");
const OUT = "cubic-bezier(0.16, 1, 0.3, 1)";
const IN_OUT = "cubic-bezier(0.62, 0, 0.2, 1)";
const SPRING = "cubic-bezier(0.34, 1.45, 0.64, 1)";

class Reel {
  constructor(seconds) {
    this.ms = seconds * 1000;
    this.anims = [];
  }

  // points: [seconds, value, easing used to arrive at this value]. The first value holds from the start
  // of the loop and the last to its end, so a track must end where it began.
  track(el, prop, points) {
    if (!el) return this;
    const frames = [];
    if (points[0][0] > 0) frames.push({ offset: 0, [prop]: points[0][1] });
    for (const [t, value, easing] of points) {
      if (easing && frames.length) frames[frames.length - 1].easing = easing;
      frames.push({ offset: Math.min(1, Math.max(0, (t * 1000) / this.ms)), [prop]: value });
    }
    const last = points[points.length - 1];
    if (last[0] * 1000 < this.ms) frames.push({ offset: 1, [prop]: last[1] });
    const anim = el.animate(frames, { duration: this.ms, iterations: Infinity, fill: "both" });
    anim.pause();
    this.anims.push(anim);
    return this;
  }

  // Visible between each [from, to] pair of seconds.
  shown(el, windows, fade = 0.2) {
    const points = [];
    for (const [from, to] of windows) points.push([from, 0], [from + fade, 1, "linear"], [to, 1], [to + fade, 0, "linear"]);
    return this.track(el, "opacity", points);
  }

  get time() {
    const first = this.anims[0];
    return first ? ((first.currentTime ?? 0) % this.ms) / 1000 : 0;
  }

  seek(seconds) {
    for (const a of this.anims) a.currentTime = seconds * 1000;
  }

  play() {
    for (const a of this.anims) a.play();
  }

  pause() {
    for (const a of this.anims) a.pause();
  }

  clear() {
    for (const a of this.anims) a.cancel();
    this.anims = [];
  }
}

// Runs a reel only while it is on screen, the tab is visible and nobody has paused it. With reduced motion
// it starts paused; the button still lets someone play it on purpose.
function drive(root, reel, toggle, what) {
  let inView = false;
  let paused = reduce.matches;
  const state = {
    get paused() {
      return paused;
    },
    sync() {
      if (inView && !paused && !document.hidden) reel().play();
      else reel().pause();
    },
  };
  const label = () => {
    toggle.toggleAttribute("data-paused", paused);
    toggle.setAttribute("aria-label", `${paused ? "Play" : "Pause"} the ${what}`);
  };
  toggle.hidden = false;
  label();
  toggle.addEventListener("click", () => {
    paused = !paused;
    label();
    state.sync();
  });
  new IntersectionObserver(
    ([entry]) => {
      inView = entry.isIntersecting;
      state.sync();
    },
    { threshold: 0.2 },
  ).observe(root);
  document.addEventListener("visibilitychange", state.sync);
  return state;
}

function onResize(el, fn) {
  let timer = 0;
  let width = el.clientWidth;
  new ResizeObserver(() => {
    if (el.clientWidth === width) return;
    width = el.clientWidth;
    clearTimeout(timer);
    timer = setTimeout(fn, 120);
  }).observe(el);
}

// ---------------------------------------------------------------- the headline's hidden sentence

// The second sentence of the headline is written in ink that shows only under UV. A pool of light arrives
// when the page loads, rests on the sentence, and follows the pointer anywhere in the hero. The lit copy of
// the sentence sits in a soft-edged lens that moves with the light, so the words nearest the light are the
// brightest. Without this script the sentence is simply lit.
function initHero(hero) {
  const ink = hero.querySelector("[data-hero-ink]");
  if (!ink || reduce.matches) return;
  const light = document.createElement("span");
  const lens = document.createElement("span");
  const lit = document.createElement("span");
  light.className = "hi-light";
  lens.className = "hi-lens";
  lit.className = "hi-lit";
  lit.textContent = ink.textContent;
  light.setAttribute("aria-hidden", "true");
  lens.setAttribute("aria-hidden", "true");
  lens.append(lit);
  ink.append(light, lens);

  let size = { lw: 0, lh: 0, gw: 0, gh: 0 };
  let home = { x: 0, y: 0 };
  const pos = { x: -700, y: -420 };
  let pointer = null;
  let pull = 0.05; // how quickly the light closes on where it is going
  let frame = 0;

  const measure = () => {
    const w = ink.offsetWidth;
    const h = ink.offsetHeight;
    size = { lw: Math.max(w * 1.3, 380), lh: Math.max(h * 3.4, 240), gw: Math.max(w * 2.1, 620), gh: Math.max(h * 7, 460) };
    home = { x: w / 2, y: h / 2 };
    lens.style.width = `${size.lw}px`;
    lens.style.height = `${size.lh}px`;
    light.style.width = `${size.gw}px`;
    light.style.height = `${size.gh}px`;
    // A hair wider than the sentence, so rounding can never make the lit copy wrap where the original does not.
    lit.style.width = `${Math.ceil(ink.getBoundingClientRect().width) + 1}px`;
  };
  const tick = () => {
    frame = 0;
    const target = pointer ?? home;
    const dx = target.x - pos.x;
    const dy = target.y - pos.y;
    pos.x += dx * pull;
    pos.y += dy * pull;
    const x = pos.x - size.lw / 2;
    const y = pos.y - size.lh / 2;
    lens.style.transform = `translate3d(${x}px, ${y}px, 0)`;
    lit.style.transform = `translate3d(${-x}px, ${-y}px, 0)`;
    light.style.transform = `translate3d(${pos.x - size.gw / 2}px, ${pos.y - size.gh / 2}px, 0)`;
    if (Math.abs(dx) + Math.abs(dy) > 0.5) frame = requestAnimationFrame(tick);
  };
  const kick = () => {
    if (!frame) frame = requestAnimationFrame(tick);
  };

  hero.addEventListener("pointermove", (event) => {
    if (event.pointerType === "touch") return;
    const box = ink.getBoundingClientRect();
    pointer = { x: event.clientX - box.left, y: event.clientY - box.top };
    pull = 0.16;
    kick();
  });
  hero.addEventListener("pointerleave", () => {
    pointer = null;
    pull = 0.07;
    kick();
  });
  onResize(ink, () => {
    measure();
    kick();
  });
  document.fonts?.ready.then(() => {
    measure();
    kick();
  });

  measure();
  hero.dataset.live = "";
  // Part of the one sequence on load: the words rise, then the light finds the sentence.
  lens.style.transform = light.style.transform = "translate3d(-2000px, -2000px, 0)";
  setTimeout(kick, 650);
}

// ---------------------------------------------------------------- the review loop

const LOOP = 19.4;
// Where each step starts, and a moment inside it when its result is on screen and nothing is moving.
const STEPS = [
  { at: 0, rest: 5.6 },
  { at: 6, rest: 9.2 },
  { at: 9.4, rest: 12.4 },
  { at: 12.6, rest: 17 },
];
const RESET = 18.8; // everything the loop added fades out from here, so the wrap to 0 is invisible

function initLoop(root) {
  const stage = root.querySelector(".loop-stage");
  const buttons = [...root.querySelectorAll("[data-step]")];
  const caption = root.querySelector("[data-loop-caption]");
  const narrow = window.matchMedia("(max-width: 760px)");
  const q = (selector) => stage.querySelector(selector);
  const row = (key) => q(`[data-row="${key}"]`);
  const lines = (name) => [...q(`[data-screen="${name}"] .term-flow`).children];
  let reel = new Reel(LOOP);
  let current = -1;

  for (const typed of stage.querySelectorAll(".ll-typed")) {
    const cover = document.createElement("i");
    cover.className = "ll-cover";
    typed.append(cover);
  }
  const scan = document.createElement("i");
  scan.className = "row-scan";
  row("d").append(scan);

  const move = (x, y, scale = 1) => `translate(${x}px, ${y}px) scale(${scale})`;

  function build() {
    reel.clear();
    reel = new Reel(LOOP);
    const cue = {};

    // ---- terminal: commands are typed, output lines resolve one after another
    const screen = (name, from, to, script) => {
      const el = q(`[data-screen="${name}"]`);
      const flow = el.firstElementChild;
      reel.shown(el, [[from, to]]);
      const pan = [[0, "translateY(0px)"]];
      let shift = 0;
      for (const [line, t, typing] of script) {
        if (line.dataset.cue) cue[line.dataset.cue] = t;
        reel.track(line, "opacity", [
          [t, 0],
          [t + 0.18, 1, "linear"],
        ]);
        const typed = line.querySelector(".ll-typed");
        if (typed) {
          const chars = typed.textContent.length;
          reel.track(typed.lastElementChild, "transform", [
            [t + 0.12, "translateX(0%)"],
            [t + 0.12 + typing, "translateX(103%)", `steps(${chars}, end)`],
          ]);
        } else {
          reel.track(line, "transform", [
            [t, "translateY(5px)"],
            [t + 0.35, "translateY(0px)", OUT],
          ]);
        }
        const needed = Math.max(0, line.offsetTop + line.offsetHeight + 14 - el.clientHeight);
        if (needed > shift) {
          const from = Math.max(t, pan[pan.length - 1][0]);
          pan.push([from, `translateY(${-shift}px)`], [from + 0.35, `translateY(${-needed}px)`, OUT]);
          shift = needed;
        }
      }
      if (pan.length > 1) reel.track(flow, "transform", pan);
    };

    const capture = lines("capture");
    screen("capture", 0.1, 5.8, [
      [capture[0], 0.3, 0.75],
      [capture[1], 1.3],
      [capture[2], 1.75, 0.5],
      [capture[3], 2.65],
      [capture[4], 3.0],
      [capture[5], 3.3],
      [capture[6], 3.6],
      [capture[7], 4.0],
      ...capture.slice(8).map((line, i) => [line, 4.55 + i * 0.12]),
    ]);

    const approve = lines("approve");
    const approveAt = [6.15, 7.4, 7.75, 8.15, 9.6, 10.1, 10.6];
    screen(
      "approve",
      6,
      12.4,
      approve.map((line, i) => [line, approveAt[i] ?? 10.6 + (i - 6) * 0.12, 0.9]),
    );

    const gate = lines("gate");
    let t = 14.1;
    screen(
      "gate",
      12.6,
      17.25,
      gate.map((line, i) => {
        if (i === 0) return [line, 13.5, 0.3];
        t += line.classList.contains("ll-gap") ? 0.14 : line.dataset.cue === "verdict" ? 0.34 : 0.16;
        return [line, t];
      }),
    );
    const failed = cue.verdict;

    const pass = lines("pass");
    screen(
      "pass",
      17.5,
      RESET + 0.1,
      pass.map((line, i) => [line, i === 0 ? 17.55 : 17.95 + i * 0.07, 0.25]),
    );

    const titles = [...q("[data-term-title]").children];
    reel.shown(titles[0], [[0.1, 5.8]]);
    reel.shown(titles[1], [[6, 12.4]]);
    reel.shown(titles[2], [[12.6, RESET + 0.1]]);

    // ---- repository: rows arrive in the inbox, two are approved and travel to the entries
    const rows = q('[data-lane="inbox"] .lane-rows');
    const style = getComputedStyle(rows);
    const pitch = parseFloat(style.getPropertyValue("--row-h")) + parseFloat(style.getPropertyValue("--row-gap"));
    const slot = row("c").offsetTop; // the first inbox slot, where the remaining proposal ends up
    const start = { a: slot - row("a").offsetTop, c: pitch, b: slot + 2 * pitch - row("b").offsetTop };
    const leave = { b: cue["row:b:approve"], a: cue["row:a:approve"] };
    const settle = leave.a + 0.95;

    for (const key of ["a", "b", "c"]) {
      const el = row(key);
      const enter = cue[`row:${key}`];
      const y = start[key];
      const path = [
        [enter, move(-12, y)],
        [enter + 0.5, move(0, y), OUT],
      ];
      if (key === "c") path.push([settle - 0.4, move(0, y)], [settle + 0.1, move(0, 0), IN_OUT]);
      else {
        const go = leave[key] + 0.2;
        path.push([go, move(0, y)], [go + 0.14, move(0, y, 1.03), OUT], [go + 0.8, move(0, 0), IN_OUT]);
        reel.track(el.querySelector(".m-src"), "opacity", [
          [leave[key], 1],
          [leave[key] + 0.12, 0, "linear"],
          [LOOP - 0.2, 0],
          [LOOP - 0.2, 1],
        ]);
        reel.track(el.querySelector(".m-ok"), "opacity", [
          [leave[key] + 0.05, 0],
          [leave[key] + 0.25, 1, "linear"],
          [LOOP - 0.2, 1],
          [LOOP - 0.2, 0],
        ]);
        reel.track(el.querySelector(".m-ok"), "transform", [
          [leave[key] + 0.05, "scale(0.6)"],
          [leave[key] + 0.5, "scale(1)", SPRING],
        ]);
      }
      path.push([LOOP - 0.2, move(0, 0)], [LOOP - 0.2, move(-12, y)]);
      reel.track(el, "transform", path);
      reel.shown(el, [[enter, RESET]], 0.25);
    }

    // the refused proposal: it arrives, the scanner passes over it, and it is turned away
    const refused = row("d");
    const stop = cue["row:d"];
    reel.shown(refused, [[stop, RESET]], 0.25);
    reel.track(refused, "transform", [
      [stop, move(-12, 0)],
      [stop + 0.45, move(0, 0), OUT],
      [stop + 0.62, move(0, 0)],
      [stop + 0.7, move(-5, 0), OUT],
      [stop + 0.8, move(4, 0), IN_OUT],
      [stop + 0.95, move(0, 0), OUT],
    ]);
    reel.track(scan, "transform", [
      [stop + 0.12, "translateX(-100%)"],
      [stop + 0.66, "translateX(100%)", "linear"],
    ]);
    reel.shown(scan, [[stop + 0.12, stop + 0.6]], 0.06);
    reel.track(refused.querySelector(".m-bad"), "opacity", [
      [stop + 0.55, 0],
      [stop + 0.7, 1, "linear"],
    ]);
    reel.track(refused.querySelector(".m-bad"), "transform", [
      [stop + 0.55, "scale(0.6)"],
      [stop + 1, "scale(1)", SPRING],
    ]);
    reel.shown(q("[data-note]"), [[settle + 0.1, RESET]], 0.3);

    // ---- sync: each agent file gains its lines
    for (const [i, file] of [...stage.querySelectorAll(".file")].entries()) {
      for (const [n, line] of [...file.querySelectorAll(".fl.is-add")].entries()) {
        const at = cue[`file:${i}`] + 0.1 + n * 0.14;
        reel.shown(line, [[at, RESET]], 0.25);
        reel.track(line, "transform", [
          [at, "translateX(-10px)"],
          [at + 0.5, "translateX(0px)", OUT],
        ]);
      }
    }

    // ---- the gate: two changes go around review, the check fails, they are taken out, it passes
    const undo = 17.2;
    const stray = row("x");
    reel.shown(stray, [[12.9, undo]], 0.25);
    reel.track(stray, "transform", [
      [12.9, "translateY(-8px)"],
      [13.35, "translateY(0px)", OUT],
    ]);
    reel.track(stray.querySelector(".m-bad"), "opacity", [
      [cue["flag:row"], 0],
      [cue["flag:row"] + 0.15, 1, "linear"],
    ]);
    reel.track(stray.querySelector(".m-bad"), "transform", [
      [cue["flag:row"], "scale(0.6)"],
      [cue["flag:row"] + 0.45, "scale(1)", SPRING],
    ]);
    const strayLine = q(".fl.is-stray");
    reel.shown(strayLine, [[13.2, undo]], 0.25);
    reel.track(strayLine, "transform", [
      [13.2, "translateX(-10px)"],
      [13.7, "translateX(0px)", OUT],
    ]);

    const ran = cue["file:1"] + 0.9;
    const passed = 17.95 + (pass.length - 1) * 0.07 + 0.1;
    const ci = (name) => q(`.ci-s.is-${name}`);
    const pop = (el, times) =>
      reel.track(
        el,
        "transform",
        times.flatMap((at) => [
          [at, "scale(0.88)"],
          [at + 0.45, "scale(1)", SPRING],
        ]),
      );
    reel.shown(ci("idle"), [
      [0, ran],
      [RESET, LOOP],
    ]);
    reel.shown(ci("run"), [
      [ran, ran + 0.7],
      [13.8, failed],
      [undo + 0.3, passed],
    ]);
    reel.shown(ci("pass"), [
      [ran + 0.7, 13.8],
      [passed, RESET],
    ]);
    reel.shown(ci("fail"), [[failed, undo + 0.3]]);
    pop(ci("pass"), [ran + 0.7, passed]);
    pop(ci("fail"), [failed]);
    reel.track(q(".ci-ring"), "transform", [
      [0, "rotate(0turn)"],
      [LOOP, `rotate(${Math.round(LOOP * 1.25)}turn)`, "linear"],
    ]);

    // ---- on a narrow screen the repository is a window: pan down to the files once memory is synced
    if (narrow.matches) {
      const pan = q("[data-pan]");
      const distance = Math.max(0, pan.offsetHeight - pan.parentElement.clientHeight);
      if (distance) {
        reel.track(pan, "transform", [
          [9.3, "translateY(0px)"],
          [10, `translateY(${-distance}px)`, IN_OUT],
          [RESET + 0.1, `translateY(${-distance}px)`],
          [LOOP - 0.1, "translateY(0px)", IN_OUT],
        ]);
      }
    }

    // ---- the step bars fill as their step plays
    for (const [i, button] of buttons.entries()) {
      const bar = button.querySelector(".step-bar");
      reel.track(bar, "transform", [
        [STEPS[i].at, "scaleX(0)"],
        [STEPS[i + 1]?.at ?? RESET, "scaleX(1)", "linear"],
        [LOOP - 0.1, "scaleX(1)"],
        [LOOP - 0.1, "scaleX(0)"],
      ]);
      reel.track(bar, "opacity", [
        [RESET, 1],
        [LOOP - 0.15, 0, "linear"],
        [LOOP - 0.05, 0],
        [LOOP - 0.05, 1],
      ]);
    }
  }

  // The approve screen's output names each entry twice (in capture and in approve): tell them apart.
  for (const line of lines("approve")) {
    if (line.dataset.cue?.startsWith("row:")) line.dataset.cue += ":approve";
  }

  function mark(index) {
    if (index === current) return;
    current = index;
    for (const [i, button] of buttons.entries()) {
      if (i === index) button.setAttribute("aria-current", "step");
      else button.removeAttribute("aria-current");
    }
    caption.replaceChildren(...buttons[index].querySelector(".step-text").cloneNode(true).childNodes);
  }

  const stepAt = (seconds) => STEPS.findLastIndex((step) => seconds >= step.at);
  const control = drive(root, () => reel, root.querySelector("[data-loop-toggle]"), "demo");

  for (const [i, button] of buttons.entries()) {
    button.addEventListener("click", () => {
      reel.seek(control.paused ? STEPS[i].rest : STEPS[i].at);
      mark(i);
    });
  }
  setInterval(() => {
    if (!control.paused && !document.hidden) mark(stepAt(reel.time));
  }, 200);

  const rebuild = () => {
    const at = reel.time;
    build();
    reel.seek(at);
    control.sync();
  };

  if (reduce.matches) {
    // No autoplay: hold the last step's result, which is also what the page shows without scripting.
    build();
    reel.seek(STEPS[3].rest);
    mark(3);
  } else {
    stage.dataset.arming = "";
    build();
    reel.seek(0);
    mark(0);
    setTimeout(() => {
      delete stage.dataset.arming;
      control.sync();
    }, 700);
  }
  onResize(stage, rebuild);
  narrow.addEventListener("change", rebuild);
  document.fonts?.ready.then(rebuild);
}

// ---------------------------------------------------------------- the UV reveal

function initReveal(sheet) {
  const paper = sheet.querySelector("[data-paper]");
  const text = paper.querySelector(".paper-text");
  const lens = sheet.querySelector("[data-lens]");
  const layer = sheet.querySelector("[data-uv-ink]");
  const toggle = sheet.querySelector("[data-uv-switch]");
  const ink = text.querySelector(".ink");
  layer.append(...[...text.children].map((node) => node.cloneNode(true)));

  let flood = reduce.matches;
  let size = { w: 0, h: 0 };
  let home = { x: 0, y: 0 };
  let top = 0; // the paper's top edge in the viewport, read once per scroll
  const pos = { x: 0, y: -400 };
  let pointer = null;
  let frame = 0;
  let inView = false;
  let found = true;

  const setFound = (value) => {
    if (value === found) return;
    found = value;
    sheet.dataset.found = String(value);
  };

  // Layout sizes, not screen rectangles, so a transform on an ancestor cannot skew them.
  function measure() {
    const width = paper.clientWidth;
    size = { w: width * 1.45, h: Math.min(Math.max(paper.clientHeight * 0.7, 200), 270) };
    home = {
      x: text.offsetLeft + ink.offsetLeft + ink.offsetWidth / 2,
      y: text.offsetTop + ink.offsetTop + ink.offsetHeight / 2,
    };
    top = paper.getBoundingClientRect().top;
    lens.style.width = `${size.w}px`;
    lens.style.height = `${size.h}px`;
    layer.style.width = `${width}px`;
  }

  // Scrolling the sheet up through the viewport carries the light from above the page down onto the hidden line.
  function fromScroll() {
    const view = window.innerHeight;
    const p = Math.min(1, Math.max(0, (view * 0.95 - top) / (view * 0.55)));
    const eased = 1 - (1 - p) ** 2;
    return { x: home.x * (0.55 + 0.45 * eased), y: -size.h * 0.7 + (home.y + size.h * 0.7) * eased };
  }

  function place() {
    const x = pos.x - size.w / 2;
    const y = pos.y - size.h / 2;
    lens.style.transform = `translate3d(${x}px, ${y}px, 0)`;
    layer.style.transform = `translate3d(${-x}px, ${-y}px, 0)`;
    const reach = found ? 1.25 : 1;
    setFound(
      Math.abs(pos.y - home.y) < size.h * 0.3 * reach && Math.abs(pos.x - home.x) < size.w * 0.36 * reach,
    );
  }

  function tick() {
    frame = 0;
    if (flood || !inView) return;
    const target = pointer ?? fromScroll();
    const dx = target.x - pos.x;
    const dy = target.y - pos.y;
    // The light trails what moves it a little, like a lamp in a hand.
    pos.x += dx * 0.2;
    pos.y += dy * 0.2;
    place();
    if (Math.abs(dx) + Math.abs(dy) > 0.5) frame = requestAnimationFrame(tick);
  }

  const kick = () => {
    if (!frame) frame = requestAnimationFrame(tick);
  };

  function apply() {
    sheet.dataset.mode = flood ? "uv" : "scrub";
    toggle.setAttribute("aria-checked", String(flood));
    if (flood) setFound(true);
    else {
      measure();
      Object.assign(pos, fromScroll());
      place();
    }
  }

  toggle.addEventListener("click", () => {
    flood = !flood;
    apply();
    kick();
  });
  paper.addEventListener("pointermove", (event) => {
    if (flood || event.pointerType === "touch") return;
    const box = paper.getBoundingClientRect();
    pointer = { x: event.clientX - box.left, y: event.clientY - box.top };
    kick();
  });
  paper.addEventListener("pointerleave", () => {
    pointer = null;
    kick();
  });
  window.addEventListener(
    "scroll",
    () => {
      if (!inView || flood) return;
      top = paper.getBoundingClientRect().top;
      kick();
    },
    { passive: true },
  );
  new IntersectionObserver(
    ([entry]) => {
      inView = entry.isIntersecting;
      if (inView && !flood) {
        measure();
        kick();
      }
    },
    { rootMargin: "100px 0px" },
  ).observe(sheet);
  onResize(paper, () => {
    if (!flood) apply();
  });
  document.fonts?.ready.then(() => {
    if (!flood) apply();
  });

  found = !flood; // force the first setFound to write the attribute
  apply();
}

// ---------------------------------------------------------------- the Team diagram

const TEAM = 12.8;

function initTeam(root) {
  const svg = root.querySelector("svg");
  const lit = {
    1: [[0.2, 2.6]],
    2: [[2.9, 4.6]],
    3: [[5, 10]],
    4: [[10.3, 12.3]],
  };
  let reel = new Reel(TEAM);
  const ease = (p) => (p < 0.5 ? 4 * p ** 3 : 1 - (-2 * p + 2) ** 3 / 2);

  function build() {
    reel.clear();
    reel = new Reel(TEAM);
    for (const packet of svg.querySelectorAll(".pk")) {
      const path = svg.querySelector(`#${packet.dataset.along}`);
      const length = path.getTotalLength();
      const from = Number(packet.dataset.at);
      const time = Math.max(0.8, length / 85);
      const samples = 14;
      const points = [];
      for (let i = 0; i <= samples; i += 1) {
        const p = ease(i / samples);
        const at = path.getPointAtLength(length * ("reverse" in packet.dataset ? 1 - p : p));
        points.push([from + (time * i) / samples, `translate(${at.x.toFixed(1)}px, ${at.y.toFixed(1)}px)`, "linear"]);
      }
      reel.track(packet, "transform", points);
      reel.track(packet, "opacity", [
        [from, 0],
        [from + 0.12, 1, "linear"],
        [from + time - 0.14, 1],
        [from + time, 0, "linear"],
      ]);
    }
    for (const [step, windows] of Object.entries(lit)) {
      for (const el of svg.querySelectorAll(`[data-label="${step}"] .t-on`)) reel.shown(el, windows, 0.25);
      reel.shown(root.querySelector(`[data-step="${step}"] .team-mark`), windows, 0.25);
    }
    const pulse = (name, at) =>
      reel.track(svg.querySelector(`[data-node="${name}"] .t-pulse`), "opacity", [
        [at, 0],
        [at + 0.15, 1, "linear"],
        [at + 0.9, 0, OUT],
      ]);
    pulse("reviewers", 6.25);
    pulse("pr", 11.5);
  }

  build();
  drive(root, () => reel, root.querySelector("[data-team-toggle]"), "diagram");
}

for (const el of document.querySelectorAll(".hero")) initHero(el);
for (const el of document.querySelectorAll("[data-loop]")) initLoop(el);
for (const el of document.querySelectorAll("[data-reveal]")) initReveal(el);
for (const el of document.querySelectorAll("[data-team]")) initTeam(el);
