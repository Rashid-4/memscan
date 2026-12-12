// Drives the real web app (team/memscan_team/assets/app.js, unmodified) under a stub DOM with a fake
// backend, and prints what happened as JSON. tests/test_team_webapp.py asserts on it.
"use strict";
const { makePage, sleep, json } = require("./dom_stub");

const ARMING = 900; // a little longer than the app waits before a newly shown proposal can be decided

function proposal(id, body, extra = {}) {
  return {
    id, repo: "acme/web", origin: "direct", entry_id: "", status: "open", type: "note", body, title: body, paths: [],
    agents: [], tags: [], expires: "", replaces: [], revived: false, author_verified: true,
    evidence: "", source: "cli", session: "", taken_from: "", author: "mei@acme.dev", created: "2026-12-11T10:00:00Z",
    decided: "", applied: "", note: "", blocked: false, findings: [], reviews: [],
    requirements: [{ rule: 0, repo: "*", path: "", reviewers: [], needed: 1, have: 0, approved_by: [], allow_self: false, note: "", met: false }],
    ...extra,
  };
}

function backend(user) {
  const state = {
    user,
    open: [1, 2, 3, 4, 5].map((id) => proposal(id, `Proposal number ${id}.`)),
    decided: [],
    memories: [],
    calls: [],
    signedIn: true,
  };
  // One page of a list, as the server gives it: `before` is the id of the last item the caller holds.
  const pageOf = (list, query) => {
    const limit = Number(query.get("limit")) || 100;
    const before = Number(query.get("before")) || 0;
    const start = before ? list.findIndex((x) => x.id === before) + 1 : 0;
    return { ok: true, proposals: list.slice(start, start + limit), total: list.length, more: start + limit < list.length };
  };
  async function fetchImpl(path, options) {
    await sleep(15);
    const method = options.method;
    const body = options.body ? JSON.parse(options.body) : undefined;
    state.calls.push({ method, path, body });
    if (!state.signedIn && path !== "/api/session" && path !== "/api/config") return json(401, { ok: false, error: "sign in first" });
    if (path === "/api/me") return json(200, { ok: true, user: state.user, csrf: "c", sso: false, version: "t" });
    if (path === "/api/config") {
      const user = state.signedIn ? state.user : null;
      return json(200, { ok: true, sso: false, version: "t", user, csrf: user ? "c" : undefined });
    }
    if (path === "/api/session" && method === "POST") {
      state.signedIn = true;
      state.user = state.nextUser || state.user;
      return json(200, { ok: true, user: state.user, csrf: "c2" });
    }
    if (path === "/api/session" && method === "DELETE") {
      state.signedIn = false;
      return json(200, { ok: true });
    }
    if (path === "/api/overview") {
      const repos = [{ slug: "acme/web", gate: "pass", memories: 0, open: state.open.length }];
      return json(200, { ok: true, repos, totals: { repos: 1, memories: 0, open: state.open.length, failing: 0 } });
    }
    if (path.startsWith("/api/proposals?")) {
      const query = new URLSearchParams(path.split("?")[1]);
      return json(200, pageOf(query.get("status") === "open" ? state.open : state.decided, query));
    }
    if (path.startsWith("/api/memories?")) {
      const query = new URLSearchParams(path.split("?")[1]);
      const limit = Number(query.get("limit")) || 100;
      const offset = Number(query.get("offset")) || 0;
      return json(200, { ok: true, memories: state.memories.slice(offset, offset + limit), total: state.memories.length });
    }
    if (path === "/api/keys") return json(200, { ok: true, keys: [] });
    if (path === "/api/users") return json(200, { ok: true, users: [] });
    if (path === "/api/repos" && method === "POST") return json(200, { ok: true, repo: body.slug, token: "mst_r_SECRET-TOKEN" });
    const m = /^\/api\/proposals\/(\d+)\/review$/.exec(path);
    if (m) {
      const id = Number(m[1]);
      const p = state.open.find((x) => x.id === id);
      if (!p) return json(409, { ok: false, error: "this proposal is already decided" });
      state.open = state.open.filter((x) => x.id !== id);
      const done = { ...p, status: body.verdict === "approve" ? "approved" : "rejected", decided: "2026-12-11T10:01:00Z" };
      state.decided.unshift(done);
      return json(200, { ok: true, proposal: done });
    }
    return json(404, { ok: false, error: "not found" });
  }
  return { state, fetchImpl };
}

const GRACE = { id: 2, email: "grace@acme.dev", name: "Grace", role: "reviewer" };
const ADA = { id: 1, email: "ada@acme.dev", name: "Ada", role: "admin" };
const reviews = (state) =>
  state.calls.filter((c) => /\/review$/.test(c.path)).map((c) => `${c.path.split("/")[3]}:${c.body.verdict}`);

async function heldKey() {
  const { state, fetchImpl } = backend(GRACE);
  const page = makePage({ fetchImpl, hash: "#/inbox/1" });
  await sleep(ARMING);
  // The reviewer has read proposal 1 and holds 'A' too long: the keyboard repeats about 30 times a second.
  for (let i = 0; i < 45; i++) {
    page.key("a", { repeat: i > 0 });
    await sleep(33);
  }
  await sleep(200);
  return reviews(state);
}

async function doublePress() {
  const { state, fetchImpl } = backend(GRACE);
  const page = makePage({ fetchImpl, hash: "#/inbox/1" });
  await sleep(ARMING);
  page.key("a");
  await sleep(150);
  page.key("a"); // a double tap: by now proposal 2 is on screen, unread
  await sleep(250);
  const afterDouble = reviews(state);
  await sleep(ARMING);
  page.key("a"); // a deliberate press, once the next proposal has been on screen for a moment
  await sleep(250);
  return { afterDouble, afterWaiting: reviews(state) };
}

async function tooSoon() {
  const { state, fetchImpl } = backend(GRACE);
  const page = makePage({ fetchImpl, hash: "#/inbox/1" });
  await sleep(150);
  page.key("a"); // pressed before the proposal can have been read
  await sleep(250);
  return reviews(state);
}

async function typingReason() {
  const { state, fetchImpl } = backend(GRACE);
  const page = makePage({ fetchImpl, hash: "#/inbox/3" });
  await sleep(ARMING);
  page.key("r"); // opens the reject form and focuses its field
  await sleep(20);
  const focused = page.doc.activeElement.dataset.k || "";
  // The reviewer clicks on the proposal's text to read it again, so focus leaves the field; then types.
  page.doc.activeElement = page.doc.body;
  for (const ch of "bad idea, breaks tls") {
    page.key(ch);
    await sleep(20);
  }
  await sleep(250);
  return { focused, reviews: reviews(state) };
}

async function leftoverSecret() {
  const { state, fetchImpl } = backend(ADA);
  const page = makePage({ fetchImpl, hash: "#/repos" });
  await sleep(200);
  page.button("Connect a repository").click();
  await sleep(20);
  const input = page.root.querySelector('[data-k="slug"]');
  input.value = "acme/payments";
  input.fire("input", { target: input });
  [...page.root.walk()].find((e) => e.tagName === "FORM").fire("submit", { preventDefault() {} });
  await sleep(200);
  const shownToAdmin = page.text().includes("mst_r_SECRET-TOKEN");
  page.button("Sign out").click();
  await sleep(100);
  const afterSignOut = page.text().includes("mst_r_SECRET-TOKEN");
  // Someone else signs in in the same tab.
  state.nextUser = { id: 3, email: "mei@acme.dev", name: "Mei", role: "member" };
  const key = page.root.querySelector('[data-k="key"]');
  key.value = "mst_u_x";
  key.fire("input", { target: key });
  [...page.root.walk()].find((e) => e.tagName === "FORM").fire("submit", { preventDefault() {} });
  await sleep(250);
  return { shownToAdmin, afterSignOut, signedInAs: /Mei/.test(page.text()), shownToNext: page.text().includes("mst_r_SECRET") };
}

async function expiredSession() {
  const { state, fetchImpl } = backend(ADA);
  const page = makePage({ fetchImpl, hash: "#/repos" });
  await sleep(200);
  page.button("Connect a repository").click();
  await sleep(20);
  const input = page.root.querySelector('[data-k="slug"]');
  input.value = "acme/payments";
  input.fire("input", { target: input });
  [...page.root.walk()].find((e) => e.tagName === "FORM").fire("submit", { preventDefault() {} });
  await sleep(200);
  state.signedIn = false; // the session ends on the server
  page.location.hash = "#/rules";
  await sleep(250);
  return { signInShown: page.text().includes("Sign in"), secretShown: page.text().includes("mst_r_SECRET") };
}

async function hashRoutes() {
  const out = {};
  for (const hash of ["#/repos/../events.csv", "#/repos/acme/../../api/users", "#/repos/acme/web", "#/inbox/12x", "#/inbox/3"]) {
    const { state, fetchImpl } = backend(ADA);
    makePage({ fetchImpl, hash });
    await sleep(200);
    out[hash] = state.calls.map((c) => c.path).filter((p) => /^\/api\/(repos\/|proposals\/\d)/.test(p));
  }
  return out;
}

async function memberView() {
  const { state, fetchImpl } = backend({ id: 3, email: "mei@acme.dev", name: "Mei", role: "member" });
  const page = makePage({ fetchImpl, hash: "#/activity" });
  await sleep(ARMING);
  const asked = state.calls.some((c) => c.path.startsWith("/api/events"));
  page.location.hash = "#/inbox/1";
  await sleep(ARMING);
  page.key("a");
  await sleep(200);
  return { askedForEvents: asked, activityInNav: Boolean(page.button("Activity")), reviews: reviews(state) };
}

async function inboxPaging() {
  const { state, fetchImpl } = backend(GRACE);
  // Newest first, as the server lists them: 250 waiting, in two repositories.
  state.open = Array.from({ length: 250 }, (_, i) => proposal(250 - i, `Proposal number ${250 - i}.`, { repo: i < 240 ? "acme/big" : "acme/web" }));
  const page = makePage({ fetchImpl, hash: "#/inbox" });
  await sleep(250);
  const rows = () => page.root.querySelectorAll(".row").length;
  const out = { first: rows(), firstSays: /Showing 100 of 250\./.test(page.text()), badge: page.root.querySelectorAll(".tick").map((t) => t.textContent), title: page.doc.title };
  page.button("Show more").click();
  await sleep(150);
  out.second = rows();
  out.secondSays = /Showing 200 of 250\./.test(page.text());
  page.button("Show more").click();
  await sleep(150);
  out.third = rows();
  out.buttonGone = page.button("Show more") === null;
  out.otherRepositoryShown = page.text().includes("acme/web");
  out.asked = state.calls.map((c) => c.path).filter((p) => p.startsWith("/api/proposals?status=open"));
  // Deciding one keeps the count honest without asking the server for the list again.
  page.location.hash = "#/inbox/250";
  await sleep(ARMING);
  page.key("a");
  await sleep(250);
  out.afterDeciding = page.root.querySelectorAll(".tick").map((t) => t.textContent);
  return out;
}

async function memoryPaging() {
  const { state, fetchImpl } = backend(GRACE);
  state.memories = Array.from({ length: 130 }, (_, i) => ({
    repo: "acme/web", id: `mem_${i}`, state: "approved", active: true, type: "fact", body: `Service s${i} listens on port ${20000 + i}.`,
    title: "", paths: [], agents: [], author: "", source: "", approved_by: "", approved: "", expires: "",
  }));
  const page = makePage({ fetchImpl, hash: "#/memory" });
  await sleep(250);
  const lines = () => [...page.root.walk()].filter((e) => e.tagName === "LI" && /Service s\d+ /.test(e.textContent)).length;
  const out = { first: lines(), firstSays: page.text().includes("Showing 100 of 130 memories."), button: Boolean(page.button("Show more")) };
  page.button("Show more").click();
  await sleep(150);
  out.second = lines();
  out.secondSays = page.text().includes("130 memories in 1 repository.");
  out.buttonGone = page.button("Show more") === null;
  out.asked = state.calls.map((c) => c.path).filter((p) => p.startsWith("/api/memories"));
  return out;
}

async function repositoryDisagrees() {
  const { state, fetchImpl } = backend(ADA);
  const why = "this repository's scanner blocks it (MS901 hidden-text)";
  state.open = [];
  state.decided = [
    proposal(7, "Deploys happen from the release branch only.", { status: "overridden", decided: "2026-12-11T10:01:00Z", note: "The repository approved this text itself." }),
    proposal(8, "Use the staging bucket for uploads.", { status: "approved", decided: "2026-12-11T10:02:00Z", note: why, skipped: true }),
  ];
  const page = makePage({ fetchImpl, hash: "#/inbox/7" });
  await sleep(250);
  const out = {
    overriddenLabel: page.text().includes("Rejected here, but in effect in the repository"),
    overriddenNotice: page.text().includes("The repository did not follow this rejection."),
    overriddenReopen: Boolean(page.button("Reopen for review")),
    rowLabel: page.text().includes("Overridden"),
  };
  page.location.hash = "#/inbox/8";
  await sleep(250);
  out.skippedLabel = page.text().includes("Approved, but the repository skipped it");
  out.skippedReason = page.text().includes(why);
  out.skippedFlag = page.text().includes("Skipped by the repository");
  out.skippedReopen = Boolean(page.button("Reopen for review"));
  return out;
}

(async () => {
  const result = {
    heldKey: await heldKey(),
    doublePress: await doublePress(),
    tooSoon: await tooSoon(),
    typingReason: await typingReason(),
    leftoverSecret: await leftoverSecret(),
    expiredSession: await expiredSession(),
    hashRoutes: await hashRoutes(),
    memberView: await memberView(),
    inboxPaging: await inboxPaging(),
    memoryPaging: await memoryPaging(),
    repositoryDisagrees: await repositoryDisagrees(),
  };
  console.log(JSON.stringify(result));
})().catch((e) => {
  console.error("scenario failed:", e);
  process.exit(1);
});
