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
    users: [],
    keysOf: {}, // sign-in keys by person id, as an administrator is shown them: no key in them
    rules: [],
    repos: [{ slug: "acme/web", gate: "pass", memories: 0 }],
    ssoOnly: false,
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
      return json(200, { ok: true, sso: state.ssoOnly, sso_only: state.ssoOnly, version: "t", user, csrf: user ? "c" : undefined });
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
      const repos = state.repos.map((r) => ({ open: state.open.length, ...r }));
      const stale = repos.filter((r) => r.stale).length;
      return json(200, { ok: true, repos, stale, totals: { repos: repos.length, memories: 0, open: state.open.length, failing: 0 } });
    }
    let found;
    if ((found = /^\/api\/proposals\/(\d+)\/edit$/.exec(path))) {
      const old = state.open.find((x) => x.id === Number(found[1]));
      if (!old) return json(404, { ok: false, error: "no such proposal" });
      const edited = { ...old, id: old.id + 90, body: body.text, title: body.text, type: body.type, paths: body.paths, expires: body.expires, reviews: [], author: state.user.email };
      state.open = [edited, ...state.open.filter((x) => x.id !== old.id)];
      return json(200, { ok: true, proposal: edited });
    }
    if ((found = /^\/api\/users\/(\d+)\/keys$/.exec(path)) && method === "GET") {
      const person = state.users.find((u) => u.id === Number(found[1]));
      return json(200, { ok: true, user: person, keys: state.keysOf[person.id] || [] });
    }
    if ((found = /^\/api\/users\/(\d+)$/.exec(path)) && method === "POST") {
      const person = state.users.find((u) => u.id === Number(found[1]));
      Object.assign(person, body);
      return json(200, { ok: true, user: person });
    }
    if ((found = /^\/api\/keys\/(\d+)$/.exec(path)) && method === "DELETE") {
      for (const id of Object.keys(state.keysOf)) state.keysOf[id] = state.keysOf[id].filter((k) => k.id !== Number(found[1]));
      return json(200, { ok: true });
    }
    if (path === "/api/rules" && method === "GET") return json(200, { ok: true, rules: state.rules });
    if ((found = /^\/api\/rules\/(\d+)$/.exec(path)) && method === "POST") {
      const rule = state.rules.find((r) => r.id === Number(found[1]));
      Object.assign(rule, body);
      return json(200, { ok: true, rule });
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
    if (path === "/api/users") return json(200, { ok: true, users: state.users.map((u) => ({ ...u, keys: (state.keysOf[u.id] || []).length })) });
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

const MEI = { id: 3, email: "mei@acme.dev", name: "Mei", role: "member" };
const submitForm = (page) => [...page.root.walk()].find((e) => e.tagName === "FORM").fire("submit", { preventDefault() {} });
const type = (page, key, value) => {
  const input = page.root.querySelector(`[data-k="${key}"]`);
  input.value = value;
  input.fire("input", { target: input });
};
// Wait until something is true, however long this machine takes (up to a bound far beyond any real run).
// The new scenarios use it wherever they wait for the app to have done something.
async function until(what, label) {
  for (let i = 0; i < 3000; i++) {
    if (what()) return;
    await sleep(10);
  }
  throw new Error("never happened: " + label);
}
const edits = (state) => state.calls.filter((c) => /\/edit$/.test(c.path)).map((c) => ({ path: c.path, body: c.body }));

async function editing() {
  const { state, fetchImpl } = backend(GRACE);
  state.open = [proposal(1, "Use tabs.", { paths: ["src/**"] }), proposal(2, "An entry in a repository.", { origin: "inbox", entry_id: "mem_2" })];
  const page = makePage({ fetchImpl, hash: "#/inbox/1" });
  await sleep(ARMING);
  const out = { button: Boolean(page.button("Edit")) };
  page.key("e");
  await until(() => page.text().includes("Change this proposal"), "the edit form");
  out.formShown = true;
  out.focused = page.doc.activeElement.dataset.k || "";
  out.filledIn = [page.root.querySelector('[data-k="text"]').value, page.root.querySelector('[data-k="paths"]').value];
  out.repositoryFixed = page.root.querySelector('[data-k="repo"]').disabled === true;
  // Typing in the form is typing: 'a' and 'r' decide nothing.
  for (const ch of "are") page.key(ch);
  type(page, "text", "Use tabs in Makefiles.");
  type(page, "expires", "next year");
  submitForm(page);
  await until(() => page.text().includes("A date such as 2027-06-30"), "the bad date being pointed out");
  out.badDateStopped = edits(state).length === 0;
  type(page, "expires", "2099-01-31");
  submitForm(page);
  await until(() => page.location.hash === "#/inbox/91" && !page.text().includes("Change this proposal"), "the edited proposal on screen");
  out.sent = edits(state);
  out.hash = page.location.hash;
  out.shown = page.text().includes("Use tabs in Makefiles.") && !page.text().includes("Change this proposal");
  // What is on screen now is a new proposal that nobody has read: a key pressed at once decides nothing.
  page.key("a");
  await sleep(250);
  out.reviewsAtOnce = reviews(state);
  await sleep(ARMING);
  page.key("a");
  await sleep(250);
  out.reviewsLater = reviews(state);
  // An entry in a repository's inbox is not changed here.
  page.location.hash = "#/inbox/2";
  await sleep(ARMING);
  out.inboxButton = Boolean(page.button("Edit"));
  page.key("e");
  await until(() => page.text().includes("Edit it in the repository."), "being told where to edit it");
  out.inboxSays = true;
  out.inboxForm = page.text().includes("Change this proposal");
  return out;
}

async function editingAsMember() {
  const { state, fetchImpl } = backend(MEI);
  state.open = [proposal(1, "Mine: use tabs."), proposal(2, "Someone else's.", { author: "zoe@acme.dev" })];
  const page = makePage({ fetchImpl, hash: "#/inbox/1" });
  await sleep(ARMING);
  const out = { ownButton: Boolean(page.button("Edit")), approve: Boolean(page.button("Approve")), reject: Boolean(page.button("Reject")) };
  page.key("a");
  page.key("r");
  await sleep(100);
  out.rejectForm = Boolean(page.root.querySelector('[data-k="comment"]'));
  page.key("e");
  await until(() => page.text().includes("Change this proposal"), "the member's edit form");
  type(page, "text", "Mine: use tabs in Makefiles.");
  submitForm(page);
  await until(() => page.location.hash === "#/inbox/91", "the member's edit being saved");
  out.sent = edits(state).map((c) => c.path);
  page.location.hash = "#/inbox/2";
  await sleep(ARMING);
  out.othersButton = Boolean(page.button("Edit"));
  page.key("e");
  await sleep(50);
  out.othersForm = page.text().includes("Change this proposal");
  out.reviews = reviews(state);
  return out;
}

async function peopleAdmin() {
  const { state, fetchImpl } = backend(ADA);
  state.users = [
    { ...ADA, disabled: 0, repos: ["*"] },
    { ...GRACE, disabled: 0, repos: ["acme/web"] },
  ];
  state.keysOf = { 2: [{ id: 7, label: "laptop", created: "2026-12-01T10:00:00Z", last_used: null }, { id: 8, label: "", created: "2026-12-02T10:00:00Z", last_used: "2026-12-03T10:00:00Z" }] };
  const page = makePage({ fetchImpl, hash: "#/people" });
  await until(() => page.text().includes("Only acme/web"), "the roster");
  const out = { rosterSaysOnly: page.text().includes("Only acme/web"), panelBefore: page.text().includes("repositories and sign-in keys") };
  [...page.root.walk()].filter((e) => e.tagName === "BUTTON" && e.textContent === "Manage")[1].click();
  await until(() => page.text().includes("repositories and sign-in keys"), "the person's panel");
  out.panel = page.text().includes("Grace: repositories and sign-in keys");
  out.access = page.root.querySelector('[data-k="access"]').value;
  out.keyShown = page.text().includes("laptop") && page.text().includes("No label");
  out.noSecret = !page.text().includes("mst_u_");
  type(page, "access", "acme/web  acme/api");
  page.root.querySelectorAll("form")[0].fire("submit", { preventDefault() {} });
  await until(() => page.text().includes("Only acme/web, acme/api"), "the saved access in the roster");
  out.saved = state.calls.filter((c) => c.method === "POST" && c.path === "/api/users/2").map((c) => c.body);
  out.rosterAfter = page.text().includes("Only acme/web, acme/api");
  [...page.root.walk()].find((e) => e.tagName === "BUTTON" && e.getAttribute("aria-label") === "Revoke the key laptop").click();
  await until(() => !page.text().includes("laptop"), "the revoked key leaving the list");
  out.revoked = state.calls.filter((c) => c.method === "DELETE").map((c) => c.path);
  out.keyGone = !page.text().includes("laptop");
  page.button("Close").click();
  await until(() => !page.text().includes("repositories and sign-in keys"), "the panel closing");
  out.closed = !page.text().includes("repositories and sign-in keys");
  return out;
}

async function ruleEditing() {
  const { state, fetchImpl } = backend(ADA);
  state.rules = [{ id: 3, repo: "acme/*", path: "docs", reviewers: ["grace@acme.dev"], min_approvals: 1, allow_self: true, note: "docs owners" }];
  const page = makePage({ fetchImpl, hash: "#/rules" });
  await until(() => page.text().includes("docs owners"), "the rules");
  const out = { title: page.text().includes("Add a rule") };
  page.button("Edit").click();
  await until(() => page.text().includes("Change rule 3"), "the rule in the form");
  out.editing = page.text().includes("Change rule 3") && Boolean(page.button("Save rule"));
  out.filled = ["rrepo", "path", "reviewers", "min", "note"].map((k) => page.root.querySelector(`[data-k="${k}"]`).value);
  out.selfChecked = page.root.querySelector('[data-k="self"]').checked === true;
  type(page, "min", "1");
  type(page, "rrepo", "acme/web");
  submitForm(page);
  await until(() => !page.text().includes("Change rule 3"), "the changed rule being saved");
  out.sent = state.calls.filter((c) => c.method === "POST" && c.path.startsWith("/api/rules")).map((c) => ({ path: c.path, body: c.body }));
  out.back = page.text().includes("Add a rule") && !page.text().includes("Change rule 3");
  // A member sees the rules and no way to change them.
  const member = backend(MEI);
  member.state.rules = state.rules;
  const other = makePage({ fetchImpl: member.fetchImpl, hash: "#/rules" });
  await until(() => other.text().includes("docs owners"), "the rules, for a member");
  out.memberSeesRule = other.text().includes("docs owners");
  out.memberButtons = Boolean(other.button("Edit")) || Boolean(other.button("Remove"));
  return out;
}

async function quietRepository() {
  const { state, fetchImpl } = backend(GRACE);
  state.repos = [
    { slug: "acme/web", gate: "pass", memories: 0, pushed: "2026-12-11T10:00:00Z", stale: false, quiet_days: 0 },
    { slug: "acme/old", gate: "pass", memories: 3, pushed: "2026-11-01T10:00:00Z", stale: true, quiet_days: 41 },
    { slug: "acme/new", gate: "unknown", memories: 0, pushed: null, stale: true, quiet_days: 12 },
  ];
  const page = makePage({ fetchImpl, hash: "#/repos" });
  await until(() => page.text().includes("acme/old"), "the repositories");
  return {
    lead: page.text().includes("2 repositories have stopped pushing"),
    row: page.text().includes("No push for 41 days"),
    never: page.text().includes("Never pushed, connected 12 days ago"),
    fresh: !page.text().includes("No push for 0 days"),
  };
}

async function providerOnly() {
  const { state, fetchImpl } = backend(GRACE);
  state.signedIn = false;
  state.ssoOnly = true;
  const page = makePage({ fetchImpl, hash: "" });
  await until(() => page.text().includes("single sign-on"), "the sign-in page");
  const link = [...page.root.walk()].find((e) => e.tagName === "A" && e.textContent.includes("single sign-on"));
  submitForm(page);
  await sleep(100);
  return { keyField: Boolean(page.root.querySelector('[data-k="key"]')), link: link ? link.getAttribute("href") : "", asked: state.calls.some((c) => c.path === "/api/session") };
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
    editing: await editing(),
    editingAsMember: await editingAsMember(),
    peopleAdmin: await peopleAdmin(),
    ruleEditing: await ruleEditing(),
    quietRepository: await quietRepository(),
    providerOnly: await providerOnly(),
  };
  console.log(JSON.stringify(result));
})().catch((e) => {
  console.error("scenario failed:", e);
  process.exit(1);
});
