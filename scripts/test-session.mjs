import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { Storage, checkHeaders, pageFor, shape, source as keySource } from "./page-key-fixture.mjs";

// ── The page key (page-key.js) ─────────────────────────────────────────────
// It keeps one key for this address and hands out headers. It sends nothing,
// and touches no page and no cookie.
for (const forbidden of ["fetch", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "postMessage", "BroadcastChannel", "document",
  "cookie =", "console.", "sessionStorage", "indexedDB", "import(", "eval(", "Math.random", "https://", "http://"]) {
  assert.ok(!keySource.includes(forbidden), `page-key.js must not use ${forbidden}`);
}
{
  // Made once, of 32 bytes from the browser's own generator, and the same for
  // every tab and every later page of the address.
  let asked = 0;
  const bytes = Uint8Array.from({ length: 32 }, (_, i) => 255 - 7 * i);
  const crypto = { getRandomValues(into) { asked++; assert.equal(into.length, 32); into.set(bytes); return into; } };
  const storage = new Storage();
  const first = pageFor(storage, crypto);
  assert.equal(Object.isFrozen(first), true);
  assert.deepEqual({ ...first.headers(false) }, { "X-Rootwell-Request": "1", "X-Rootwell-Page-Key": Buffer.from(bytes).toString("base64url") });
  assert.deepEqual({ ...first.headers(true) }, { ...first.headers(false), "Content-Type": "application/json" });
  assert.equal(first.kept(), true);
  assert.deepEqual([...storage.values.keys()], ["rootwell-page-key"]);
  const second = pageFor(storage);
  assert.deepEqual({ ...second.headers(false) }, { ...first.headers(false) }, "another tab uses the same key");
  assert.equal(asked, 1, "one key is made");
  // Another address, another port included, has a storage and a key of its own.
  assert.notEqual(pageFor(new Storage()).headers(false)["X-Rootwell-Page-Key"], first.headers(false)["X-Rootwell-Page-Key"]);
  // The person clears the site's data while a page is open: the page keeps to
  // one key, and it is the one stored.
  storage.values.clear();
  const again = second.headers(false)["X-Rootwell-Page-Key"];
  assert.match(again, shape);
  assert.equal(storage.getItem("rootwell-page-key"), again);
  assert.equal(second.headers(false)["X-Rootwell-Page-Key"], again);
}
// Something else under that name is never sent: a new key takes its place.
for (const kept of ["", "short", "x".repeat(43), "A".repeat(42) + "=", "A".repeat(44), "A".repeat(42) + "\n", "null"]) {
  const storage = new Storage({ "rootwell-page-key": kept });
  const key = pageFor(storage).headers(false)["X-Rootwell-Page-Key"];
  assert.match(key, shape);
  assert.notEqual(key, kept);
  assert.equal(Buffer.from(key, "base64url").toString("base64url"), key, "the server reads it back to the same 32 bytes");
  assert.equal(storage.getItem("rootwell-page-key"), key);
}
// A browser that keeps nothing: the page says so, and still has one key.
for (const [what, storage] of [["no storage at all", null],
  ["a full storage", { getItem: () => null, setItem() { throw new Error("QuotaExceededError"); } }],
  ["a storage that forgets", { getItem: () => null, setItem() {} }]]) {
  const page = pageFor(storage);
  assert.equal(page.kept(), false, what);
  assert.match(page.headers(false)["X-Rootwell-Page-Key"], shape, what);
  assert.equal(page.headers(false)["X-Rootwell-Page-Key"], page.headers(true)["X-Rootwell-Page-Key"], what);
}

// Every page loads it before any script that sends a request, and every
// request to Rootwell takes its headers from it. Only the engine loader, whose
// file is public code, and the workers, which reach no network, do without.
{
  const folders = ["../web/workbench/", "../cmd/rootwelld/auth/"];
  const files = folders.flatMap((folder) => fs.readdirSync(new URL(folder, import.meta.url)).map((name) => folder + name));
  const read = (file) => fs.readFileSync(new URL(file, import.meta.url), "utf8");
  const pages = files.filter((file) => file.endsWith(".html"));
  assert.equal(pages.length, 12);
  for (const file of pages) {
    const order = [...read(file).matchAll(/<script src="\/([a-z0-9_-]+\.js)"( defer)?><\/script>/g)].map((m) => m[1]);
    assert.deepEqual(order.slice(0, 2), ["theme.js", "page-key.js"], `${file} loads page-key.js before every script that sends`);
  }
  let requests = 0;
  for (const file of files.filter((name) => name.endsWith(".js") && !name.endsWith("/page-key.js"))) {
    const script = read(file);
    assert.ok(!/X-Rootwell-(Request|Page-Key)"/.test(script), `${file} writes the headers itself`);
    assert.ok(!script.includes("rootwell-page-key"), `${file} reads the page key`);
    if (!file.endsWith("/theme.js")) assert.ok(!script.includes("localStorage"), `${file} uses the browser's storage`);
    if (file.endsWith("/wasm-loader.js")) continue;
    const sends = script.split("fetch(").length - 1;
    assert.equal(script.split("headers: rootwellPage.headers(").length - 1, sends, `${file}: every request takes the page's headers`);
    requests += sends;
  }
  assert.ok(requests >= 12, `only ${requests} requests found`);
}

// ── The session on every page (session.js) ─────────────────────────────────
// Sign out from the rail: the server must confirm before the page leaves, and
// the script stays a network-only helper that never touches files or storage.
const source = fs.readFileSync(new URL("../web/workbench/session.js", import.meta.url), "utf8");
for (const forbidden of ["FileReader", "arrayBuffer", ".files", "localStorage", "sessionStorage", "indexedDB",
  "innerHTML", "Worker(", "import(", "eval(", "XMLHttpRequest", "sendBeacon", "WebSocket"]) {
  assert.ok(!source.includes(forbidden), `session.js must not use ${forbidden}`);
}
assert.deepEqual([...source.matchAll(/fetch\("([^"]+)"/g)].map((m) => m[1]), ["/api/session/use", "/api/session"],
  "session.js talks only to the session's endpoints");

// Every page but the two that come before a session.
const workspace = ["../web/workbench/", "../cmd/rootwelld/auth/"].flatMap((folder) => fs.readdirSync(new URL(folder, import.meta.url)).map((name) => folder + name))
  .filter((file) => file.endsWith(".html") && !/\/(login|setup)\.html$/.test(file));
assert.equal(workspace.length, 10);
for (const page of workspace) {
  const html = fs.readFileSync(new URL(page, import.meta.url), "utf8");
  assert.match(html, /<script src="\/?session\.js" defer><\/script>/, `${page} loads session.js`);
  assert.match(html, /<button class="(?:nav-item|shell-button)" id="rail-sign-out" type="button" hidden>/, `${page} has Sign out in its rail`);
  assert.equal((html.match(/aria-current="page"/g) || []).length, 1, `${page} marks exactly one current place`);
}

// opened is what the server answers when the page says that it is in use.
function fixture(reply, opened = async () => ({ status: 204 })) {
  const listeners = {}, acts = {}, waits = [];
  // The page's own part, where it says that the session ended.
  const element = (tag) => ({ tag, attributes: {}, children: [],
    setAttribute(name, value) { this.attributes[name] = value; },
    append(...parts) { this.children.push(...parts); },
    remove() { inner.children = inner.children.filter((one) => one !== this); } });
  const inner = { children: [], prepend(one) { this.children.unshift(one); } };
  const clock = { now: 1_700_000_000_000 };
  const label = { textContent: "Sign out" };
  const button = { hidden: true, disabled: false, querySelector: (selector) => (assert.equal(selector, "span"), label),
    addEventListener: (name, fn) => { listeners[name] = fn; } };
  const requests = [], visits = [], opens = [], replaced = [];
  const rootwellPage = pageFor();
  const context = {
    rootwellPage,
    Date: { now: () => clock.now },
    document: { getElementById: (id) => (assert.equal(id, "rail-sign-out"), button),
      querySelector: (selector) => (assert.equal(selector, ".page-inner"), inner), createElement: element,
      addEventListener: (name, fn, capture) => {
        if (name === "DOMContentLoaded") return fn();
        assert.equal(capture, true, `${name} is seen before the page's own scripts can stop it`);
        acts[name] = fn;
      } },
    window: {
      setTimeout: (fn, after) => { waits.push(after); clock.now += after; queueMicrotask(fn); },
      fetch: async (url, options) => {
        checkHeaders(rootwellPage, options);
        assert.equal(options.credentials, "same-origin");
        assert.equal(options.redirect, "error");
        if (url === "/api/session/use") { opens.push(options); return opened(); }
        requests.push({ url, options });
        return reply();
      },
      location: { assign: (url) => visits.push(url), replace: (url) => replaced.push(url) },
    },
  };
  vm.runInNewContext(source, context);
  return { session: context.window.rootwellSession, button, label, requests, visits, opens, replaced, acts, waits, clock, inner, click: () => listeners.click(),
    act: async (name, isTrusted = true) => { acts[name]({ isTrusted }); await settled(); } };
}
const settled = () => new Promise((resolve) => setTimeout(resolve, 0));

// A page says once that it opened, with the page key: its cookie alone does
// not count as use. Where nobody is signed in with both, it goes to the
// sign-in page; a server that is busy, stopped or away changes nothing.
for (const [status, goes] of [[204, []], [401, ["/login"]], [503, []], [400, []], [0, []]]) {
  const page = fixture(() => ({ status: 204 }), async () => { if (!status) throw new Error("offline"); return { status }; });
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(page.opens.length, 1, "it is said once");
  assert.equal(page.opens[0].method, "POST");
  assert.equal(page.opens[0].body, "{}");
  assert.deepEqual(page.replaced, goes, `the page after ${status}`);
  assert.deepEqual([page.requests.length, page.visits.length], [0, 0]);
}

// The tools ask the server for nothing, so somebody who works with one would
// lose the session after fifteen minutes. The page says that it is in use when
// the person does something in it, at most once a minute (ADR 0124).
{
  const page = fixture(() => ({ status: 204 }));
  await settled();
  assert.deepEqual(Object.keys(page.acts).sort(), ["change", "drop", "input", "keydown", "pointerdown"]);
  await page.act("pointerdown");
  assert.equal(page.opens.length, 1, "it was said a moment ago");
  page.clock.now += 59_999;
  await page.act("keydown");
  assert.equal(page.opens.length, 1, "at most once a minute");
  for (const what of Object.keys(page.acts)) {
    page.clock.now += 60_000;
    const before = page.opens.length;
    await page.act(what, false);
    assert.equal(page.opens.length, before, `a ${what} that a script made is nobody's use`);
    await page.act(what);
    await page.act(what);
    assert.equal(page.opens.length, before + 1, `a ${what} is use, and is said once`);
  }
  // Nobody there: nothing is said, however long the page stays open.
  const before = page.opens.length;
  page.clock.now += 3 * 60 * 60_000;
  await settled();
  assert.equal(page.opens.length, before);
  // A clock put back does not silence the page.
  page.clock.now -= 24 * 60 * 60_000;
  await page.act("keydown");
  assert.equal(page.opens.length, before + 1);
  assert.deepEqual([page.inner.children.length, page.replaced.length, page.visits.length], [0, 0, 0]);
}
// The session ended while the page was open. It stays, since it may hold a new
// key that is nowhere else, says so once, and goes on after a sign-in elsewhere.
{
  let answer = 204;
  const page = fixture(() => ({ status: 204 }), async () => ({ status: answer }));
  await settled();
  answer = 401;
  page.clock.now += 20 * 60_000;
  await page.act("pointerdown");
  assert.deepEqual(page.waits, [1000], "it asks once more, a moment later");
  assert.equal(page.opens.length, 3);
  assert.deepEqual([page.replaced, page.visits], [[], []], "the page is not left");
  assert.equal(page.inner.children.length, 1);
  const [note] = page.inner.children;
  assert.equal(note.attributes.role, "alert");
  assert.equal(note.className, "notice bad session-ended");
  const parts = note.children[0].children;
  assert.equal(parts.map((one) => one.textContent || one).join(""), "Your session has ended. Sign in again in a new tab, then go on here.");
  assert.deepEqual([parts[1].tag, parts[1].href, parts[1].target, parts[1].rel], ["a", "/login", "_blank", "noopener"]);
  await page.act("keydown");
  assert.equal(page.opens.length, 5, "it asks again at once while it is signed out");
  assert.equal(page.inner.children.length, 1, "and says so once");
  answer = 503;
  await page.act("pointerdown");
  assert.equal(page.inner.children.length, 1, "a busy server says nothing about the session");
  answer = 204;
  page.clock.now += 60_000;
  await page.act("pointerdown");
  assert.equal(page.inner.children.length, 0, "signed in again");
  const before = page.opens.length;
  await page.act("pointerdown");
  assert.equal(page.opens.length, before);
  answer = 401;
  page.clock.now += 20 * 60_000;
  await page.act("pointerdown");
  assert.equal(page.inner.children.length, 1, "a second end is said as well");
}
// The dialog for a code learns of the end first: the page says so at once, and
// takes the next thing the person does as a question whether it is over.
{
  const page = fixture(() => ({ status: 204 }));
  await settled();
  assert.equal(Object.isFrozen(page.session), true);
  page.session.ended();
  page.session.ended();
  assert.equal(page.inner.children.length, 1, "it is said once");
  assert.equal(page.inner.children[0].className, "notice bad session-ended");
  assert.deepEqual([page.opens.length, page.replaced.length, page.visits.length], [1, 0, 0], "the page is not left");
  await page.act("pointerdown");
  assert.equal(page.opens.length, 2, "it asks at once");
  assert.equal(page.inner.children.length, 0, "signed in again");
}
// A fresh code gives the session a new cookie. What was on its way with the
// old one is no end of the session.
{
  const answers = [204, 401, 204];
  const page = fixture(() => ({ status: 204 }), async () => ({ status: answers.shift() }));
  await settled();
  page.clock.now += 60_000;
  await page.act("pointerdown");
  assert.equal(page.opens.length, 3);
  assert.deepEqual([page.inner.children.length, page.replaced.length], [0, 0]);
}
// A server that is busy, stopped or away says nothing about the session, and one
// question at a time is enough.
for (const status of [503, 0]) {
  let answer = 204;
  const page = fixture(() => ({ status: 204 }), async () => { if (!answer) throw new Error("offline"); return { status: answer }; });
  await settled();
  answer = status;
  page.clock.now += 60_000;
  await page.act("pointerdown");
  assert.deepEqual([page.opens.length, page.inner.children.length, page.replaced.length], [2, 0, 0]);
}
{
  let release;
  const page = fixture(() => ({ status: 204 }), () => new Promise((resolve) => { release = () => resolve({ status: 204 }); }));
  release();
  await settled();
  page.clock.now += 60_000;
  await page.act("pointerdown");
  page.clock.now += 60_000;
  await page.act("pointerdown");
  assert.equal(page.opens.length, 2, "one question at a time");
  release();
  await settled();
  page.clock.now += 60_000;
  await page.act("pointerdown");
  assert.equal(page.opens.length, 3);
}

// Confirmed by the server: leave for the sign-in page.
const ok = fixture(() => ({ status: 204 }));
assert.equal(ok.button.hidden, false);
await ok.click();
assert.equal(ok.requests.length, 1);
assert.equal(ok.requests[0].url, "/api/session");
assert.equal(ok.requests[0].options.method, "DELETE");
assert.equal(ok.requests[0].options.headers["X-Rootwell-Request"], "1");
assert.equal(ok.requests[0].options.credentials, "same-origin");
assert.equal(ok.requests[0].options.redirect, "error");
assert.deepEqual(ok.visits, ["/login"]);

// Refused or lost: stay, say so, and allow another try.
for (const reply of [() => ({ status: 403 }), () => ({ status: 200 }), () => { throw new Error("offline"); }]) {
  const failed = fixture(reply);
  await failed.click();
  assert.deepEqual(failed.visits, []);
  assert.equal(failed.label.textContent, "Sign out failed; try again");
  assert.equal(failed.button.disabled, false);
}

// A second click while the first is pending sends nothing more.
let release;
const pending = fixture(() => new Promise((resolve) => { release = () => resolve({ status: 204 }); }));
const first = pending.click();
const second = pending.click();
assert.equal(pending.requests.length, 1, "a second click while pending must send nothing");
release();
await first;
await second;
assert.deepEqual(pending.visits, ["/login"]);

console.log("Sign out confirms with the server before leaving and reads no files.");
