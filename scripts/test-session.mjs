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
  assert.equal(pages.length, 11);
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

// The six pages in the menu.
for (const page of ["../web/workbench/certificates.html", "../cmd/rootwelld/auth/website-check.html", "../web/workbench/inspect.html",
  "../web/workbench/convert.html", "../web/workbench/request.html", "../cmd/rootwelld/auth/account.html"]) {
  const html = fs.readFileSync(new URL(page, import.meta.url), "utf8");
  assert.match(html, /<script src="\/?session\.js" defer><\/script>/, `${page} loads session.js`);
  assert.match(html, /<button class="(?:nav-item|shell-button)" id="rail-sign-out" type="button" hidden>/, `${page} has Sign out in its rail`);
  assert.equal((html.match(/aria-current="page"/g) || []).length, 1, `${page} marks exactly one current place`);
}

// opened is what the server answers when the page says that it opened.
function fixture(reply, opened = async () => ({ status: 204 })) {
  const listeners = {};
  const label = { textContent: "Sign out" };
  const button = { hidden: true, disabled: false, querySelector: (selector) => (assert.equal(selector, "span"), label),
    addEventListener: (name, fn) => { listeners[name] = fn; } };
  const requests = [], visits = [], opens = [], replaced = [];
  const rootwellPage = pageFor();
  vm.runInNewContext(source, {
    rootwellPage,
    document: { getElementById: (id) => (assert.equal(id, "rail-sign-out"), button),
      addEventListener: (name, fn) => { assert.equal(name, "DOMContentLoaded"); fn(); } },
    window: {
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
  });
  return { button, label, requests, visits, opens, replaced, click: () => listeners.click() };
}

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
