import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { checkHeaders, pageFor } from "./page-key-fixture.mjs";

const rootwellPage = pageFor();

// Website check: a verdict, the chain the server sends and what to fix, built
// from the server's report with textContent only; one request per check.
const source = fs.readFileSync(new URL("../cmd/rootwelld/auth/website-check.js", import.meta.url), "utf8");
const html = fs.readFileSync(new URL("../cmd/rootwelld/auth/website-check.html", import.meta.url), "utf8");
const css = fs.readFileSync(new URL("../web/workbench/rootwell.css", import.meta.url), "utf8");
for (const forbidden of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "localStorage", "sessionStorage"]) {
  assert.ok(!source.includes(forbidden), `website-check.js must not use ${forbidden}`);
}
assert.deepEqual([...source.matchAll(/fetch\("([^"]+)"/g)].map((m) => m[1]), ["/api/session", "/api/website-check"]);
// Besides the check, the page asks only for the watched sites, to watch one,
// and for the kept certificates to compare with, and after a refusal whether the
// person is still signed in; stopping is on Watched sites.
assert.deepEqual([...new Set([...source.matchAll(/"(\/api\/[^"]+)"/g)].map((m) => m[1]))].sort(), ["/api/inventory", "/api/session", "/api/watch", "/api/watch/add", "/api/website-check"]);
assert.match(html, /<link rel="stylesheet" href="\/rootwell\.css">/);
assert.match(html, /<a class="nav-item" href="\/website-check" aria-current="page">/);
assert.doesNotMatch(html, /type="checkbox"|demo|see an example|website-examples|synthetic/i, "no consent box, examples or demos on the page");

class Node {
  constructor(tag) { this.tag = tag; this.children = []; this.textContent = ""; this.className = ""; this.attributes = {}; this.hidden = false; this.disabled = false; this.value = ""; this.listeners = {}; this.type = "";
    this.classList = { add: (c) => { this.className = (this.className + " " + c).trim(); } }; }
  appendChild(child) { this.children.push(child); return child; }
  replaceChildren(...children) { this.children = children; }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  text() { return [this.textContent, ...this.children.map((c) => c.text())].join(" ").replace(/\s+/g, " ").trim(); }
  all(predicate) { return [this, ...this.children.flatMap((c) => c.all(predicate))].filter(predicate); }
}

// watch is the stand-in for /api/watch: the sites, and whether a phone code
// was entered lately.
// inventory is the stand-in for /api/inventory: the kept certificates.
function fixture({ reply, hash = "", watch = { sites: [], fresh: true, freshAsked: 0, calls: [] }, inventory = { status: 200, records: [], calls: 0 }, session = () => answer(401, "sign in first") } = {}) {
  const asked = [];
  const ids = {}; const byId = (id) => ids[id] ??= new Node("div");
  const requests = []; const docListeners = {}; const timers = [];
  const watchReply = (url, options) => {
    const body = options.body ? JSON.parse(options.body) : null;
    watch.calls.push({ url, method: options.method, body });
    if (url === "/api/watch") return answer(200, { sites: watch.sites });
    if (url === "/api/watch/add") { watch.sites.push({ target: body.target, added_at: "2026-11-27T10:00:00Z" }); return answer(201, watch.sites.at(-1)); }
    if (!watch.fresh) return answer(428, "Enter a code from your phone first.");
    watch.sites = watch.sites.filter((site) => site.target !== body.target);
    return answer(204, "");
  };
  const document = { getElementById: byId, createElement: (t) => new Node(t), createElementNS: (_, t) => new Node(t), hidden: false,
    addEventListener: (name, fn) => { docListeners[name] = fn; } };
  vm.runInNewContext(source, {
    rootwellPage, document, location: { hash }, AbortController, Date, JSON, Number, URL, decodeURIComponent,
    AbortSignal: { timeout: (after) => `over in ${after} ms` },
    setTimeout: (run, after) => timers.push({ run, after, set: true }), clearTimeout: (id) => { if (id) timers[id - 1].set = false; },
    fetch: async (url, options) => { checkHeaders(rootwellPage, options); if (url.startsWith("/api/watch")) return watchReply(url, options);
      if (url === "/api/session") { assert.equal(options.method, "GET"); assert.equal(options.signal, "over in 5000 ms", "the question has a limit"); asked.push(url); return session(); }
      if (url === "/api/inventory") { inventory.calls = (inventory.calls || 0) + 1; assert.equal(options.method, "GET");
        await inventory.wait; return answer(inventory.status, inventory.status === 200 ? { generation: 3, records: inventory.records } : "sign in first"); } requests.push({ url, options }); return reply(); },
    rootwellFresh: async () => { watch.freshAsked++; watch.fresh = true; return true; },
  });
  ids["site-form"].requestSubmit = () => ids["site-form"].listeners.submit({ preventDefault() {} });
  return { ids, requests, asked, watch, docListeners, timers, submit: async (site) => { ids.site.value = site; await ids["site-form"].listeners.submit({ preventDefault() {} }); } };
}
const answer = (status, body) => ({ ok: status >= 200 && status < 300, status, text: async () => (typeof body === "string" ? body : JSON.stringify(body)) });
const days = (n) => new Date(Date.now() + n * 86400000).toISOString();
const leaf = { fingerprint: "AA", subject: "shop.example.com", issuer: "R11", role: "leaf", sent: true, in_date: true, use: "path", not_before: days(-16), not_after: days(74) };
const inter = { fingerprint: "BB", subject: "R11", issuer: "ISRG Root X1", role: "intermediate", sent: true, in_date: true, use: "path", not_before: days(-400), not_after: days(500) };
const root = { fingerprint: "CC", subject: "ISRG Root X1", role: "trust-anchor", sent: false, in_date: true, use: "path", not_before: days(-3000), not_after: days(3000) };
const healthy = { hostname: "shop.example.com", port: 443, state: "verified", trusted: true, trust_source: "public", path: [leaf, inter, root], presented: [leaf, inter], findings: [], observed_at: new Date().toISOString(), tls_version: "TLS 1.3", address: "203.0.113.5" };
const note = (code, title, certificates = []) => ({ code, level: "note", title, detail: title + " detail.", action: "", certificates });

// A check may wait for its turn on the server: after six seconds the page says
// that it still runs, and why it may take long. Once it is answered, nothing
// of it comes any more.
{
  let arrive;
  const f = fixture({ reply: () => new Promise((resolve) => { arrive = resolve; }) });
  const checked = f.submit("shop.example.com");
  await new Promise(setImmediate);
  const status = f.ids["site-status"];
  assert.equal(status.textContent, "Checking shop.example.com…");
  assert.deepEqual(f.timers.map(({ after, set }) => [after, set]), [[60000, true], [6000, true]]);
  f.timers[1].run();
  assert.equal(status.textContent, "Still checking shop.example.com… It may be waiting for its turn behind a watched website.");
  assert.equal(status.className, "meta busy");
  assert.equal(f.ids["site-check"].disabled, true, "one check at a time");
  arrive(answer(200, healthy));
  await checked;
  assert.equal(status.textContent, "");
  assert.deepEqual(f.timers.map(({ set }) => set), [false, false], "an answered check leaves no timer");
  f.timers[1].run();
  assert.equal(status.textContent, "", "nor a word that comes late");
}

// A healthy site: a good verdict, the whole chain with the root, nothing to fix.
{
  const f = fixture({ reply: () => answer(200, healthy) });
  await f.submit("  shop.example.com ");
  assert.equal(f.requests.length, 1);
  assert.equal(f.requests[0].options.method, "POST");
  assert.equal(f.requests[0].options.credentials, "same-origin");
  assert.deepEqual(JSON.parse(f.requests[0].options.body), { target: "shop.example.com", confirm: true });
  const page = f.ids["site-result"];
  assert.equal(page.hidden, false);
  assert.match(page.text(), /Everything is in order/);
  assert.equal(page.all((n) => /^link (ok|broken)$/.test(n.className)).length, 3);
  assert.match(page.text(), /74 days left/);
  // Long lives read as months and years, as on every other page.
  assert.match(page.text(), /16 months left/);
  assert.match(page.text(), /8 years left/);
  assert.doesNotMatch(page.text(), /500 days|3000 days/);
  assert.match(page.text(), /Built into devices/);
  assert.match(page.text(), /Nothing to fix/);
  assert.match(page.text(), /203\.0\.113\.5:443/);
  assert.match(page.text(), /does not check whether the certificate authority has revoked/);
  assert.doesNotMatch(page.text(), /Also sent by the server|Needs a fix|Good to know/);
}

// What emanat.az sends: the chain, an older chain for old devices and a root.
// All green, both explained once, nothing to fix.
{
  const cross = { fingerprint: "DD", subject: "Root R46", role: "intermediate", sent: true, in_date: true, use: "older-path", not_before: days(-900), not_after: days(4000) };
  const oldest = { fingerprint: "EE", subject: "AAA Certificate Services", role: "intermediate", sent: true, in_date: true, use: "root", not_before: days(-7000), not_after: days(760) };
  const report = { ...healthy, presented: [leaf, inter, cross, oldest], findings: [note("older-chain", "The server also sends a chain for older devices", ["DD"]), note("sent-root", "The server sends a root certificate", ["EE"])] };
  const f = fixture({ reply: () => answer(200, report) });
  await f.submit("emanat.az");
  const page = f.ids["site-result"];
  assert.match(page.text(), /Everything is in order/);
  assert.match(page.text(), /Nothing to fix/);
  assert.match(page.text(), /Also sent by the server/);
  assert.match(page.text(), /For older devices/);
  assert.match(page.text(), /Devices already have it/);
  assert.match(page.text(), /Good to know .*older devices/);
  assert.doesNotMatch(page.text(), /Needs a fix/);
  assert.equal(page.all((n) => /^link extra$/.test(n.className)).length, 2);
}

// A certificate that belongs to no chain is amber, named and listed to fix.
{
  const stray = { fingerprint: "FF", subject: "Old Issuer", role: "intermediate", sent: true, in_date: true, use: "unrelated", not_before: days(-60), not_after: days(300) };
  const report = { ...healthy, state: "attention", presented: [leaf, inter, stray],
    findings: [{ code: "unrelated", level: "attention", title: "The server sends a certificate that does not belong here", detail: "\u201cOld Issuer\u201d is not part of any chain.", action: "Remove \u201cOld Issuer\u201d.", certificates: ["FF"] }] };
  const f = fixture({ reply: () => answer(200, report) });
  await f.submit("shop.example.com");
  const page = f.ids["site-result"];
  assert.match(page.children[0].className, /verdict soon/);
  assert.equal(page.all((n) => /^link warn$/.test(n.className)).length, 1);
  assert.match(page.text(), /Old Issuer Not part of this chain · Needs a fix/);
  assert.match(page.text(), /How to fix it .*Remove/);
}

// A missing intermediate is drawn where it should be, dashed.
{
  const report = { ...healthy, state: "failed", trusted: false, trust_source: "", path: [leaf], presented: [leaf],
    findings: [{ code: "missing-issuer", level: "failed", title: "\u201cR11\u201d is missing from the chain", detail: "The server does not send \u201cR11\u201d.", action: "Add \u201cR11\u201d after the website certificate.", certificates: [] }] };
  const f = fixture({ reply: () => answer(200, report) });
  await f.submit("shop.example.com");
  const page = f.ids["site-result"];
  const missing = page.all((n) => n.className === "link missing");
  assert.equal(missing.length, 1);
  assert.match(missing[0].text(), /R11 Missing · The server does not send it/);
  assert.equal(page.all((n) => n.className === "link broken").length, 0, "the website certificate itself is fine");
  assert.equal(page.text().split("The server does not send \u201cR11\u201d.").length - 1, 1, "the verdict's words are not repeated in the fix");
  assert.match(page.text(), /How to fix it .*Add \u201cR11\u201d after the website certificate\./);
}

// What the server sends past a missing issuer is kept, not called extra.
{
  const upper = { fingerprint: "EE", subject: "Upper Issuer", role: "intermediate", sent: true, position: 2, in_date: true, use: "unplaced", not_before: days(-60), not_after: days(300) };
  const report = { ...healthy, state: "failed", trusted: false, trust_source: "", path: [leaf], presented: [leaf, upper],
    findings: [
      { code: "missing-issuer", level: "failed", title: "\u201cR11\u201d is missing from the chain", detail: "The server does not send \u201cR11\u201d.", action: "Add \u201cR11\u201d after the website certificate.", certificates: [] },
      { code: "unplaced", level: "note", title: "Rootwell can place \u201cUpper Issuer\u201d once the chain is fixed", detail: "The chain breaks before \u201cUpper Issuer\u201d.", action: "Keep it for now. Fix the chain, then check again.", certificates: ["EE"] }] };
  const f = fixture({ reply: () => answer(200, report) });
  await f.submit("shop.example.com");
  const page = f.ids["site-result"];
  const extras = page.all((n) => /^link /.test(n.className) && /Upper Issuer/.test(n.text()));
  assert.equal(extras.length, 1);
  assert.equal(extras[0].className, "link extra");
  assert.match(extras[0].text(), /Upper Issuer Not placed yet \u00b7 Checked again once the chain is fixed/);
  assert.doesNotMatch(extras[0].text(), /Needs a fix|Not part of this chain/);
  assert.match(page.text(), /Keep it for now\. Fix the chain, then check again\./);
}

// An internal server trusted through the person's own saved root.
{
  const saved = { ...root, subject: "Company Root" };
  const report = { ...healthy, hostname: "10.0.0.5", port: 8443, address: "10.0.0.5", trust_source: "saved", saved_root: "Company Root", path: [leaf, inter, saved],
    findings: [note("saved-root", "Trusted through your own root \u201cCompany Root\u201d", ["CC"])] };
  const f = fixture({ reply: () => answer(200, report) });
  await f.submit("10.0.0.5:8443");
  assert.deepEqual(JSON.parse(f.requests[0].options.body), { target: "10.0.0.5:8443", confirm: true });
  const text = f.ids["site-result"].text();
  assert.match(text, /10\.0\.0\.5:8443 sends a complete, valid certificate, trusted through your root \u201cCompany Root\u201d\./);
  assert.match(text, /Company Root Your saved root/);
  assert.match(text, /10\.0\.0\.5:8443/);
}

// A name in another script goes as its xn-- form, with its port.
{
  const f = fixture({ reply: () => answer(200, healthy) });
  await f.submit("bak\u0131.lab.az:8443");
  assert.deepEqual(JSON.parse(f.requests[0].options.body), { target: "xn--bak-lua.lab.az:8443", confirm: true });
  const g = fixture({ reply: () => answer(200, healthy) });
  await g.submit("bak\u0131.lab.az/path");
  assert.equal(g.requests.length, 0);
}

// A broken site: the failed finding leads, its fix is listed.
{
  const broken = { ...healthy, state: "failed", trusted: false, path: [], presented: [leaf],
    findings: [{ code: "missing", level: "failed", title: "A certificate is missing", detail: "The server does not send the intermediate.", action: "Serve the full chain.", certificates: [] }] };
  const f = fixture({ reply: () => answer(200, broken) });
  await f.submit("shop.example.com");
  const text = f.ids["site-result"].text();
  assert.match(text, /A certificate is missing/);
  assert.match(text, /How to fix it/);
  assert.match(text, /Serve the full chain\./);
  assert.match(f.ids["site-result"].children[0].className, /verdict bad/);
}

// Refusals and failures say so, in words, and keep the button usable.
for (const [reply, expected] of [
  [() => answer(400, "Enter a website name or address, with its port if it is not 443."), /name or address/],
  [() => answer(502, "Nothing answers on port 8443 at 10.0.0.5."), /Nothing answers on port 8443/],
  [() => answer(502, "a.".repeat(126) + "a was not found. " + "x".repeat(500)), /a was not found/],
  [() => answer(502, "x".repeat(800)), /^The website could not be checked\.$/],
  [() => answer(401, "sign in first"), /^Your session has ended\. Sign in again\.$/],
  [() => answer(200, "{not json"), /did not finish/],
  [() => answer(200, { hostname: "x" }), /did not finish/],
  [() => { throw new Error("offline"); }, /did not finish/],
]) {
  const f = fixture({ reply });
  await f.submit("shop.example.com");
  assert.match(f.ids["site-status"].textContent, expected);
  assert.equal(f.ids["site-status"].className, "error-text", "a failure stops the ring");
  assert.equal(f.asked.length, reply.toString().includes("401") ? 1 : 0, "only a refusal asks who is signed in");
  assert.equal(f.ids["site-check"].disabled, false);
  assert.equal(f.ids["site-result"].children.length, 0, "a failed check draws no result");
}

// A fresh code in another tab ends a check that was under way, but not the
// session: the page asks before it says that the session ended, and where it
// gets no answer it does not say so.
for (const [session, expected] of [
  [() => answer(200, { stage: "ready", fresh: true }), "The check was stopped. Try again."],
  [() => answer(200, { stage: "code" }), "Your session has ended. Sign in again."],
  [() => answer(503, "busy"), "The check was stopped. Try again."],
  [() => answer(401, { stage: "ready" }), "Your session has ended. Sign in again."],
  [() => answer(200, "{not json"), "The check was stopped. Try again."],
  [() => { throw new Error("offline, or out of time"); }, "The check was stopped. Try again."],
]) {
  const f = fixture({ reply: () => answer(401, "session or check no longer available"), session });
  await f.submit("shop.example.com");
  assert.equal(f.ids["site-status"].textContent, expected);
  assert.equal(f.ids["site-status"].className, "error-text");
  assert.equal(f.ids["site-check"].disabled, false);
  assert.equal(f.asked.length, 1);
}
// What it learns about an older check never lands under a newer one.
{
  let release, n = 0;
  const f = fixture({ reply: () => (n++ === 0 ? answer(401, "sign in first") : answer(200, healthy)), session: () => new Promise((resolve) => { release = resolve; }) });
  const first = f.submit("old.example.com");
  await new Promise(setImmediate);
  await f.submit("shop.example.com");
  release(answer(401, "sign in first"));
  await first;
  assert.equal(f.ids["site-status"].textContent, "");
  assert.equal(f.ids["site-result"].hidden, false);
}

// A new check clears the last result first: a failure never stands above an
// older site's verdict.
{
  let n = 0;
  const f = fixture({ reply: () => (n++ === 0 ? answer(200, healthy) : answer(502, "10.0.0.5 did not answer on port 443 in time.")) });
  await f.submit("shop.example.com");
  assert.equal(f.ids["site-result"].hidden, false);
  await f.submit("10.0.0.5");
  assert.equal(f.ids["site-result"].children.length, 0);
  assert.equal(f.ids["site-result"].hidden, true);
  assert.match(f.ids["site-status"].textContent, /did not answer/);
}

// An empty or spaced entry sends nothing.
for (const bad of ["", "   ", "shop example.com"]) {
  const f = fixture({ reply: () => answer(200, healthy) });
  await f.submit(bad);
  assert.equal(f.requests.length, 0);
  assert.match(f.ids["site-status"].textContent, /Enter a website/);
}

// Certificates links here with the name after #.
{
  const f = fixture({ reply: () => answer(200, healthy), hash: "#mail.example.com" });
  assert.equal(f.ids.site.value, "mail.example.com");
}

// A link that is not well formed names nothing, and stops nothing after it.
{
  const f = fixture({ reply: () => answer(200, healthy), hash: "#%E0%A4%A" });
  assert.equal(f.ids.site.value, "");
  assert.equal(typeof f.docListeners.visibilitychange, "function");
}

// A certificate that has not started says when it starts, in amber: browsers
// refuse it until then, however long it lasts.
{
  for (const [start, words] of [[0.4, "Starts today"], [1.5, "Starts tomorrow"], [3.5, "Starts in 3 days"]]) {
    const next = { ...leaf, in_date: false, not_before: days(start), not_after: days(90) };
    const f = fixture({ reply: () => answer(200, { ...healthy, path: [next, inter, root], presented: [next, inter] }) });
    await f.submit("shop.example.com");
    const pill = f.ids["site-result"].all((n) => n.textContent === words)[0];
    assert.ok(pill, words);
    assert.equal(pill.className, "pill pill-early");
    assert.doesNotMatch(f.ids["site-result"].text(), /(89|90) days left/);
  }
}

// Watching: a checked site can be watched, is then named Watched with a link
// to Watched sites, and the list itself lives on that page, not here.
{
  const settle = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
  const watch = { sites: [{ target: "intranet.lab:8443", added_at: "2026-11-26T10:00:00Z", state: "failed" }], fresh: true, freshAsked: 0, calls: [] };
  const f = fixture({ reply: () => answer(200, healthy), watch });
  await settle();
  assert.equal(f.ids["watched-list"], undefined, "no watched list on Website check");
  await f.submit("shop.example.com");
  await settle();
  const row = f.ids["site-result"].children[2];
  assert.match(row.text(), /^Watch this site Rootwell then checks it every six hours/);
  await row.children[0].listeners.click();
  await settle();
  assert.deepEqual(watch.calls.filter((c) => c.url === "/api/watch/add").map((c) => c.body), [{ target: "shop.example.com" }]);
  assert.match(row.text(), /^Watched Rootwell checks it every six hours\. It is listed on Watched sites$/);
  assert.equal(row.children.at(-1).href, "/watched");
  assert.equal(f.requests.length, 1, "watching sends no second check");
  assert.equal(watch.calls.filter((c) => c.url === "/api/watch/remove").length, 0, "nothing is stopped from here");
  // A site watched already says so at once.
  await f.submit("intranet.lab:8443");
  await settle();
  assert.match(f.ids["site-result"].children[2].text(), /^Watched /);
}

// The certificate you keep: the website certificate the site sent is found in
// Certificates by its whole fingerprint; a name alone only finds the kept
// certificate the site should be sending.
{
  const settle = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
  const sentHex = "ab".repeat(32);
  const colons = (hex) => hex.toUpperCase().match(/../g).join(":");
  const sent = { ...leaf, fingerprint: sentHex, not_after: days(74) };
  const report = { ...healthy, presented: [sent, inter], path: [sent, inter, root] };
  const record = (hex, extra) => ({ fingerprint: colons(hex), subject: "CN=shop.example.com", dns_names: ["shop.example.com"], ip_addresses: [], not_after: days(74), ...extra });
  const kept = async (records, site = "shop.example.com", answerOf = report, status = 200) => {
    const inventory = { status, records, calls: 0 };
    const f = fixture({ reply: () => answer(200, { ...answerOf, hostname: site }), inventory });
    await f.submit(site);
    await settle();
    assert.equal(inventory.calls, 2, "the kept list is read when the page opens, for Your sites, and once per check");
    assert.equal(f.requests.length, 1, "reading the kept list is not a second check");
    return f.ids["site-result"].children[1];
  };
  const linkOf = (row) => row.all((n) => n.tag === "a")[0];

  // The same certificate.
  let row = await kept([record("cd".repeat(32), { dns_names: ["other.example.com"] }), record(sentHex)]);
  assert.equal(row.hidden, false);
  assert.equal(row.children[0].className, "notice good");
  assert.match(row.text(), /^This is the certificate you keep in Rootwell. See it in Certificates$/);
  assert.equal(linkOf(row).href, "/certificates#" + sentHex);

  // One that was replaced: the newer one is named.
  const newerHex = "ef".repeat(32);
  row = await kept([record(sentHex, { replaced_by: colons(newerHex) }), record(newerHex, { not_after: days(400) })]);
  assert.equal(row.children[0].className, "notice weak");
  assert.match(row.text(), /^The site still sends a certificate you have replaced. Put the newer one on the server. See the newer one$/);
  assert.equal(linkOf(row).href, "/certificates#" + newerHex);

  // Another certificate for this name that ends later: put it on the server.
  // A wildcard one label above counts; the latest kept one is named.
  row = await kept([record("01".repeat(32), { dns_names: ["*.example.com"], not_after: days(200) }), record("02".repeat(32), { dns_names: ["*.example.com"], not_after: days(300) })]);
  assert.equal(row.children[0].className, "notice weak");
  assert.match(row.text(), /^The site does not send the certificate you keep for this name. Yours ends .+, later than the one the site sends: put yours on the server. See yours$/);
  assert.equal(linkOf(row).href, "/certificates#" + "02".repeat(32));

  // The site's own ends later: perhaps renewed elsewhere.
  row = await kept([record("03".repeat(32), { not_after: days(10) })]);
  assert.equal(row.children[0].className, "notice info");
  assert.match(row.text(), /^The site sends a different certificate from the one you keep for this name, and it ends later than yours \(.+\)\. If it is yours, add it in Certificates so Rootwell watches it\. See the one you keep$/);

  // Browsers refuse a certificate before its first day and after its last, so
  // one kept for later is not recommended before it starts, and one that has
  // ended is not recommended at all.
  const shown = (t) => new Date(t).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
  const early = (hex, extra) => record(hex, { not_before: days(5), not_after: days(400), ...extra });
  row = await kept([early("10".repeat(32))]);
  assert.equal(row.children[0].className, "notice info");
  assert.equal(row.text(), `The site does not send the certificate you keep for this name. Browsers accept yours from ${shown(days(5))}: put it on the server then. See yours`);
  assert.equal(linkOf(row).href, "/certificates#" + "10".repeat(32));
  // With one that works today beside it, today's is named, though it ends
  // sooner; but not one that ends before the site's own.
  row = await kept([early("11".repeat(32)), record("12".repeat(32), { not_before: days(-5), not_after: days(90) })]);
  assert.equal(row.children[0].className, "notice weak");
  assert.match(row.text(), /: put yours on the server\. See yours$/);
  assert.equal(linkOf(row).href, "/certificates#" + "12".repeat(32));
  row = await kept([early("13".repeat(32)), record("14".repeat(32), { not_before: days(-5), not_after: days(60) })]);
  assert.match(row.text(), /put it on the server then\. See yours$/);
  assert.equal(linkOf(row).href, "/certificates#" + "13".repeat(32));
  // An early one that ends before the site's own changes nothing.
  row = await kept([early("15".repeat(32), { not_after: days(30) })]);
  assert.match(row.text(), /it ends later than yours/);
  // The second it starts, it works.
  row = await kept([early("16".repeat(32), { not_before: new Date(Date.now() - 1000).toISOString() })]);
  assert.match(row.text(), /put yours on the server\. See yours$/);
  // The replaced one is still sent, and the newer one does not work yet, or
  // not any more.
  row = await kept([record(sentHex, { replaced_by: colons(newerHex) }), early(newerHex)]);
  assert.equal(row.children[0].className, "notice info");
  assert.equal(row.text(), `The site still sends a certificate you have replaced. Browsers accept the newer one from ${shown(days(5))}: put it on the server then. See the newer one`);
  row = await kept([record(sentHex, { replaced_by: colons(newerHex) }), record(newerHex, { not_before: days(-90), not_after: days(-1) })]);
  assert.equal(row.children[0].className, "notice weak");
  assert.equal(row.text(), "The site still sends a certificate you have replaced, and the newer one has ended too. Renew it, then put it on the server. See the newer one");
  // The newer one was replaced too: the newest is named, whatever the ones
  // between say, and however they are ordered in the list.
  const between = "5b".repeat(32);
  for (const middle of [{ not_after: days(-1) }, { not_before: days(5), not_after: days(400) }, { not_after: days(500) }]) {
    const records = [record(sentHex, { replaced_by: colons(between) }), record(between, { replaced_by: colons(newerHex), ...middle }), record(newerHex, { not_after: days(400) })];
    for (const list of [records, [...records].reverse()]) {
      row = await kept(list);
      assert.equal(row.text(), "The site still sends a certificate you have replaced. Put the newer one on the server. See the newer one");
      assert.equal(linkOf(row).href, "/certificates#" + newerHex);
    }
  }
  row = await kept([record(sentHex, { replaced_by: colons(between) }), record(between, { replaced_by: colons(newerHex), not_after: days(400) }), early(newerHex)]);
  assert.match(row.text(), /Browsers accept the newer one from .+: put it on the server then\. See the newer one$/);
  assert.equal(linkOf(row).href, "/certificates#" + newerHex);
  // A newest one that is not kept any more ends the way at the one before it.
  row = await kept([record(sentHex, { replaced_by: colons(between) }), record(between, { replaced_by: colons(newerHex), not_after: days(400) })]);
  assert.equal(linkOf(row).href, "/certificates#" + between);
  // Records that replace each other do not keep the page busy.
  row = await kept([record(sentHex, { replaced_by: colons(between) }), record(between, { replaced_by: colons(sentHex), not_after: days(400) })]);
  assert.equal(linkOf(row).href, "/certificates#" + between);
  row = await kept([record(sentHex, { replaced_by: colons(sentHex) })]);
  assert.equal(linkOf(row).href, "/certificates#" + sentHex);
  // Both kept ones end later than the site's: one has ended, the other starts
  // soon. The one that ended is not the one to use.
  row = await kept([record("18".repeat(32), { not_before: days(-90), not_after: days(-1) }), early("19".repeat(32))], "shop.example.com", { ...report, presented: [{ ...sent, not_after: days(-20) }, inter], path: [] });
  assert.match(row.text(), /put it on the server then\. See yours$/);
  assert.equal(linkOf(row).href, "/certificates#" + "19".repeat(32));
  // The site's certificate ended, and so did the later one kept here.
  const ended = { ...report, presented: [{ ...sent, not_after: days(-20) }, inter], path: [] };
  row = await kept([record("17".repeat(32), { not_before: days(-90), not_after: days(-2) })], "shop.example.com", ended);
  assert.equal(row.children[0].className, "notice weak");
  assert.equal(row.text(), "The site sends a different certificate from the one you keep for this name, and both have ended. Renew yours, then put it on the server. See yours");

  // Replaced ones are not offered; a wildcard covers one label only, never
  // the name it sits on or two labels below; other names do not count.
  for (const [records, site] of [
    [[record("04".repeat(32), { replaced_by: colons("05".repeat(32)) })], "shop.example.com"],
    [[record("06".repeat(32), { dns_names: ["*.example.com"] })], "example.com"],
    [[record("07".repeat(32), { dns_names: ["*.example.com"] })], "a.shop.example.com"],
    [[record("08".repeat(32), { dns_names: ["shop.example.org"] })], "shop.example.com"],
    [[], "shop.example.com"],
  ]) {
    row = await kept(records, site);
    assert.equal(row.text(), "You keep no certificate for this name in Rootwell.", site);
    assert.equal(row.children[0].className, "meta");
  }

  // An address is matched as an address.
  row = await kept([record("09".repeat(32), { dns_names: [], ip_addresses: ["10.0.0.5"], not_after: days(300) })], "10.0.0.5");
  assert.match(row.text(), /^The site does not send the certificate you keep for this name./);

  // A list that cannot be read leaves the check as it is, without a row.
  row = await kept([record(sentHex)], "shop.example.com", report, 401);
  assert.equal(row.hidden, true);
  assert.equal(row.children.length, 0);

  // A late list never lands under a newer check.
  let release;
  const inventory = { status: 200, records: [record(sentHex)], calls: 0, wait: new Promise((r) => { release = r; }) };
  const f = fixture({ reply: () => answer(200, report), inventory });
  await f.submit("shop.example.com");
  const first = f.ids["site-result"].children[1];
  inventory.wait = null;
  await f.submit("shop.example.com");
  release();
  await settle();
  assert.equal(first.hidden, true, "the first check's row stays empty");
  assert.equal(first.children.length, 0);
  assert.match(f.ids["site-result"].children[1].text(), /^This is the certificate you keep in Rootwell./);
}

// Your sites: the watched ones, then the names in the kept certificates, the
// soonest to end first, without wildcards, replaced ones or names it could
// not check; a press checks one, as typing and Check would. The tiles say
// what a check shows until the first one runs.
{
  const settle = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
  const rec = (names, end, extra = {}) => ({ fingerprint: "AB:CD", dns_names: names, ip_addresses: [], not_after: days(end), ...extra });
  const records = [
    rec(["shop.example.com", "www.shop.example.com"], 74),
    rec(["mail.example.com"], 10),
    rec(["*.example.com"], 5),
    rec(["old.example.com"], 3, { replaced_by: "EF:01" }),
    rec([], 300, { ip_addresses: ["10.0.0.5", "fd00::5"] }),
    rec(["two words.example", "b\u00fccher.example", "shop.example.com"], 20),
    { fingerprint: "EF:02", dns_names: ["nodate.example"], ip_addresses: [], not_after: "soon" },
  ];
  const watch = { sites: [{ target: "intranet.lab:8443" }, { target: "shop.example.com" }], fresh: true, freshAsked: 0, calls: [] };
  let release;
  const held = new Promise((resolve) => { release = resolve; });
  const f = fixture({ reply: async () => { await held; return answer(200, { ...healthy, hostname: "mail.example.com" }); }, watch, inventory: { status: 200, records, calls: 0 } });
  await settle();
  const row = f.ids["site-pick-row"];
  assert.equal(f.ids["site-picks"].hidden, false);
  assert.deepEqual(row.children.map((p) => p.children[1].textContent), ["intranet.lab:8443", "shop.example.com", "mail.example.com", "www.shop.example.com", "10.0.0.5", "fd00::5"]);
  assert.deepEqual(row.children.slice(0, 3).map((p) => [p.tag, p.type, p.attributes["aria-label"], p.title]), [
    ["button", "button", "Check intranet.lab:8443", "Watched \u00b7 check it now"],
    ["button", "button", "Check shop.example.com", "Watched \u00b7 check it now"],
    ["button", "button", "Check mail.example.com", "In your certificates \u00b7 check it now"]]);
  assert.ok(row.children[0].children[0].children[0].attributes.d.startsWith("M2.5 12c"), "a watched site has the eye");
  assert.ok(row.children[2].children[0].children[0].attributes.d.startsWith("M5 3.5h10"), "a kept name has the certificate");
  assert.equal(f.ids["site-intro"].hidden, false, "the tiles show before any check");
  // A refused entry is not a check: the tiles stay.
  await f.submit("two words");
  assert.equal(f.ids["site-intro"].hidden, false);
  assert.equal(f.requests.length, 0);
  // A press fills the field and checks; a second press waits for the first.
  row.children[2].listeners.click();
  await settle();
  assert.equal(f.ids.site.value, "mail.example.com");
  assert.equal(f.requests.length, 1);
  assert.equal(JSON.parse(f.requests[0].options.body).target, "mail.example.com");
  assert.equal(f.ids["site-intro"].hidden, true, "the tiles step aside once a check runs");
  assert.equal(f.ids["site-status"].textContent, "Checking mail.example.com\u2026");
  assert.equal(f.ids["site-status"].className, "meta busy", "the check under way shows its ring");
  row.children[0].listeners.click();
  await settle();
  assert.equal(f.requests.length, 1, "no second check while one runs");
  assert.equal(f.ids.site.value, "mail.example.com");
  release();
  await settle();
  assert.equal(f.ids["site-result"].hidden, false);
  assert.equal(f.ids["site-intro"].hidden, true);
  assert.deepEqual([f.ids["site-status"].textContent, f.ids["site-status"].className], ["", "meta"], "the ring goes with the check");

  // Twelve at most.
  const many = fixture({ reply: () => answer(200, healthy), inventory: { status: 200, records: [rec(Array.from({ length: 15 }, (_, i) => "n" + i + ".example.com"), 40)], calls: 0 } });
  await settle();
  assert.equal(many.ids["site-pick-row"].children.length, 12);
  // Nothing to offer: no row, and the tiles alone.
  const none = fixture({ reply: () => answer(200, healthy), inventory: { status: 401, records: [], calls: 0 } });
  await settle();
  assert.equal(none.ids["site-picks"].hidden, true);
  assert.equal(none.ids["site-intro"].hidden, false);

  assert.match(html, /<div class="picks" id="site-picks" hidden><span class="picks-label" id="site-picks-label">Your sites<\/span><div class="pick-row" id="site-pick-row" role="group" aria-labelledby="site-picks-label"><\/div><\/div>/);
  assert.match(html, /<section class="intro" id="site-intro" aria-labelledby="site-intro-title">\s*<h2 class="intro-title" id="site-intro-title">What a check shows<\/h2>/);
  assert.equal((html.match(/class="intro-tile"/g) || []).length, 4);
  assert.ok(html.indexOf('id="site-picks"') < html.indexOf('id="site-status"') && html.indexOf('id="site-result"') < html.indexOf('id="site-intro"'), "the row under the field, the tiles under the result");
  assert.match(css, /\n\.pick \{[^}]*min-height: 36px/);
  assert.match(css, /\n\.pick:focus-visible \{ outline: 2px solid var\(--tool\)/);
}

console.log("Website check draws the verdict, chain and fix, refuses empty or failed checks plainly, watches sites, names the certificate you keep, and offers the sites you have.");
