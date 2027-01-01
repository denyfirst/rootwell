import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { X509Certificate, createPrivateKey } from "node:crypto";
import fs from "node:fs";
import vm from "node:vm";
import { checkHeaders, pageFor } from "./page-key-fixture.mjs";

const rootwellPage = globalThis.rootwellPage = pageFor();

// Certificates, driven against a stand-in for the inventory API: the list and
// its filters, one certificate in the sheet (places, owner, downloads, a key
// added later, delete), and adding certificates from files, a protected key
// or a PFX. The browser engine is the real one; the API stand-in parses the
// certificates it receives with Node's own X.509 code.
const [wasmPath, runtimePath] = process.argv.slice(2);
if (!wasmPath || !runtimePath) throw new Error("usage: node test-certificates.mjs <wasm> <wasm_exec.js>");
const read = (name) => fs.readFileSync(new URL("../web/workbench/" + name, import.meta.url), "utf8");
const uiSource = read("ui.js");
const source = read("certificates.js");
const html = read("certificates.html");
for (const forbidden of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "localStorage", "sessionStorage", "indexedDB"]) {
  assert.ok(!source.includes(forbidden), `certificates.js must not use ${forbidden}`);
}
assert.deepEqual([...new Set([...source.matchAll(/call\("([^"]+)"/g)].map((m) => m[1]))].sort(), [
  "/api/certificates/check", "/api/certificates/download", "/api/certificates/key/check", "/api/certificates/key/save",
  "/api/certificates/save", "/api/inventory", "/api/inventory/delete", "/api/requests/create", "/api/requests/delete"]);
// The attention card reads the alert settings, the watched websites and the renewals, once each.
assert.deepEqual([...source.matchAll(/peek\("([^"]+)"/g)].map((m) => m[1]), ["/api/alerts", "/api/watch", "/api/renewals"]);
assert.ok(!source.includes("https://"), "the page leads nowhere else");
assert.match(source, /edit\("\/api\/inventory\/owner"/);
assert.match(source, /edit\("\/api\/inventory\/locations"/);
assert.match(source, /edit\("\/api\/inventory\/locations\/change"/);
assert.match(html, /<a class="nav-item" href="\/certificates" aria-current="page">/);
for (const script of ["/wasm_exec.js", "/wasm-loader.js", "/ui.js", "/certificate-pfx.js", "/certificates.js"]) {
  assert.ok(html.includes(`<script src="${script}" defer></script>`), `certificates.html loads ${script}`);
}
assert.doesNotMatch(html, /style="|demo|example\.com/i, "no inline style and no demo material");
// In a narrow window the menu is a sticky bar with a z-index: the scrim, the
// sheet and the dialogs stack above it, or it covers the sheet's head and
// takes clicks behind a dialog.
{
  const css = read("rootwell.css").replace(/\/\*[\s\S]*?\*\//g, "");
  const layer = (selector) => {
    const levels = [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)].filter((m) => m[1].split(",").map((s) => s.trim()).includes(selector))
      .map((m) => /z-index:\s*(\d+)/.exec(m[2])).filter(Boolean).map((m) => Number(m[1]));
    assert.ok(levels.length, selector + " has a z-index");
    return Math.max(...levels);
  };
  for (const selector of [".scrim", ".sheet", ".dialog"]) assert.ok(layer(selector) > layer(".rail"), selector + " stacks above the narrow bar");
}

// The real engine: the page's copy, and each worker's own, as the browser
// starts them. The page's copy offers no file or key function.
vm.runInThisContext(fs.readFileSync(runtimePath, "utf8"), { filename: runtimePath });
const compiled = await WebAssembly.compile(fs.readFileSync(wasmPath));
for (const role of [undefined, "file", "certificate-pfx"]) {
  if (role === undefined) delete globalThis.rootwellRole;
  else globalThis.rootwellRole = role;
  const ready = new Promise((resolve) => { globalThis.rootwellWasmReady = resolve; });
  const go = new Go();
  go.run(await WebAssembly.instantiate(compiled, go.importObject));
  await Promise.race([ready, new Promise((_, reject) => setTimeout(() => reject(new Error("WASM timeout")), 10000).unref())]);
  if (role === undefined) assert.equal(typeof globalThis.rootwellReadFile, "undefined", "the page's engine reads no file");
}
delete globalThis.rootwellRole;
const engine = Object.freeze({ explore: rootwellExplore, analyze: rootwellAnalyze, exportPublic: rootwellExport, module: {} });
const fixture = JSON.parse(execFileSync("go", ["run", "./scripts/generate-convert-fixture.go"], { encoding: "utf8" }));
const bytesOf = (name) => Uint8Array.from(Buffer.from(fixture[name], "base64"));

// ── A stand-in for the inventory API ─────────────────────────────────────
const day = 86400000;
const iso = (t) => new Date(Math.floor(t / 1000) * 1000).toISOString().replace(".000", "");
const hexFingerprint = (n) => Array.from({ length: 32 }, (_, i) => ((n * 29 + i * 7) % 256).toString(16).padStart(2, "0").toUpperCase()).join(":");
const record = (n, name, days, extra = {}) => ({ fingerprint: hexFingerprint(n), subject: "CN=" + name, issuer: "CN=Synthetic CA " + n,
  dns_names: [name], not_before: iso(Date.now() - 30 * day), not_after: iso(Date.now() + days * day), owner: "", location: "", locations: [],
  import_generation: 1, imported_at: iso(Date.now() - 2 * day), has_private_key: false, key_status: "not-added", bundle_count: 0,
  ip_addresses: [], key_type: "ECDSA P-256", chain: [], expiry: { status: "valid" }, ...extra });
// fresh: a phone code was entered in the last ten minutes. freshAnswer is what
// the page's code dialog does when Rootwell asks for one.
// waiting: requests whose key Rootwell keeps. plan: what the next check says
// a save would do (finish a request, renew or replace a saved certificate).
// alerts, sites and self: what /api/alerts, /api/watch and /api/renewals answer;
// side, when set, answers all three instead (a refusal, another shape, or a reply
// held back).
const api = { generation: 1, records: [], requests: [], waiting: [], plan: null, selection: false, separate: false, authority: false, refuse: "", fresh: true, freshAnswer: true, freshAsked: 0,
  alerts: { email: null, telegram: null, log: [] }, sites: [], self: { held: false, renewals: [], waiting: [], deliveries: [], revocations: [] }, side: null };
const csrText = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBsynthetic\n-----END CERTIFICATE REQUEST-----\n";
const pemBlocks = (text) => text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
function parse(body) {
  const bytes = Buffer.from(body.certificate, "base64");
  const blocks = pemBlocks(bytes.toString("latin1"));
  const certificates = blocks.length ? blocks.map((b) => new X509Certificate(b)) : [new X509Certificate(bytes)];
  const chosen = body.primary_fingerprint ? certificates.find((c) => c.fingerprint256 === body.primary_fingerprint) : certificates[0];
  const toRecord = (c) => ({ fingerprint: c.fingerprint256, subject: c.subject.replace(/\n/g, ","), issuer: c.issuer.replace(/\n/g, ","),
    dns_names: (c.subjectAltName || "").split(", ").filter((s) => s.startsWith("DNS:")).map((s) => s.slice(4)),
    not_before: iso(Date.parse(c.validFrom)), not_after: iso(Date.parse(c.validTo)), owner: "", location: body.location || "",
    locations: body.location ? [body.location] : [], import_generation: api.generation + 1, imported_at: iso(Date.now()),
    has_private_key: false, key_status: "not-added", bundle_count: certificates.length - 1, expiry: { status: "valid" } });
  return { chosen, certificates, toRecord };
}
function keyStatus(certificate, body) {
  const key = Buffer.from(body.private_key || "", "base64");
  if (!key.length) return "not-added";
  const passphrase = Buffer.from(body.key_password || "", "base64");
  try {
    const privateKey = createPrivateKey({ key, passphrase });
    return certificate.checkPrivateKey(privateKey) ? "matched" : "mismatch";
  } catch {
    return passphrase.length ? "wrong" : "locked";
  }
}
const reply = (status, body, headers = {}) => new Response(typeof body === "string" ? body : JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
const listing = (records) => ({ generation: api.generation, records, requests: api.waiting, verification: "not-performed" });
async function fetch(url, options) {
  const body = options.body ? JSON.parse(options.body) : null;
  api.requests.push({ url, body, headers: options.headers });
  checkHeaders(rootwellPage, options);
  assert.equal(options.credentials, "same-origin");
  if (url === "/api/alerts" || url === "/api/watch" || url === "/api/renewals") {
    assert.equal(options.method, "GET");
    assert.equal(options.body, undefined);
    assert.equal(options.redirect, "error");
    if (api.side) return api.side(url);
    return reply(200, url === "/api/alerts" ? api.alerts : url === "/api/renewals" ? api.self : { sites: api.sites });
  }
  // holdList keeps the list from coming back until the test lets it.
  if (url === "/api/inventory") return api.holdList ? api.holdList.then(() => reply(200, listing(api.records))) : reply(200, listing(api.records));
  if (body.expected_generation !== api.generation) return reply(409, "stale generation");
  const target = api.records.find((r) => r.fingerprint === body.fingerprint);
  const change = () => { api.generation++; return reply(200, listing([target])); };
  switch (url) {
    case "/api/inventory/owner": target.owner = body.owner; return change();
    case "/api/inventory/locations": target.locations.push(body.location); target.location ||= body.location; return change();
    case "/api/inventory/locations/change": target.locations = target.locations.filter((l) => l !== body.old_location); target.location = target.locations[0] || ""; return change();
    case "/api/inventory/delete":
      if (target.has_private_key && !api.fresh) return reply(428, "Enter a code from your phone first.");
      assert.equal(body.typed_fingerprint, body.fingerprint);
      assert.equal(body.confirmation, "delete-public-record");
      api.records = api.records.filter((r) => r !== target);
      api.generation++;
      return reply(200, { fingerprint: body.fingerprint, generation: api.generation, deleted: true });
    case "/api/requests/create": {
      const renewed = api.records.find((r) => r.fingerprint === body.renews);
      if (body.renews && !renewed) return reply(404, "not found");
      if (renewed && api.waiting.some((q) => q.renews === body.renews)) return reply(409, "waiting", { "X-Rootwell-Refusal": "renewal-waiting" });
      const request = { public_fingerprint: hexFingerprint(90 + api.waiting.length), created_at: iso(Date.now()), csr: csrText, subject: "CN=x",
        dns_names: renewed ? renewed.dns_names : body.dns_names, ip_addresses: [], key_type: body.algorithm === "rsa-2048" ? "RSA 2048" : "ECDSA P-256", renews: body.renews };
      api.waiting.push(request);
      api.generation++;
      return reply(201, { generation: api.generation, request });
    }
    case "/api/requests/delete":
      if (!api.fresh) return reply(428, "Enter a code from your phone first.");
      api.waiting = api.waiting.filter((q) => q.public_fingerprint !== body.public_fingerprint);
      api.generation++;
      return reply(200, { generation: api.generation, deleted: true });
    case "/api/certificates/download":
      assert.equal("password" in body, false, "no Rootwell password is sent");
      if ((body.pair || body.key_only || body.pfx) && !api.fresh) return reply(428, "Enter a code from your phone first.");
      return new Response(body.pair ? "zip-bytes" : body.pfx ? "pfx-bytes" : "-----BEGIN CERTIFICATE-----\n", { status: 200 });
    case "/api/certificates/key/check":
    case "/api/certificates/key/save": {
      if (api.refuse) return reply(400, "refused", { "X-Rootwell-Refusal": api.refuse });
      assert.equal("password" in body, false, "no Rootwell password is sent");
      if (url.endsWith("save") && api.holdSave) await api.holdSave;
      const status = Buffer.from(body.private_key, "base64").toString().includes("synthetic-mismatch") ? "mismatch" : "matched";
      if (url.endsWith("save")) { target.has_private_key = true; target.key_status = status; api.generation++; }
      return reply(200, listing([{ ...target, has_private_key: true, key_status: status }]));
    }
    default: {
      if (api.refuse) return reply(400, "refused", { "X-Rootwell-Refusal": api.refuse });
      if (api.separate) return reply(400, "These files hold separate certificates.", { "X-Rootwell-Refusal": "separate-certificates" });
      if (api.authority) return reply(400, "This is a certificate authority.", { "X-Rootwell-Refusal": "authority-key" });
      const { chosen, certificates, toRecord } = parse(body);
      if (api.selection && !body.primary_fingerprint) return reply(200, listing(certificates.map(toRecord)), { "X-Rootwell-Selection": "required" });
      const status = keyStatus(chosen, body);
      if (status === "locked") return reply(422, "enter the key password");
      if (status === "wrong") return reply(422, "That password does not open the key.", { "X-Rootwell-Refusal": "key-password-wrong" });
      const result = { ...toRecord(chosen), has_private_key: status !== "not-added", key_status: status };
      if (api.records.some((r) => r.fingerprint === result.fingerprint)) return reply(409, "duplicate", { "X-Rootwell-Refusal": "duplicate-certificate" });
      const plan = api.plan || {};
      if (url === "/api/certificates/check") return reply(200, listing([{ ...result, ...plan }]));
      assert.equal(body.fingerprint, result.fingerprint);
      assert.equal(body.allow_mismatch, false);
      if (plan.finishes_request) Object.assign(result, { has_private_key: true, key_status: "matched" });
      const older = api.records.find((r) => r.fingerprint === (plan.renews || body.replaces));
      if (older) {
        older.replaced_by = result.fingerprint;
        older.replaced_at = iso(Date.now());
        Object.assign(result, { replaces: older.fingerprint, owner: result.owner || older.owner, locations: [...older.locations, ...result.locations] });
      }
      if (plan.renews) api.waiting = api.waiting.filter((q) => q.renews !== plan.renews);
      api.records.push(result);
      api.generation++;
      return reply(201, listing([result]));
    }
  }
}

// ── A small DOM ──────────────────────────────────────────────────────────
class Node {
  constructor(tag) {
    Object.assign(this, { tag, children: [], textContent: "", className: "", attributes: {}, hidden: false, disabled: false, value: "",
      type: "", checked: false, name: "", placeholder: "", files: null, listeners: {}, download: "", href: "", title: "", id: "", style: {}, scrollTop: 0, dataset: {} });
    const tokens = () => this.className.split(/\s+/).filter(Boolean);
    this.classList = {
      add: (c) => { if (!tokens().includes(c)) this.className = [...tokens(), c].join(" "); },
      remove: (c) => { this.className = tokens().filter((t) => t !== c).join(" "); },
      contains: (c) => tokens().includes(c),
      toggle: (c, on = !tokens().includes(c)) => { if (on) this.classList.add(c); else this.classList.remove(c); return Boolean(on); },
    };
  }
  appendChild(child) { this.children.push(child); return child; }
  replaceChildren(...children) { this.children = children; }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  focus() {}
  remove() {}
  getBoundingClientRect() { return this.rect || { top: 0, bottom: 0 }; }
  click() { if (this.tag === "a" && this.download) downloads.push({ name: this.download, blob: lastBlob }); else this.listeners.click?.(); }
  all() { return [this, ...this.children.flatMap((c) => c.all())]; }
  querySelector(selector) { return selector === "input:checked" ? this.all().find((n) => n.tag === "input" && n.checked) || null : this.all().find((n) => n.tag === selector) || null; }
  querySelectorAll(selector) { return this.all().filter((n) => n !== this && n.tag === selector); }
  text() { return [this.textContent, ...this.children.map((c) => c.text())].join(" ").replace(/\s+/g, " ").trim(); }
}
const ids = {};
// Dialogs and their scrims start hidden, as certificates.html has them.
const $ = (id) => (ids[id] ??= Object.assign(new Node(/file$|password|place$|owner$|search|^add-replace$/.test(id) ? "input" : "div"),
  /-(dialog|scrim)$/.test(id) ? { hidden: true } : {}));
const document = { getElementById: $, createElement: (tag) => new Node(tag), createElementNS: (_, tag) => new Node(tag), body: new Node("body"),
  activeElement: null, listeners: {}, addEventListener(name, fn) { this.listeners[name] = fn; } };
const downloads = [];
let lastBlob = null;
class TestURL extends URL {
  static createObjectURL(blob) { lastBlob = blob; return "blob:test"; }
  static revokeObjectURL() {}
}
// The cancel signal of every read, key opening and PFX preparation.
const signals = [];
const location_ = { hash: "", pathname: "/certificates" };
const history_ = { replaceState(_, __, url) { location_.hash = url.includes("#") ? url.slice(url.indexOf("#")) : ""; } };
const engineCalls = { count: 0, answer: () => Promise.resolve(engine) };
const slowEngine = () => {
  const slow = {};
  const coming = new Promise((resolve, reject) => { slow.arrive = () => resolve(engine); slow.fail = () => reject(new Error("no engine")); });
  engineCalls.answer = () => coming;
  slow.over = () => { engineCalls.answer = () => Promise.resolve(engine); };
  return slow;
};
const waits = [];
const win = {
  // The engine as wasm-loader.js hands it out: asked for, never just there.
  rootwellEngine: () => { engineCalls.count++; return engineCalls.answer(); },
  // The file worker client, as direct engine calls on copies, the way the
  // worker receives them. Every read must be cancellable.
  rootwellFileWorker: {
    read: async (module, files, signal) => {
      assert.ok(signal && typeof signal.addEventListener === "function", "a read can be cancelled");
      signals.push(signal);
      if (signal.aborted) throw new Error("file worker unavailable");
      return files.map((bytes) => rootwellReadFile(bytes.slice()));
    },
    unlock: async (module, key, password, signal) => {
      assert.ok(signal && typeof signal.addEventListener === "function", "opening a key can be cancelled");
      signals.push(signal);
      if (signal.aborted) throw new Error("file worker unavailable");
      return rootwellUnlockKey(key.slice(), password.slice());
    },
  },
  rootwellCertificatePFX: { run: async (module, input, password, signal) => {
    assert.ok(signal && typeof signal.addEventListener === "function" && !signal.aborted, "opening a PFX can be cancelled");
    signals.push(signal);
    const answer = rootwellPFXImport(input.slice(), password.slice());
    if (!answer || answer.ok !== true) throw Object.assign(new Error("PFX preparation failed"), { code: answer && answer.error });
    return answer.result;
  } },
  rootwellFresh: async () => { api.freshAsked++; api.fresh = api.freshAnswer; return api.freshAnswer; },
  listeners: {},
  addEventListener(name, fn) { this.listeners[name] = fn; },
};
const load = (src, filename) => vm.runInThisContext("(function (globalThis, document, setTimeout, clearTimeout, navigator, URL, fetch, location, history) {" + src + "\n})", { filename })(
  win, document, (fn, ms) => { if (ms === 300) waits.push(fn); return 0; }, () => {}, { clipboard: { writeText: async () => {} } }, TestURL, fetch, location_, history_);
const settle = async () => { for (let i = 0; i < 60; i++) await new Promise((r) => setImmediate(r)); };
const rows = () => $("list").children.filter((n) => n.className === "row");
const rowText = (r) => r.children[0].text();
const go = async (record) => { location_.hash = "#" + record.fingerprint.replace(/:/g, "").toLowerCase(); win.listeners.hashchange(); await settle(); };
const lastRequest = (url) => api.requests.filter((r) => r.url === url).at(-1);
const status = () => $("sheet-status").text();
const editStatus = () => $("sheet-edit-status").text();

// An empty list invites the first certificate.
load(uiSource, "ui.js");
load(source, "certificates.js");
await settle();
assert.equal($("empty").hidden, false);
assert.equal($("stats").hidden, true);
assert.equal($("list").hidden, true);
assert.equal(engineCalls.count, 0, "opening the page asks for no engine");

// A list: counted, sorted by what ends first, filtered by a press.
api.records = [record(1, "shop.test", 80, { has_private_key: true, key_status: "matched", locations: ["nginx on web-1"], location: "nginx on web-1", owner: "Web team", bundle_count: 1 }),
  record(2, "mail.test", 12), record(3, "old.test", -3, { has_private_key: true, key_status: "matched" }), record(4, "api.test", 300)];
api.generation = 2;
// A fresh page reads the longer list.
for (const key of Object.keys(ids)) delete ids[key];
load(source, "certificates.js");
await settle();
assert.equal($("empty").hidden, true);
assert.deepEqual($("stats").children.map((s) => s.text()), ["4 All", "2 Good", "1 Expiring soon", "1 Expired"]);
assert.deepEqual(rows().map(rowText), ["old.test Synthetic CA 3", "mail.test Synthetic CA 2", "shop.test Synthetic CA 1", "api.test Synthetic CA 4"]);
assert.match(rows()[2].text(), /nginx on web-1 .*days left Saved/);
assert.match(rows()[1].text(), /12 days left Not saved/);
assert.equal($("search-row").hidden, true, "search appears only for longer lists");
$("stats").children[3].listeners.click();
assert.deepEqual(rows().map(rowText), ["old.test Synthetic CA 3"]);
assert.equal($("stats").children[3].attributes["aria-pressed"], "true");
$("stats").children[3].listeners.click();
assert.equal(rows().length, 4);
// A link that is not well formed names no certificate, and breaks nothing.
location_.hash = "#%E0%A4%A";
win.listeners.hashchange();
assert.equal($("sheet").hidden, true);
location_.hash = "";

// One certificate: names, key, places, owner and the website link.
const shop = api.records[0];
await go(shop);
assert.equal($("sheet").hidden, false);
assert.match($("sheet-hero").text(), /^shop\.test Issued by Synthetic CA 1/);
assert.equal($("sheet-hero").classList.contains("settled"), false, "a sheet that opens fills its lifetime bar");
assert.equal($("sheet-names").text(), "shop.test");
assert.match($("sheet-facts").text(), /^Private key Saved Key type ECDSA P-256 Fingerprint .+ Added /);
// No issuer was saved with it: the chain says where it stops.
assert.equal($("sheet-chain").text(), "shop.test This certificate 80 days left Synthetic CA 1 Not saved with this certificate");
assert.deepEqual($("sheet-chain").children.map((n) => n.className), ["link ok", "link gap"], "an issuer not saved is a quiet gap, not an error");
assert.equal($("sheet-website").href, "/website-check#shop.test");
assert.equal($("sheet-owner").value, "Web team");
// Save and Add are always in sight, ready once there is something to save;
// their answer shows right under them.
assert.equal($("sheet-owner-save").hidden, false, "Save is in sight before anything is typed");
assert.equal($("sheet-owner-save").disabled, true, "an unchanged owner has nothing to save");
assert.equal($("sheet-place-add").hidden, false, "Add is in sight before anything is typed");
assert.equal($("sheet-place-add").disabled, true, "an empty place has nothing to add");
assert.equal($("sheet-place").placeholder, "Add another");
$("sheet-owner").value = "Platform team";
$("sheet-owner").listeners.input();
assert.equal($("sheet-owner-save").disabled, false);
await $("sheet-owner-save").listeners.click();
await settle();
assert.deepEqual(lastRequest("/api/inventory/owner").body, { fingerprint: shop.fingerprint, expected_generation: 2, owner: "Platform team" });
assert.match(editStatus(), /Owner saved/);
assert.equal(status(), "", "the answer is not at the foot of the sheet");
assert.equal($("sheet-owner-save").disabled, true, "nothing left to save");
$("sheet-place").value = "IIS on win-2";
$("sheet-place").listeners.input();
assert.equal($("sheet-place-add").disabled, false);
await $("sheet-place-add").listeners.click();
await settle();
assert.deepEqual(lastRequest("/api/inventory/locations").body, { fingerprint: shop.fingerprint, expected_generation: 3, location: "IIS on win-2" });
assert.deepEqual($("sheet-places").children.filter((n) => n.className === "chip").map((n) => n.textContent), ["nginx on web-1", "IIS on win-2"]);
assert.match(editStatus(), /Added IIS on win-2/);
assert.equal($("sheet-place-add").disabled, true, "the field is empty again");
// Enter does what Add does; a place on the list already is named, not sent.
const placeSaves = () => api.requests.filter((r) => r.url === "/api/inventory/locations").length;
const placeSavesBefore = placeSaves();
$("sheet-place").value = "IIS on win-2";
$("sheet-place").listeners.input();
$("sheet-place").listeners.keydown({ key: "Enter", preventDefault() {} });
await settle();
assert.equal(placeSaves(), placeSavesBefore, "a place on the list already is not sent");
assert.match(editStatus(), /IIS on win-2 is on the list already/);
assert.equal($("sheet-place").value, "");
assert.equal($("sheet-place-add").disabled, true);
await $("sheet-places").children[0].children[0].listeners.click();
await settle();
assert.deepEqual(lastRequest("/api/inventory/locations/change").body, { fingerprint: shop.fingerprint, expected_generation: 4, old_location: "nginx on web-1", action: "remove" });
assert.match(rows().find((r) => rowText(r).startsWith("shop.test")).text(), /IIS on win-2/);

// One change at a time: a quick second click sends nothing more, and a place
// typed while a save runs stays in its field instead of being lost.
const ownerSaves = () => api.requests.filter((r) => r.url === "/api/inventory/owner").length;
const ownerSavesBefore = ownerSaves();
$("sheet-owner").value = "Ops team";
$("sheet-owner").listeners.input();
const firstSave = $("sheet-owner-save").listeners.click();
assert.equal($("sheet-owner-save").disabled, true, "Save is disabled while the owner is being saved");
assert.deepEqual($("sheet-edit-status").children.map((n) => [n.className, n.textContent]), [["meta busy", "Saving…"]], "work under way shows its ring");
$("sheet-place").value = "IIS on win-3";
$("sheet-place").listeners.keydown({ key: "Enter", preventDefault() {} });
assert.equal($("sheet-place").value, "IIS on win-3", "a place typed while saving is kept");
await $("sheet-owner-save").listeners.click();
await firstSave;
await settle();
assert.equal(ownerSaves(), ownerSavesBefore + 1, "a double click saves the owner once");
assert.match(editStatus(), /Owner saved/);
assert.ok(!$("sheet-edit-status").children.some((n) => n.className.includes("busy")), "the ring goes with the work");
assert.equal($("sheet-hero").classList.contains("settled"), true, "drawn again for the same certificate, the bar stays still");
assert.equal($("sheet-owner-save").disabled, true, "the saved owner leaves nothing to save");
assert.equal($("sheet-place-add").disabled, false, "the place typed meanwhile can be added");
$("sheet-place").value = "";
$("sheet-place").listeners.input();
// An owner that has not changed is not sent again, even by a stray click.
$("sheet-owner-save").listeners.click();
await settle();
assert.equal(ownerSaves(), ownerSavesBefore + 1, "an unchanged owner is not sent");
assert.equal($("sheet-owner-save").disabled, true);
assert.match(editStatus(), /Owner saved/);
// Enter in the owner field saves it, as the button does.
$("sheet-owner").value = "Ops team 2";
$("sheet-owner").listeners.input();
$("sheet-owner").listeners.keydown({ key: "Enter", preventDefault() {} });
await settle();
assert.equal(ownerSaves(), ownerSavesBefore + 2, "Enter saves the owner");
assert.deepEqual(lastRequest("/api/inventory/owner").body.owner, "Ops team 2");

// Downloads: the certificate plainly; the key locked with its own password, and
// only after a code from the phone in the last ten minutes.
// Download opens its panel whole above the sheet's foot.
$("sheet-head").rect = { top: 0, bottom: 73 };
$("sheet-foot").rect = { top: 767, bottom: 900 };
$("download-panel").rect = { top: 500, bottom: 900 };
$("sheet").scrollTop = 0;
$("sheet-download").listeners.click();
assert.equal($("sheet").scrollTop, 900 - (767 - 16), "the download panel clears the sheet's foot");
$("download-panel").rect = null;
// With a key, the server's own downloads come first.
assert.deepEqual($("download-choices").children.map((c) => c.children[1].textContent), ["For nginx and Apache", "For Windows and IIS", "Certificate", "Full chain", "Key only"]);
assert.equal($("download-choices").children[0].children[0].checked, true);
assert.equal($("download-secret").hidden, false);
const choose = (container, value) => {
  for (const label of container.children) label.children[0].checked = label.children[0].value === value;
  container.children.find((l) => l.children[0].value === value).children[0].listeners.change();
};
choose($("download-choices"), "certificate");
assert.equal($("download-secret").hidden, true);
await $("download-go").listeners.click();
await settle();
assert.deepEqual(lastRequest("/api/certificates/download").body, { fingerprint: shop.fingerprint, expected_generation: 7, pair: false });
assert.equal(downloads.at(-1).name, "shop.test.pem");
choose($("download-choices"), "pair");
assert.equal($("download-secret").hidden, false);
assert.equal($("download-go-name").textContent, "Download shop.test.zip");
$("download-key-password").value = "short";
await $("download-go").listeners.click();
assert.match(status(), /20 to 128/);
$("download-generate").listeners.click();
const keyPassword = $("download-key-password").value;
api.fresh = false;
api.freshAnswer = false;
const downloadsBefore = downloads.length;
await $("download-go").listeners.click();
await settle();
assert.equal(api.freshAsked, 1, "the page asks for a phone code");
assert.match(status(), /Nothing changed. That needs a code from your phone/);
assert.equal(downloads.length, downloadsBefore, "nothing is downloaded without the code");
api.freshAnswer = true;
await $("download-go").listeners.click();
await settle();
assert.equal(api.freshAsked, 2);
assert.deepEqual(lastRequest("/api/certificates/download").body, { fingerprint: shop.fingerprint, expected_generation: 7, pair: true,
  output_password: Buffer.from(keyPassword).toString("base64") });
assert.equal(downloads.at(-1).name, "shop.test.zip");
assert.equal(downloads.at(-1).blob.type, "application/zip");
// Windows and IIS: one PFX, for an older Windows when that box is ticked.
choose($("download-choices"), "pfx");
assert.equal($("download-older-field").hidden, false);
assert.equal($("download-go-name").textContent, "Download shop.test.pfx");
$("download-older").checked = true;
await $("download-go").listeners.click();
await settle();
assert.deepEqual(lastRequest("/api/certificates/download").body, { fingerprint: shop.fingerprint, expected_generation: 7, pair: false, pfx: true,
  older_windows: true, output_password: Buffer.from(keyPassword).toString("base64") });
assert.equal(downloads.at(-1).name, "shop.test.pfx");
assert.equal(downloads.at(-1).blob.type, "application/x-pkcs12");
choose($("download-choices"), "pair");
assert.equal($("download-older-field").hidden, true, "the older-Windows box is for a PFX only");
// A password typed by hand stays hidden and is typed twice; changing it drops
// the message about the download made with the one before.
assert.match(status(), /Downloaded shop\.test\.pfx/);
assert.equal($("download-again-field").hidden, true, "a made password is not typed twice");
$("download-key-password").value = "My-Own-Strong-Password-2026";
$("download-key-password").listeners.input();
assert.equal(status(), "", "Downloaded no longer shows beside another password");
assert.equal($("download-key-password").type, "password");
assert.equal($("download-again-field").hidden, false);
const downloadsTyped = downloads.length;
await $("download-go").listeners.click();
await settle();
assert.match(status(), /Type the password again/);
$("download-key-password-again").value = "My-Own-Strong-Password-2025";
$("download-key-password-again").listeners.input();
await $("download-go").listeners.click();
await settle();
assert.match(status(), /two passwords differ/);
assert.equal(downloads.length, downloadsTyped, "nothing is made with a password typed differently twice");
$("download-key-password-again").value = "My-Own-Strong-Password-2026";
$("download-key-password-again").listeners.input();
await $("download-go").listeners.click();
await settle();
assert.equal(lastRequest("/api/certificates/download").body.output_password, Buffer.from("My-Own-Strong-Password-2026").toString("base64"));
assert.equal(downloads.length, downloadsTyped + 1);

// A certificate without a key: the key is checked, then saved. Add the key
// brings its whole panel between the sticky head and a two-row foot, as Edge
// measured them, and starts at the file field without scrolling again.
const mail = api.records[1];
await go(mail);
assert.equal($("sheet-hero").classList.contains("settled"), false, "another certificate's sheet fills its bar again");
assert.match($("sheet-facts").text(), /Private key Not saved Add the key/);
let keyFileFocus = null;
$("key-file").focus = (options) => { keyFileFocus = options || {}; };
$("sheet-head").rect = { top: 0, bottom: 73 };
$("sheet-foot").rect = { top: 767, bottom: 900 };
$("key-panel").rect = { top: 611, bottom: 812 };
$("sheet").scrollTop = 100;
$("sheet-facts").children[0].children[2].listeners.click();
assert.equal($("key-panel").hidden, false);
assert.equal($("sheet").scrollTop, 100 + 812 - (767 - 16), "the panel's foot clears the sheet's foot");
assert.deepEqual(keyFileFocus, { preventScroll: true }, "the key file field has the focus");
// A panel taller than the space shows from its top, under the head.
$("key-panel").rect = { top: 600, bottom: 1400 };
$("sheet").scrollTop = 0;
$("sheet-facts").children[0].children[2].listeners.click();
assert.equal($("sheet").scrollTop, 600 - (73 + 16), "a tall panel starts under the head");
// One already in sight stays where it is.
$("key-panel").rect = { top: 200, bottom: 400 };
$("sheet-facts").children[0].children[2].listeners.click();
assert.equal($("sheet").scrollTop, 600 - (73 + 16), "a panel in sight does not move");
$("key-panel").rect = null;
$("key-file").files = [new File(["synthetic-mismatch key"], "wrong.key")];
await $("key-save").listeners.click();
await settle();
assert.match(status(), /does not belong to the certificate/);
assert.equal(mail.has_private_key, false);
// Closing the sheet while the key is checked saves nothing.
const saves = () => api.requests.filter((r) => r.url === "/api/certificates/key/save").length;
const savesBefore = saves();
$("key-file").files = [new File(["synthetic key"], "mail.key")];
const keyFrom = signals.length;
{
  const read = win.rootwellFileWorker.read;
  let began;
  const reading = new Promise((resolve) => { began = resolve; });
  win.rootwellFileWorker.read = async (...args) => { const answer = await read(...args); began(); await settle(); return answer; };
  const closedMidway = $("key-save").listeners.click();
  await reading;
  $("sheet-close").listeners.click();
  await closedMidway;
  win.rootwellFileWorker.read = read;
}
await settle();
assert.equal(saves(), savesBefore, "no key is saved after the sheet was closed");
assert.ok(signals.length > keyFrom && signals.slice(keyFrom).every((signal) => signal.aborted), "closing the sheet stopped the key's reading");
assert.equal(mail.has_private_key, false);
// A file that notices when it is read.
const watchedFile = (content, name) => {
  const file = new File([content], name);
  file.wasRead = false;
  for (const way of ["arrayBuffer", "slice", "stream", "text"]) {
    const real = file[way].bind(file);
    file[way] = (...args) => { file.wasRead = true; return real(...args); };
  }
  return file;
};
// The engine is fetched when a key is about to be added, says so if it takes
// long, and leaves the other sheets alone: one closed meanwhile neither reads
// its key nor speaks, and holds back no other key's button.
const gettingReady = "Getting ready to read files. On a slow connection this takes a few seconds…";
const notReady = "This page could not get ready. Check your connection, and that you are still signed in, then try again. If that does not help, reload this page.";
{
  await go(mail);
  const asked = engineCalls.count;
  $("sheet-facts").children[0].children[2].listeners.click();
  assert.equal(engineCalls.count, asked + 1, "the engine comes while the person chooses the key");
  const slow = slowEngine();
  const readsBefore = signals.length;
  $("key-file").files = [new File(["synthetic key"], "mail.key")];
  $("key-password").value = "typed before the wait";
  const waiting = $("key-save").listeners.click();
  await settle();
  assert.equal(status(), "Checking the key…");
  waits.at(-1)();
  assert.equal(status(), gettingReady);
  assert.equal($("key-save").disabled, true);
  $("sheet-close").listeners.click();
  await go(mail);
  $("sheet-facts").children[0].children[2].listeners.click();
  assert.equal($("key-save").disabled, false, "a wait that was left holds back no other key");
  const before = status();
  waits.at(-1)();
  assert.equal(status(), before, "a wait that was left says nothing");
  slow.fail();
  await waiting;
  assert.equal(status(), before);
  assert.equal(signals.length, readsBefore, "nothing was read for it");
  const lost = slowEngine();
  $("key-file").files = [new File(["synthetic key"], "mail.key")];
  const failing = $("key-save").listeners.click();
  lost.fail();
  await failing;
  assert.equal(status(), notReady);
  assert.equal($("key-save").disabled, false);
  assert.equal(signals.length, readsBefore);
  lost.over();
}
// Leaving the panel ends the wait, whichever way it is left: the key is neither
// read nor sent, and nothing about it is said on what is open then.
{
  const checks = () => api.requests.filter((r) => r.url.startsWith("/api/certificates/key/")).length;
  const other = api.records.find((r) => r !== mail && !r.has_private_key);
  const begin = async () => {
    await go(mail);
    $("sheet-facts").children[0].children[2].listeners.click();
    const slow = slowEngine();
    const chosen = watchedFile("synthetic key", "mail.key");
    $("key-file").files = [chosen];
    $("key-password").value = "typed for this key";
    const adding = $("key-save").listeners.click();
    await settle();
    waits.at(-1)();
    assert.equal(status(), gettingReady);
    assert.equal(chosen.wasRead, false, "a key is not read before the engine is there");
    return { slow, chosen, adding };
  };
  const before = checks();
  for (const [leave, end] of [[() => go(other), "arrive"], [() => go(other), "fail"], [() => $("sheet-download").listeners.click(), "arrive"], [() => $("sheet-download").listeners.click(), "fail"]]) {
    const { slow, chosen, adding } = await begin();
    await leave();
    assert.equal(status(), "", "the wait's words go with it");
    assert.equal($("key-panel").hidden, true);
    assert.deepEqual([$("key-password").value, $("key-save").disabled], ["", false], "and so does the typed password");
    slow[end]();
    await adding;
    slow.over();
    assert.equal(chosen.wasRead, false);
    assert.equal(status(), "");
    assert.equal($("key-save").disabled, false);
  }
  assert.equal(checks(), before, "nothing was sent");
  $("sheet-close").listeners.click();

  // "Add the key" again starts anew, without the first wait's words.
  const again = await begin();
  $("sheet-facts").children[0].children[2].listeners.click();
  assert.equal(status(), "");
  again.slow.arrive();
  await again.adding;
  again.slow.over();
  assert.deepEqual([again.chosen.wasRead, checks()], [false, before]);

  // Another file chosen meanwhile takes the first one's place, and the list
  // read again after another change stops nothing: it is the same certificate.
  const { slow, chosen, adding } = await begin();
  $("key-file").files = [new File(["synthetic-mismatch second"], "second.key")];
  $("sheet-owner").value = "Mail team";
  await $("sheet-owner-save").listeners.click();
  await settle();
  assert.equal(mail.owner, "Mail team");
  slow.arrive();
  await adding;
  slow.over();
  assert.equal(chosen.wasRead, false, "the first file is not read");
  assert.equal(Buffer.from(lastRequest("/api/certificates/key/check").body.private_key, "base64").toString(), "synthetic-mismatch second");
  assert.match(status(), /does not belong to the certificate/, "and the answer is said");
  assert.equal(mail.has_private_key, false);

  // Left while its key is being saved: it is saved, the list says so, and the
  // other certificate's sheet does not.
  const list = api.records;
  await go(other);
  $("sheet-facts").children[0].children[2].listeners.click();
  let release;
  api.holdSave = new Promise((resolve) => { release = resolve; });
  $("key-file").files = [new File(["synthetic key"], "other.key")];
  const saving = $("key-save").listeners.click();
  await settle();
  await go(mail);
  release();
  api.holdSave = null;
  await saving;
  await settle();
  assert.equal(status(), "", "another certificate's sheet says nothing about it");
  assert.match($("sheet-facts").text(), /Private key Not saved/);
  await go(other);
  assert.match($("sheet-facts").text(), /Private key Saved/);
  // The rest of this test counts on a certificate without a key.
  Object.assign(list.find((r) => r === other), { has_private_key: false, key_status: "not-added" });
  await go(mail);
  $("sheet-facts").children[0].children[2].listeners.click();
}
$("key-file").files = [new File(["synthetic key"], "mail.key")];
await $("key-save").listeners.click();
await settle();
assert.equal(lastRequest("/api/certificates/key/save").body.allow_mismatch, false);
assert.match(status(), /The key is saved/);
// A key added later is read like one in Add: an old-style locked key asks
// for its password and goes opened; a key after EC PARAMETERS goes alone.
{
  const later = api.records.find((r) => r.subject === "CN=api.test");
  const keySent = () => Buffer.from(lastRequest("/api/certificates/key/check").body.private_key, "base64").toString();
  await go(later);
  $("sheet-facts").children[0].children[2].listeners.click();
  const checksBefore = api.requests.filter((r) => r.url === "/api/certificates/key/check").length;
  $("key-file").files = [new File([bytesOf("old_key")], "old.key")];
  await $("key-save").listeners.click();
  await settle();
  assert.equal(status(), "This key is locked. Enter its password.");
  assert.equal($("key-password-field").hidden, false);
  $("key-password").value = "not-the-key-password";
  await $("key-save").listeners.click();
  await settle();
  assert.equal(status(), "That password does not open the key.");
  assert.equal(api.requests.filter((r) => r.url === "/api/certificates/key/check").length, checksBefore, "a locked old-style key never reaches the server");
  $("key-password").value = fixture.key_password;
  await $("key-save").listeners.click();
  await settle();
  assert.ok(keySent().startsWith("-----BEGIN EC PRIVATE KEY-----\n") && !keySent().includes("Proc-Type"));
  assert.equal(lastRequest("/api/certificates/key/check").body.key_password, "");
  $("key-password").value = "";
  $("key-file").files = [new File([bytesOf("ec_params_key")], "params.key")];
  await $("key-save").listeners.click();
  await settle();
  assert.ok(!keySent().includes("EC PARAMETERS") && keySent().includes("PRIVATE KEY"));
  // A key too large is named, whether the server or this browser refuses it.
  const tooLarge = "This key is too large. An RSA key can be up to 8,192 bits, the most Rootwell reads.";
  const savesUntilNow = api.requests.filter((r) => r.url === "/api/certificates/key/save").length;
  api.refuse = "private-key-too-large";
  $("key-file").files = [new File([bytesOf("private_large")], "big.key")];
  await $("key-save").listeners.click();
  await settle();
  assert.equal(status(), tooLarge);
  api.refuse = "";
  const sentUntilNow = api.requests.length;
  $("key-password").value = fixture.key_password;
  $("key-file").files = [new File([bytesOf("old_large")], "big-old.key")];
  await $("key-save").listeners.click();
  await settle();
  assert.equal(status(), tooLarge);
  assert.equal(api.requests.length, sentUntilNow, "an old-style key too large never reaches the server");
  assert.equal(api.requests.filter((r) => r.url === "/api/certificates/key/save").length, savesUntilNow);
  $("key-password").value = "";
  $("sheet-close").listeners.click();
}
assert.match($("sheet-facts").text(), /Private key Saved/);

// Delete asks first, then the list and the sheet let it go.
await go(api.records.find((r) => r.subject === "CN=old.test"));
$("sheet-delete").listeners.click();
assert.equal($("delete-dialog").hidden, false);
assert.equal($("delete-text").textContent, "old.test and its saved key leave Rootwell. Servers that use it are not changed. Backups made before still hold the key.");
$("delete-cancel").listeners.click();
assert.equal($("delete-dialog").hidden, true);
// The dialog belongs to the certificate it named: another sheet closes it,
// and its button then deletes nothing.
{
  const deletes = () => api.requests.filter((r) => r.url === "/api/inventory/delete").length;
  const before = deletes();
  $("sheet-delete").listeners.click();
  await go(mail);
  assert.equal($("delete-dialog").hidden, true, "another sheet closes the delete dialog");
  await $("delete-go").listeners.click();
  await settle();
  assert.equal(deletes(), before, "a closed delete dialog deletes nothing");
  await go(api.records.find((r) => r.subject === "CN=old.test"));
}
// It has a saved key, so deleting it needs a phone code too.
api.fresh = false;
api.freshAnswer = false;
$("sheet-delete").listeners.click();
await $("delete-go").listeners.click();
await settle();
assert.match(status(), /Nothing changed. That needs a code from your phone/);
assert.equal(rows().length, 4, "nothing was deleted");
api.freshAnswer = true;
$("sheet-delete").listeners.click();
await $("delete-go").listeners.click();
await settle();
assert.equal($("sheet").hidden, true);
assert.equal(location_.hash, "");
assert.match($("page-status").text(), /Deleted old\.test/);
assert.equal(rows().length, 3);

// Adding: the engine comes as the dialog opens, and is waited for in it.
{
  const asked = engineCalls.count;
  $("add-start").listeners.click();
  assert.equal(engineCalls.count, asked + 1, "the engine comes while the person chooses the files");
  const slow = slowEngine();
  const choose = async (file = new File([bytesOf("leaf")], "cert.pem")) => { $("add-file").files = [file]; $("add-file").listeners.change(); await settle(); };
  const early = watchedFile(bytesOf("combined"), "all.pem");
  await choose(early);
  assert.equal($("add-status").text(), "");
  waits.at(-1)();
  assert.equal($("add-status").text(), gettingReady);
  // Closed and opened again meanwhile: the first wait says nothing more.
  $("add-close").listeners.click();
  assert.equal($("add-status").text(), "");
  $("add-start").listeners.click();
  waits.at(-1)();
  assert.equal($("add-status").text(), "", "a wait that was left says nothing");
  slow.fail();
  await settle();
  assert.equal(early.wasRead, false, "nothing is read before the engine is there");
  assert.equal($("add-status").text(), "");
  await choose();
  assert.equal($("add-status").text(), notReady);
  slow.over();
  await choose();
  assert.equal($("add-chip-name").textContent, "cert.pem", "the next try reads them");
  $("add-close").listeners.click();
}
// Several files become one bundle, leaf first, with the key.
const dropAdd = async (...files) => { $("add-start").listeners.click(); $("add-file").files = files; $("add-file").listeners.change(); await settle(); };
await dropAdd(new File([bytesOf("issuer")], "chain.pem"), new File([bytesOf("leaf")], "cert.pem"), new File([bytesOf("key")], "shop.key"));
{
  const sent = lastRequest("/api/certificates/check").body;
  const blocks = pemBlocks(Buffer.from(sent.certificate, "base64").toString());
  assert.deepEqual(blocks.map((b) => new X509Certificate(b).subject), ["CN=shop.test", "CN=Synthetic Convert Issuing CA"]);
  assert.ok(Buffer.from(sent.private_key, "base64").toString().startsWith("-----BEGIN PRIVATE KEY-----"));
  assert.equal(sent.key_password, "");
}
assert.match($("add-preview").text(), /shop\.test Synthetic Convert Issuing CA · until .+ Key matches/);
assert.equal($("add-save").disabled, false);
$("add-place").value = "Caddy on edge-3";
// The list is slow to come back after the save: the page says Saved at once,
// and the next change already names the count the save answered with.
let releaseList;
api.holdList = new Promise((resolve) => { releaseList = resolve; });
const saving = $("add-save").listeners.click();
await settle();
assert.equal($("add-dialog").hidden, true);
assert.match($("page-status").text(), /Saved shop\.test/, "Saved shows before the list comes back");
assert.equal(lastRequest("/api/certificates/save").body.location, "Caddy on edge-3");

// The same certificate again is refused plainly, even before the list is back.
await dropAdd(new File([bytesOf("leaf")], "cert.pem"));
assert.equal(lastRequest("/api/certificates/check").body.expected_generation, api.generation, "the check names the new count");
assert.match($("add-status").text(), /already saved/);
api.holdList = null;
releaseList();
await saving;
await settle();
assert.equal(rows().length, 4);
$("add-close").listeners.click();

// A protected key asks for its password, then checks again.
api.records = api.records.filter((r) => r.subject !== "CN=shop.test");
await dropAdd(new File([bytesOf("leaf")], "cert.pem"), new File([bytesOf("locked_key")], "locked.key"));
assert.equal($("add-password-field").hidden, false);
assert.equal($("add-password-label").textContent, "Key password");
assert.match($("add-status").text(), /protected/);
// A wrong password is named as wrong, and the field stays.
$("add-password").value = "not-the-key-password";
await $("add-unlock").listeners.click();
await settle();
assert.equal($("add-status").text(), "That password does not open the key.");
assert.equal($("add-password-field").hidden, false);
$("add-password").value = fixture.key_password;
await $("add-unlock").listeners.click();
await settle();
assert.equal(lastRequest("/api/certificates/check").body.key_password, Buffer.from(fixture.key_password).toString("base64"));
assert.match($("add-preview").text(), /Key matches/);
assert.equal($("add-password-field").hidden, true, "the password field goes once the key opened");
$("add-close").listeners.click();

// A key that belongs elsewhere cannot be saved with the certificate.
await dropAdd(new File([bytesOf("leaf")], "cert.pem"), new File([bytesOf("other_key")], "other.key"));
assert.match($("add-status").text(), /does not belong to the certificate/);
assert.equal($("add-save").disabled, true);
$("add-close").listeners.click();

// Files with more than one certificate ask which one to keep.
api.selection = true;
await dropAdd(new File([bytesOf("leaf"), bytesOf("issuer")], "bundle.pem"));
assert.equal($("add-pick").hidden, false);
assert.deepEqual($("add-choices").children.map((c) => c.children[1].textContent), ["shop.test", "Synthetic Convert Issuing CA"]);
const leafChoice = $("add-choices").children[0].children[0];
leafChoice.checked = true;
await leafChoice.listeners.change();
await settle();
assert.equal(lastRequest("/api/certificates/check").body.primary_fingerprint, leafChoice.value);
assert.equal($("add-pick").hidden, true);
assert.equal($("add-save").disabled, false);
api.selection = false;
$("add-close").listeners.click();

// Files that hold separate certificates are named so; no choice is offered.
api.separate = true;
await dropAdd(new File([bytesOf("leaf"), bytesOf("issuer")], "two.pem"));
assert.match($("add-status").text(), /hold separate certificates. Rootwell keeps one certificate, with its own chain, at a time: add each one from its own file./);
assert.equal($("add-pick").hidden, true);
assert.equal($("add-save").disabled, true);
api.separate = false;
$("add-close").listeners.click();
// A certificate authority with its key is refused by name: Rootwell never
// keeps a key that can sign for any website.
api.authority = true;
await dropAdd(new File([bytesOf("issuer")], "ca.crt"));
assert.match($("add-status").text(), /This is a certificate authority \(CA\)\. Rootwell never keeps a CA's private key: it could sign a certificate for any website\. Add the CA certificate alone, without its key\./);
assert.doesNotMatch($("add-status").text(), /could not read these files/);
assert.equal($("add-save").disabled, true);
api.authority = false;
$("add-close").listeners.click();

// What costs too much to read is named: a key or a set of certificates the
// server refuses, and a certificate, an old-style key or a PFX this browser
// refuses itself, before anything is sent.
{
  const said = () => $("add-status").text();
  const tooLarge = "This key is too large. An RSA key can be up to 8,192 bits, the most Rootwell reads.";
  for (const [refusal, words] of [["private-key-too-large", tooLarge], ["too-much-checking", "These certificates take too long to check together. Choose fewer of them at a time."]]) {
    api.refuse = refusal;
    await dropAdd(new File([bytesOf("leaf")], "cert.pem"), new File([bytesOf("key")], "shop.key"));
    assert.equal(said(), words);
    assert.equal($("add-save").disabled, true);
    api.refuse = "";
    $("add-close").listeners.click();
  }
  const sentUntilNow = api.requests.length;
  await dropAdd(new File([bytesOf("many_names")], "names.pem"));
  assert.equal(said(), "names.pem holds a certificate that lists more than 4,096 names and other entries, the most Rootwell reads.");
  await dropAdd(new File([bytesOf("tangled")], "one.pem"), new File([bytesOf("issuer")], "two.pem"));
  assert.equal(said(), "These certificates take too long to check together. Choose fewer of them at a time.");
  await dropAdd(new File([bytesOf("leaf")], "cert.pem"), new File([bytesOf("old_large")], "old.key"));
  $("add-password").value = fixture.key_password;
  await $("add-unlock").listeners.click();
  await settle();
  assert.equal(said(), tooLarge);
  $("add-close").listeners.click();
  for (const [name, words] of [
    ["pfx_large", "The private key in this PFX is too large. An RSA key can be up to 8,192 bits, the most Rootwell reads."],
    ["pfx_far_large", "The private key in this PFX is too large. An RSA key can be up to 8,192 bits, the most Rootwell reads."],
    ["pfx_tangled", "The certificates in this PFX take too long to check together."],
    ["pfx_many_names", "A certificate in this PFX lists more names than Rootwell reads."],
    ["pfx_large_cert", "This PFX holds a certificate whose RSA key is larger than 8,192 bits, the most Rootwell reads."],
  ]) {
    await dropAdd(new File([bytesOf(name)], "big.pfx"));
    $("add-password").value = fixture.pfx_password;
    await $("add-unlock").listeners.click();
    await settle();
    assert.equal(said(), words, name);
    assert.equal($("add-save").disabled, true);
    $("add-close").listeners.click();
  }
  assert.equal(api.requests.length, sentUntilNow, "nothing this browser refuses is sent");
}

// A PFX opens with its password; its key travels locked.
const pfxFrom = signals.length;
await dropAdd(new File([bytesOf("pfx")], "shop.pfx"));
assert.equal($("add-password-label").textContent, "PFX password");
$("add-password").value = "not-the-password";
await $("add-unlock").listeners.click();
await settle();
assert.match($("add-status").text(), /does not open this PFX/);
$("add-password").value = fixture.pfx_password;
await $("add-unlock").listeners.click();
await settle();
{
  const sent = lastRequest("/api/certificates/check").body;
  assert.ok(Buffer.from(sent.private_key, "base64").toString().startsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
  assert.ok(sent.key_password.length > 0);
}
assert.match($("add-preview").text(), /shop\.test .* Key matches/);
assert.equal($("add-save").disabled, false);
$("add-close").listeners.click();
// Closing Add stops what it started: the file's reading and the PFX's
// preparation (ADR 0106).
assert.ok(signals.length - pfxFrom >= 3 && signals.slice(pfxFrom).every((signal) => signal.aborted), "closing Add left its work running");

// Files are read by what they hold, not by their names.
const checked = () => lastRequest("/api/certificates/check").body;
const sentBlocks = () => pemBlocks(Buffer.from(checked().certificate, "base64").toString());
const sentKey = () => Buffer.from(checked().private_key, "base64").toString();
// A Windows-style 3DES PFX with another name.
await dropAdd(new File([bytesOf("pfx_legacy")], "shop-export.bin"));
assert.equal($("add-chip-info").textContent, "PFX");
assert.equal($("add-password-label").textContent, "PFX password");
$("add-password").value = fixture.pfx_password;
await $("add-unlock").listeners.click();
await settle();
assert.match($("add-preview").text(), /shop\.test .* Key matches/);
assert.equal($("add-password-field").hidden, true);
$("add-close").listeners.click();
// A PFX saved without a password opens with the field left empty.
await dropAdd(new File([bytesOf("pfx_empty")], "nas.pfx"));
assert.equal($("add-password").placeholder, "Leave empty if it has none");
await $("add-unlock").listeners.click();
await settle();
assert.match($("add-preview").text(), /Key matches/);
$("add-close").listeners.click();
// An empty password on a locked PFX asks for it; a protection Rootwell does
// not read says so, never that the password is wrong.
await dropAdd(new File([bytesOf("pfx_rc2")], "mail.p12"));
await $("add-unlock").listeners.click();
await settle();
assert.equal($("add-status").text(), "This PFX has a password. Enter it.");
$("add-close").listeners.click();
await dropAdd(new File([bytesOf("pfx_unsupported")], "newest.pfx"));
$("add-password").value = fixture.pfx_password;
await $("add-unlock").listeners.click();
await settle();
assert.equal($("add-status").text(), "This PFX uses a protection Rootwell cannot read. Export it again with AES-256 or TripleDES.");
$("add-close").listeners.click();
// One PEM with the certificate, its key and its chain is split.
for (const name of ["combined", "nodes"]) {
  await dropAdd(new File([bytesOf(name)], name + ".pem"));
  assert.equal($("add-chip-info").textContent, "Certificate and private key");
  assert.deepEqual(sentBlocks().map((b) => new X509Certificate(b).subject), ["CN=shop.test", "CN=Synthetic Convert Issuing CA"]);
  assert.ok(sentKey().startsWith("-----BEGIN PRIVATE KEY-----") && !sentKey().includes("Attributes"), name + " key is sent alone");
  assert.match($("add-preview").text(), /Key matches/);
  $("add-close").listeners.click();
}
// A P7B with an EC key after its parameters; a certificate after a byte order mark.
await dropAdd(new File([bytesOf("p7b")], "chain.p7b"), new File([bytesOf("ec_params_key")], "shop.key"));
assert.equal(sentBlocks().length, 2);
assert.ok(sentKey().startsWith("-----BEGIN EC PRIVATE KEY-----") && !sentKey().includes("EC PARAMETERS"));
assert.match($("add-preview").text(), /Key matches/);
$("add-close").listeners.click();
await dropAdd(new File([bytesOf("bom_leaf")], "notepad.crt"));
assert.equal(sentBlocks().length, 1);
assert.equal($("add-save").disabled, false);
$("add-close").listeners.click();
// An old-style locked key asks for its password at once and is opened here.
await dropAdd(new File([bytesOf("leaf")], "cert.pem"), new File([bytesOf("old_key")], "old.key"));
assert.equal($("add-password-field").hidden, false);
assert.equal($("add-password-label").textContent, "Key password");
assert.equal($("add-status").text(), "This key is locked. Enter its password.");
$("add-password").value = "not-the-key-password";
await $("add-unlock").listeners.click();
await settle();
assert.equal($("add-status").text(), "That password does not open the key.");
$("add-password").value = fixture.key_password;
await $("add-unlock").listeners.click();
await settle();
assert.ok(sentKey().startsWith("-----BEGIN EC PRIVATE KEY-----\n") && !sentKey().includes("Proc-Type"));
assert.equal(checked().key_password, "");
assert.equal($("add-password-field").hidden, true);
assert.match($("add-preview").text(), /Key matches/);
$("add-close").listeners.click();
// The file that is wrong is the one named.
await dropAdd(new File([bytesOf("leaf")], "cert.pem"), new File(["just some notes\n"], "notes.txt"));
assert.equal($("add-status").text(), "notes.txt is not a certificate, key or PFX file Rootwell can read.");
await dropAdd(new File([bytesOf("csr")], "request.pem"));
assert.equal($("add-status").text(), "request.pem is a certificate request, not a certificate. Send it to your certificate provider.");

// Escape closes the dialog; leaving the page forgets what was chosen.
document.listeners.keydown({ key: "Escape" });
assert.equal($("add-dialog").hidden, true);
win.listeners.pagehide();
assert.equal($("download-key-password").value, "", "the key file password is forgotten");

// Renewal: a request for the same names, with a new key Rootwell keeps; the
// certificate that comes back takes the older one's place.
{
  api.records = [record(20, "shop.test", 10, { has_private_key: true, key_status: "matched", key_type: "RSA 2048", locations: ["web-1"], location: "web-1", owner: "Web team" }),
    record(21, "root.test", 3000, { dns_names: [] })];
  api.waiting = [];
  api.generation = 30;
  api.fresh = true;
  for (const key of Object.keys(ids)) delete ids[key];
  for (const value of ["ec-p256", "rsa-2048"]) {
    const radio = new Node("input");
    Object.assign(radio, { type: "radio", value });
    $("renew-keys").appendChild(new Node("label")).appendChild(radio);
  }
  load(source, "certificates.js");
  await settle();
  assert.equal($("waiting").hidden, true, "no request waits yet");
  const old = api.records[0];
  await go(old);
  assert.equal($("sheet-renew").hidden, false);
  assert.equal($("sheet-note").hidden, true);
  $("sheet-renew").listeners.click();
  assert.equal($("renew-dialog").hidden, false);
  assert.equal($("renew-title").textContent, "Renew shop.test");
  assert.equal($("renew-names").text(), "shop.test");
  assert.equal($("renew-keys").querySelector("input:checked").value, "rsa-2048", "an RSA certificate is renewed with RSA unless the person picks otherwise");
  await $("renew-go").listeners.click();
  await settle();
  assert.deepEqual(lastRequest("/api/requests/create").body, { expected_generation: 30, algorithm: "rsa-2048", renews: old.fingerprint });
  assert.equal($("renew-form").hidden, true);
  assert.equal($("renew-steps").hidden, false);
  assert.equal($("renew-go").hidden, true);
  assert.equal($("renew-cancel").textContent, "Done");
  assert.equal($("renew-file").textContent, "shop.test.csr");
  $("renew-download").listeners.click();
  assert.equal(downloads.at(-1).name, "shop.test.csr");
  assert.equal(downloads.at(-1).blob.type, "application/pkcs10");
  assert.equal(await downloads.at(-1).blob.text(), csrText);
  // The list shows the request waiting; the sheet says a renewal waits, and
  // offers no second one.
  assert.equal($("waiting").hidden, false);
  assert.equal($("waiting-count").textContent, "1 request");
  assert.match($("waiting-rows").text(), /^shop\.test Requested .+ · RSA 2048 · renews shop\.test Download Cancel$/);
  assert.equal($("sheet-renew").hidden, true, "one renewal at a time");
  assert.match($("sheet-note").text(), /^A renewal is waiting for its certificate, requested .+\. Download request$/);
  $("renew-cancel").listeners.click();
  assert.equal($("renew-dialog").hidden, true);
  // A certificate that names nothing, such as a root, has no Renew.
  await go(api.records[1]);
  assert.equal($("sheet-renew").hidden, true);
  $("sheet-close").listeners.click();

  // The certificate comes back: Add says it is the renewal, its key comes
  // from the request, and saving it replaces the older one by itself.
  api.plan = { finishes_request: true, renews: old.fingerprint };
  await dropAdd(new File([bytesOf("leaf")], "renewed.pem"));
  assert.match($("add-preview").text(), /Key from your request/);
  assert.equal($("add-renews").hidden, false);
  assert.equal($("add-renews").textContent, "This is the renewal of shop.test. It takes that one's place.");
  assert.equal($("add-replace-field").hidden, true, "a renewal is not asked about");
  await $("add-save").listeners.click();
  await settle();
  api.plan = null;
  assert.equal("replaces" in lastRequest("/api/certificates/save").body, false, "a renewal replaces by itself");
  assert.match($("page-status").text(), /^Saved shop\.test\. Its key came from your request\. It took the place of shop\.test\.$/);
  assert.equal($("waiting").hidden, true, "the finished request no longer waits");
  const tiles = $("stats").children.map((t) => t.text());
  assert.equal(tiles[0], "2 All", "a replaced certificate no longer counts");
  assert.equal(tiles.at(-1), "1 Replaced");
  assert.ok(!rows().some((r) => /Replaced/.test(r.text())), "a replaced certificate leaves the main list");
  $("stats").children.at(-1).listeners.click();
  assert.deepEqual(rows().map(rowText), ["shop.test Synthetic CA 20"]);
  assert.match(rows()[0].text(), /Replaced/);
  await go(old);
  assert.equal($("sheet-pill").text(), "Replaced");
  assert.match($("sheet-note").text(), /^Replaced on .+ by shop\.test, which lasts until .+\. Open it$/);
  assert.equal($("sheet-renew").hidden, true);
  const newer = api.records.find((r) => r.replaces === old.fingerprint);
  assert.equal($("sheet-note").children[0].children.at(-1).href, "#" + newer.fingerprint.replace(/:/g, "").toLowerCase());
  await go(newer);
  assert.match($("sheet-facts").text(), /Replaces shop\.test, until /);
  assert.deepEqual(newer.locations, ["web-1"], "the renewal keeps where the older one is used");
  $("sheet-close").listeners.click();
  $("stats").children.at(-1).listeners.click();

  // Another newer certificate for the same names may take the place, if the
  // person keeps the box ticked.
  api.plan = { replaces: api.records[1].fingerprint };
  await dropAdd(new File([bytesOf("issuer")], "issuer.pem"));
  assert.equal($("add-renews").hidden, true);
  assert.equal($("add-replace-field").hidden, false);
  assert.match($("add-replace-text").textContent, /^Take the place of root\.test, which ends .+\. It keeps where that one is used and who looks after it\.$/);
  $("add-replace").checked = false;
  await $("add-save").listeners.click();
  await settle();
  assert.equal("replaces" in lastRequest("/api/certificates/save").body, false, "an unticked box replaces nothing");
  api.records.pop();
  await dropAdd(new File([bytesOf("issuer")], "issuer.pem"));
  assert.equal($("add-replace").checked, true, "the box starts ticked");
  await $("add-save").listeners.click();
  await settle();
  api.plan = null;
  assert.equal(lastRequest("/api/certificates/save").body.replaces, api.records[1].fingerprint);

  // Giving up a request deletes its new key, so it asks first and needs a
  // phone code.
  api.waiting = [{ public_fingerprint: hexFingerprint(95), created_at: iso(Date.now()), csr: csrText, subject: "CN=new.test",
    dns_names: ["new.test"], ip_addresses: [], key_type: "ECDSA P-256" }];
  for (const key of Object.keys(ids)) delete ids[key];
  load(source, "certificates.js");
  await settle();
  assert.match($("waiting-rows").text(), /^new\.test Requested .+ · ECDSA P-256 Download Cancel$/);
  $("waiting-rows").children[0].children[3].listeners.click();
  assert.equal($("cancel-dialog").hidden, false);
  assert.equal($("cancel-text").textContent, "The request for new.test and its new key leave Rootwell. A certificate made from this request will then have no key. Backups made before still hold the key.");
  $("cancel-keep").listeners.click();
  assert.equal($("cancel-dialog").hidden, true);
  assert.equal(api.waiting.length, 1);
  api.fresh = false;
  api.freshAnswer = false;
  $("waiting-rows").children[0].children[3].listeners.click();
  await $("cancel-go").listeners.click();
  await settle();
  assert.match($("page-status").text(), /Nothing changed. That needs a code from your phone/);
  assert.equal(api.waiting.length, 1, "nothing was given up without the code");
  api.freshAnswer = true;
  $("waiting-rows").children[0].children[3].listeners.click();
  await $("cancel-go").listeners.click();
  await settle();
  assert.deepEqual(lastRequest("/api/requests/delete").body, { expected_generation: api.generation - 1, public_fingerprint: hexFingerprint(95) });
  assert.match($("page-status").text(), /Cancelled the request for new\.test\./);
  assert.equal($("waiting").hidden, true);
  // A refusal the server names is said in its words: here a renewal another
  // page asked for meanwhile.
  const current = api.records.find((r) => r.fingerprint === newer.fingerprint);
  await go(current);
  assert.equal($("sheet-renew").hidden, false);
  api.waiting = [{ public_fingerprint: hexFingerprint(96), created_at: iso(Date.now()), csr: csrText, dns_names: ["shop.test"], ip_addresses: [], key_type: "ECDSA P-256", renews: current.fingerprint }];
  $("sheet-renew").listeners.click();
  await $("renew-go").listeners.click();
  await settle();
  assert.equal($("renew-status").text(), "A renewal of this certificate is waiting already.");
  assert.equal($("renew-form").hidden, false);
  $("renew-close").listeners.click();
  api.waiting = [];
}

// Names as people know them: the issuer's organization, a name in its own
// letters, an address; search finds each of them, and the sheet draws the chain.
{
  const leChain = [{ subject: "CN=YE2,O=Let's Encrypt,C=US", issuer: "CN=ISRG Root X2,O=Internet Security Research Group,C=US", not_before: iso(Date.now() - 400 * day), not_after: iso(Date.now() + 500 * day), root: false },
    { subject: "CN=ISRG Root X2,O=Internet Security Research Group,C=US", issuer: "CN=ISRG Root X2,O=Internet Security Research Group,C=US", not_before: iso(Date.now() - 2000 * day), not_after: iso(Date.now() + 3000 * day), root: true }];
  api.records = [record(10, "xn--bak-lua.lab.az", 60, { issuer: "CN=YE2,O=Let's Encrypt,C=US", chain: leChain }),
    record(11, "nas", 90, { dns_names: [], ip_addresses: ["10.0.0.5", "fd00::5"], key_type: "RSA 2048" }),
    ...[12, 13, 14, 15, 16, 17].map((n) => record(n, "host" + n + ".test", 100 + n))];
  for (const key of Object.keys(ids)) delete ids[key];
  load(source, "certificates.js");
  await settle();
  assert.equal(rowText(rows()[0]), "bak\u0131.lab.az Let's Encrypt");
  assert.equal(rowText(rows()[1]), "nas Synthetic CA 11");
  const find = (query) => { $("search").value = query; $("search").listeners.input(); return rows().map((r) => r.children[0].children[1].children[0].textContent); };
  assert.deepEqual(find("10.0.0.5"), ["nas"]);
  assert.deepEqual(find("let's encrypt"), ["bak\u0131.lab.az"]);
  assert.deepEqual(find("bak\u0131"), ["bak\u0131.lab.az"]);
  assert.deepEqual(find("xn--bak"), ["bak\u0131.lab.az"]);
  assert.deepEqual(find("ye2"), ["bak\u0131.lab.az"]);
  find("");
  await go(api.records[0]);
  assert.match($("sheet-hero").text(), /^bak\u0131\.lab\.az Issued by Let's Encrypt \u00b7 YE2/);
  assert.equal($("sheet-names").text(), "bak\u0131.lab.az (xn--bak-lua.lab.az)");
  assert.match($("sheet-chain").text(), /^bak\u0131\.lab\.az This certificate 60 days left YE2 Intermediate 16 months left ISRG Root X2 Root 8 years left/);
  assert.equal($("sheet-chain").children.filter((n) => /gap/.test(n.className)).length, 0, "a chain that reaches its root has no gap");
  await go(api.records[1]);
  assert.equal($("sheet-names").text(), "10.0.0.5 fd00::5");
  assert.equal($("sheet-website").href, "/website-check#10.0.0.5");
  assert.equal($("sheet-website").hidden, false);
  assert.match($("sheet-facts").text(), /Key type RSA 2048/);
}

// A certificate authority's key is never kept (ADR 0096): its row and its
// sheet say so, and no button offers a key the server would refuse.
{
  api.records = [record(20, "Lab Issuing CA", 1500, { authority: true, dns_names: [] }), record(21, "plain.test", 90)];
  for (const key of Object.keys(ids)) delete ids[key];
  load(source, "certificates.js");
  await settle();
  const caRow = rows().find((r) => /Lab Issuing CA/.test(r.text()));
  assert.match(caRow.text(), /Never kept$/);
  assert.match(rows().find((r) => /plain\.test/.test(r.text())).text(), /Not saved$/);
  await go(api.records[0]);
  assert.match($("sheet-facts").text(), /^Private key Never kept for a certificate authority It could sign a certificate for any website\. Key type /);
  const keyFact = $("sheet-facts").children[0];
  assert.equal(keyFact.children.filter((n) => n.tag === "button").length, 0, "no Add the key for an authority");
  assert.equal($("key-panel").hidden, true);
  await go(api.records[1]);
  assert.match($("sheet-facts").text(), /^Private key Not saved Add the key/);
}

// Needs your attention: what to do next, each with the step that does it,
// worst first, from the list, the alert settings and the watched websites.
{
  const fresh = async () => { for (const key of Object.keys(ids)) delete ids[key]; location_.hash = ""; load(source, "certificates.js"); await settle(); };
  const strip = () => $("attention").hidden ? [] : $("attention-list").children.map((li) => {
    const act = li.children[2];
    assert.equal(li.tag, "li");
    assert.equal(li.children[0].className, "stat-mark " + li.dataset.kind, "the mark matches the row");
    assert.ok(li.children[0].children[0].children.length > 0, "the mark has a drawn icon");
    return [li.dataset.kind, li.children[1].text(), act.textContent, act.tag === "a" ? act.href : act.type];
  });
  const press = (title) => $("attention-list").children.find((li) => li.children[1].children[0].textContent === title).children[2].listeners.click();
  const sideReads = () => api.requests.filter((r) => ["/api/alerts", "/api/watch", "/api/renewals"].includes(r.url)).length;
  const nothing = api.self;
  const email = { host: "mail.lab.test", port: 587, security: "starttls", from: "rootwell@lab.test", to: ["ops@lab.test"], has_password: true };
  const at = iso(Date.now());
  api.waiting = []; api.plan = null; api.side = null; api.sites = [];
  api.alerts = { email: null, telegram: null, log: [] };

  // Nothing kept: no card, and no "all clear".
  api.records = [];
  await fresh();
  assert.equal($("attention").hidden, true);
  assert.equal($("all-clear").hidden, true);

  // One ended, one ending, alerts off: each with its own step, worst first.
  const ended = record(30, "old.test", -3), ending = record(31, "mail.test", 12), fine = record(32, "shop.test", 80), later = record(33, "api.test", 300);
  api.records = [later, fine, ending, ended];
  const before = sideReads();
  await fresh();
  assert.equal(sideReads() - before, 3, "one read of each");
  assert.equal($("attention-count").textContent, "3 things");
  assert.deepEqual(strip(), [
    ["bad", "old.test has ended Expired 3 days ago. Renew it, or delete it if nothing uses it.", "Renew", "button"],
    ["soon", "mail.test ends soon 12 days left. Renew it before it ends.", "Renew", "button"],
    ["info", "Alerts are off Rootwell cannot tell you before a certificate ends. Send its alerts to e-mail or Telegram.", "Set up alerts", "/alerts"],
  ]);
  assert.equal($("all-clear").hidden, true);
  // Renew opens the certificate and its renewal, as the sheet's own button does.
  press("old.test has ended");
  assert.equal($("sheet").hidden, false);
  assert.match($("sheet-hero").text(), /^old\.test /);
  assert.equal(location_.hash, "#" + ended.fingerprint.replace(/:/g, "").toLowerCase());
  assert.equal($("renew-dialog").hidden, false);
  assert.equal($("renew-title").textContent, "Renew old.test");
  $("renew-cancel").listeners.click();
  $("sheet-close").listeners.click();
  // A card that has not changed is not drawn again.
  const firstRow = $("attention-list").children[0];
  $("search").listeners.input();
  assert.equal($("attention-list").children[0], firstRow);

  // A renewal already waits: the step is to add the new certificate.
  api.waiting = [{ public_fingerprint: hexFingerprint(97), created_at: at, csr: csrText, dns_names: ["mail.test"], ip_addresses: [], key_type: "ECDSA P-256", renews: ending.fingerprint }];
  await fresh();
  assert.deepEqual(strip()[1], ["soon", "mail.test ends soon 12 days left. Its renewal waits for the new certificate: add it when it arrives.", "Add certificate", "button"]);
  press("mail.test ends soon");
  assert.equal($("add-dialog").hidden, false);
  assert.equal($("renew-dialog").hidden, true);
  $("add-cancel").listeners.click();
  api.waiting = [];

  // A certificate that names nothing has no renewal: the step is to open it.
  api.records = [later, record(37, "Lab CA", -2, { dns_names: [], ip_addresses: [] })];
  await fresh();
  assert.deepEqual(strip()[0], ["bad", "Lab CA has ended Expired 2 days ago. Renew it, or delete it if nothing uses it.", "Open", "button"]);
  press("Lab CA has ended");
  assert.equal($("sheet").hidden, false);
  assert.equal($("renew-dialog").hidden, true);
  $("sheet-close").listeners.click();

  // Several at once: counted, the first named, the list shows them.
  api.records = [later, fine, ending, record(34, "vpn.test", 5), record(35, "a.test", -1), record(36, "b.test", -40)];
  await fresh();
  assert.deepEqual(strip().slice(0, 2), [
    ["bad", "2 certificates have ended The first: b.test, expired 40 days ago.", "Show them", "button"],
    ["soon", "2 certificates end within 30 days The first: vpn.test, 5 days left.", "Show them", "button"],
  ]);
  press("2 certificates end within 30 days");
  assert.deepEqual(rows().map(rowText), ["vpn.test Synthetic CA 34", "mail.test Synthetic CA 31"]);
  assert.equal($("stats").children[2].attributes["aria-pressed"], "true");
  press("2 certificates have ended");
  assert.deepEqual(rows().map(rowText), ["b.test Synthetic CA 36", "a.test Synthetic CA 35"]);
  assert.equal($("stats").children[3].attributes["aria-pressed"], "true");

  // Alerts on, the last send failed: only on a channel that is still on.
  api.records = [later, fine];
  api.alerts = { email, telegram: null, log: [
    { at, subject: "Rootwell: shop.test ends in 30 days", results: { email: "The mail server refused the password.", telegram: "Telegram refused the token." } },
    { at, subject: "Rootwell: a test alert", results: { email: "" } }] };
  await fresh();
  assert.deepEqual(strip(), [["bad", "The last alert was not sent E-mail: The mail server refused the password.", "Alerts", "/alerts"]]);
  assert.equal($("attention-count").textContent, "1 thing");
  api.alerts = { email: null, telegram: { chat_id: "-100200300" }, log: [{ at, subject: "Rootwell: a test alert", results: { telegram: "Telegram refused the token." } }] };
  await fresh();
  assert.deepEqual(strip(), [["bad", "The last alert was not sent Telegram: Telegram refused the token.", "Alerts", "/alerts"]]);

  // The last send worked and nothing else waits: one calm line, and the next to end.
  api.alerts = { email, telegram: null, log: [{ at, subject: "Rootwell: a test alert", results: { email: "" } }, { at, subject: "old", results: { email: "An older failure." } }] };
  api.sites = [{ target: "api.test", added_at: at, state: "verified" }, { target: "new.test", added_at: at }];
  await fresh();
  assert.equal($("attention").hidden, true);
  assert.equal($("all-clear").hidden, false);
  assert.equal($("all-clear").text(), "Nothing needs you now Next to end: shop.test, 80 days left. Open");
  $("all-clear").children[2].listeners.click();
  assert.equal($("sheet").hidden, false);
  assert.match($("sheet-hero").text(), /^shop\.test /);
  $("sheet-close").listeners.click();
  // A replaced certificate no longer counts.
  api.records = [later, record(38, "gone.test", 4, { replaced_by: later.fingerprint })];
  await fresh();
  assert.equal($("attention").hidden, true);
  assert.equal($("all-clear").text(), "Nothing needs you now Next to end: api.test, 9 months left. Open");

  // A certificate that is not valid yet waits: neither good nor ending, it
  // has its own count, and the card says when it starts. An intermediate
  // that has not started breaks the chain until it does.
  const early = record(39, "next.test", 90, { not_before: iso(Date.now() + 3.5 * day),
    chain: [{ subject: "CN=Next CA", issuer: "CN=Next Root", not_before: iso(Date.now() + 1.5 * day), not_after: iso(Date.now() + 900 * day), root: false }] });
  api.records = [later, fine, early];
  await fresh();
  assert.deepEqual($("stats").children.map((s) => s.text()), ["3 All", "2 Good", "0 Expiring soon", "0 Expired", "1 Not valid yet"]);
  assert.equal($("stats").children[4].children[0].className, "stat-mark early");
  const earlyRow = rows().find((r) => rowText(r).startsWith("next.test"));
  assert.match(earlyRow.text(), /Starts in 3 days/);
  assert.doesNotMatch(earlyRow.text(), /days left|months left/);
  assert.equal(earlyRow.all().find((n) => /^pill pill-/.test(n.className)).className, "pill pill-early");
  assert.deepEqual(strip(), [["early", "next.test is not valid yet Starts in 3 days. Browsers refuse it until then.", "Open", "button"]]);
  assert.equal($("all-clear").hidden, true);
  press("next.test is not valid yet");
  assert.equal($("sheet").hidden, false);
  assert.equal($("sheet-pill").text(), "Starts in 3 days");
  assert.equal($("sheet-hero").all().find((n) => /lifetime-fill/.test(n.className)).className, "lifetime-fill early");
  assert.equal($("sheet-chain").text(), "next.test This certificate Starts in 3 days Next CA Intermediate Starts tomorrow Next Root Not saved with this certificate");
  assert.deepEqual($("sheet-chain").children.map((n) => n.className), ["link broken", "link broken", "link gap"]);
  $("sheet-close").listeners.click();
  $("stats").children[4].listeners.click();
  assert.deepEqual(rows().map(rowText), ["next.test Synthetic CA 39"]);
  // Several: counted, the first to start named, the list shows them.
  api.records = [later, early, record(40, "soon.test", 60, { not_before: iso(Date.now() + 1.5 * day) })];
  await fresh();
  assert.deepEqual(strip(), [["early", "2 certificates are not valid yet The first: soon.test, starts tomorrow.", "Show them", "button"]]);
  press("2 certificates are not valid yet");
  assert.deepEqual(rows().map(rowText).sort(), ["next.test Synthetic CA 39", "soon.test Synthetic CA 40"]);
  assert.equal($("stats").children[4].attributes["aria-pressed"], "true");
  // Once none waits, the list shows them all again.
  api.records = [later, fine];
  await fresh();
  assert.equal($("stats").children.length, 4);
  assert.equal(rows().length, 2);
  const styles = read("rootwell.css");
  assert.match(styles, /\n\.pill-soon, \.pill-early \{ color: var\(--weak\); background: var\(--weak-wash\); \}/);
  assert.match(styles, /\n\.stat-mark\.soon, \.stat-mark\.early \{ color: var\(--weak\); background: var\(--weak-wash\); \}/);
  assert.match(styles, /\n\.lifetime-fill\.soon, \.lifetime-fill\.early \{ background: var\(--weak\); \}/);

  // Watched websites with a problem, or something to look at.
  api.records = [later, fine];
  api.sites = [
    { target: "shop.test", added_at: at, state: "failed", problem: "The certificate does not name shop.test." },
    { target: "nas.lab:8443", added_at: at, state: "unreachable" },
    { target: "wiki.test", added_at: at, state: "attention", problem: "It ends in 9 days." },
    { target: "api.test", added_at: at, state: "verified" },
  ];
  await fresh();
  assert.deepEqual(strip(), [
    ["bad", "2 watched websites have a problem shop.test: The certificate does not name shop.test.", "Watched sites", "/watched"],
    ["soon", "wiki.test needs a look It ends in 9 days.", "Watched sites", "/watched"],
  ]);
  api.sites = [{ target: "nas.lab:8443", added_at: at, state: "unreachable" }];
  await fresh();
  assert.deepEqual(strip(), [["bad", "nas.lab:8443 could not be checked Rootwell saw no certificate at its last check.", "Watched sites", "/watched"]]);
  // Worst first, whichever page it comes from.
  api.records = [later, ending];
  api.alerts = { email: null, telegram: null, log: [] };
  await fresh();
  assert.deepEqual(strip().map((i) => i[0] + " " + i[2]), ["bad Watched sites", "soon Renew", "info Set up alerts"]);

  // What the server says is shown as text, and kept short.
  api.records = [later, fine];
  api.sites = [{ target: "<b>evil.test</b>", added_at: at, state: "failed", problem: "<img src=x onerror=alert(1)> " + "x".repeat(400) }];
  await fresh();
  const words = $("attention-list").children.find((li) => li.dataset.kind === "bad").children[1];
  assert.equal(words.children[0].textContent, "<b>evil.test</b> has a problem");
  assert.equal(words.children[1].textContent.length, 200);
  assert.ok(words.children[1].textContent.startsWith("<img src=x onerror=alert(1)> xxx") && words.children[1].textContent.endsWith("x…"));

  // An answer it cannot use says nothing: the certificates still speak, and
  // "all clear" waits for both answers.
  api.sites = [];
  api.alerts = { email, telegram: null, log: [] };
  for (const side of [() => reply(503, "busy"), () => reply(401, "sign in first"),
    (url) => reply(200, url === "/api/alerts" ? api.alerts : url === "/api/renewals" ? api.self : { sites: [] }, { "Content-Type": "text/html" }),
    (url) => reply(200, url === "/api/alerts" ? [] : url === "/api/renewals" ? { ...api.self, waiting: {} } : { sites: "none" }),
    () => Promise.reject(new TypeError("network"))]) {
    api.side = side;
    api.records = [later, fine];
    await fresh();
    assert.equal($("attention").hidden, true, "no \"Alerts are off\" from an answer that is not the settings");
    assert.equal($("all-clear").hidden, true, "no all clear without both answers");
    api.records = [later, ending];
    await fresh();
    assert.deepEqual(strip().map((i) => i[1]), ["mail.test ends soon 12 days left. Renew it before it ends."]);
  }
  const right = (url) => reply(200, url === "/api/alerts" ? api.alerts : url === "/api/renewals" ? api.self : { sites: [] });
  api.records = [later, fine];
  for (const [missing, answer] of [["/api/alerts"], ["/api/watch"], ["/api/renewals"], ["/api/renewals", { ...api.self, deliveries: {} }]]) {
    api.side = (url) => url === missing ? answer ? reply(200, answer) : reply(503, "busy") : right(url);
    await fresh();
    assert.equal($("all-clear").hidden, true, "no all clear without " + missing);
  }
  api.side = right;
  await fresh();
  assert.equal($("all-clear").hidden, false);

  // The card waits for both answers before it says anything.
  let release;
  const held = new Promise((resolve) => { release = resolve; });
  api.alerts = { email: null, telegram: null, log: [] };
  api.side = (url) => url === "/api/watch" ? held.then(() => right(url)) : right(url);
  await fresh();
  assert.equal($("stats").hidden, false, "the list is there");
  assert.equal($("attention").hidden, true, "the card waits");
  await go(fine);
  assert.equal($("sheet-self").hidden, true, "nothing is offered before Rootwell has said what it renews");
  release();
  await settle();
  assert.equal($("sheet-self").hidden, false, "a sheet that is open hears of it");
  $("sheet-close").listeners.click();
  assert.equal(strip().length, 1);
  assert.match(strip()[0][1], /^Alerts are off /);
  api.side = null;

  // What Rootwell renews by itself is nobody's work until its last 14 days; what it
  // cannot end without a person has a line of its own.
  api.alerts = { email, telegram: null, log: [] };
  const self = (more) => { api.self = { ...nothing, ...more }; };
  const renews = (r, more) => ({ id: "r" + r.fingerprint.slice(0, 2), names: r.dns_names, certificate: r.fingerprint, works: false, ...more });
  const near = record(34, "near.test", 25), last = record(35, "last.test", 9), soon = record(36, "soon.test", 13);
  api.records = [later, near];
  self({ renewals: [renews(near)] });
  await fresh();
  assert.equal($("attention").hidden, true, "Rootwell takes care of it");
  assert.match($("all-clear").text(), /Next to end: near\.test, 25 days left\./);
  self({ renewals: [renews(near, { trouble: { reason: "answer", text: "Let's Encrypt did not answer.", person: false } })] });
  await fresh();
  assert.equal($("attention").hidden, true, "a passing trouble is Rootwell's own");
  const theirs = ["Renewals", "/renewals"];
  const stuck = { trouble: { reason: "dns-key", text: "The DNS key was not accepted. <b>", person: true } };
  self({ renewals: [renews(near, stuck)] });
  await fresh();
  assert.deepEqual(strip(), [["bad", "near.test cannot be renewed The DNS key was not accepted. <b>", ...theirs]], "said once");
  api.records = [later, last];
  self({ renewals: [renews(last, stuck)] });
  await fresh();
  assert.deepEqual(strip(), [["bad", "last.test cannot be renewed The DNS key was not accepted. <b>", ...theirs]], "said once in its last days too");
  api.records = [later, soon];
  self({ renewals: [renews(soon)] });
  await fresh();
  assert.deepEqual(strip(), [["soon", "soon.test ends soon 13 days left. Rootwell is renewing it.", ...theirs]], "its last 14 days have begun");
  api.records = [later, near];
  self({ renewals: [renews(near, stuck), { id: "new", names: ["new.test"], works: false, ...stuck }] });
  await fresh();
  assert.deepEqual(strip(), [["bad", "2 certificates cannot be renewed near.test: The DNS key was not accepted. <b>", ...theirs]]);
  self({ held: true, renewals: [renews(near, stuck)] });
  await fresh();
  assert.deepEqual(strip(), [
    ["soon", "near.test ends soon 25 days left. Renewals wait since the restore.", ...theirs],
    ["soon", "Renewals wait Rootwell came back from a backup. It renews nothing, and puts nothing on this server, until you say so.", ...theirs]]);
  self({ held: true });
  api.records = [later];
  await fresh();
  assert.equal($("attention").hidden, true, "nothing waits where nothing is renewed");
  // What goes to this server waits too, and what is to be revoked, with no renewal at all.
  const open = { certificate: later.fingerprint, names: ["a"], ends: at };
  for (const [more, waits] of [[{ deliveries: [{ place: "shop", certificate: later.fingerprint, waits: true }] }, true], [{ revocations: [{ ...open, asks: true, waits: "x" }] }, true], [{ revocations: [{ ...open, done: at }] }, false]]) {
    self({ held: true, ...more });
    await fresh();
    assert.deepEqual(strip().map((line) => line[1].slice(0, 13)), waits ? ["Renewals wait"] : []);
  }
  // One that a person has to have revoked.
  self({ revocations: [{ ...open, names: ["gone.test"], certificate: "00:11", asks: true, waits: "It was deleted from the list. <b>" }, { ...open, waits: "The new one is still to come." }] });
  await fresh();
  assert.deepEqual(strip(), [["soon", "gone.test is still to be revoked Somebody may have the key. It was deleted from the list. <b>", ...theirs]]);
  self({ revocations: [1, 2].map((n) => ({ ...open, certificate: "0" + n, asks: true, waits: "Say so." })) });
  await fresh();
  assert.deepEqual(strip(), [["soon", "2 certificates are still to be revoked Somebody may have the key. Say so.", ...theirs]]);
  // One that somebody mended is at work, and no longer nobody's.
  api.records = [later, near];
  for (const at of [{ works: true }, { step: "proving" }]) {
    self({ renewals: [renews(near, { ...stuck, ...at })] });
    await fresh();
    assert.deepEqual(strip(), []);
  }
  // With days left it is said that it is renewed, and not what was wrong before.
  api.records = [later, soon];
  for (const at of [{ works: true }, { step: "proving" }]) {
    self({ renewals: [renews(soon, { ...stuck, ...at })] });
    await fresh();
    assert.deepEqual(strip(), [["soon", "soon.test ends soon 13 days left. Rootwell is renewing it.", ...theirs]]);
  }
  api.records = [later, last];
  self({ renewals: [renews(last, { ...stuck, works: true })] });
  await fresh();
  assert.deepEqual(strip(), [["soon", "last.test ends soon 9 days left. Rootwell is renewing it.", ...theirs]]);
  api.records = [later, last, ended];
  self({ renewals: [renews(last, { trouble: { reason: "answer", text: "Let's Encrypt did not answer.", person: false } }), renews(ended, stuck)] });
  await fresh();
  assert.deepEqual(strip(), [
    ["bad", "old.test has ended Expired 3 days ago. The DNS key was not accepted. <b>", ...theirs],
    ["soon", "last.test ends soon 9 days left. Let's Encrypt did not answer.", ...theirs]]);
  self({ renewals: [renews(last)] });
  api.records = [later, last];
  await fresh();
  assert.deepEqual(strip(), [["soon", "last.test ends soon 9 days left. Rootwell is renewing it.", ...theirs]]);
  api.records = [later, fine];
  self({ waiting: [{ certificate: fine.fingerprint, since: at }] });
  await fresh();
  assert.deepEqual(strip(), [["soon", "The new shop.test is to be installed Rootwell got it. Put it where it is to be used.", ...theirs]]);
  self({ waiting: [{ certificate: fine.fingerprint, before: near.fingerprint, since: at }], deliveries: [
    { place: "shop", program: "nginx", certificate: fine.fingerprint, waits: true, trouble: { reason: "refused", text: "nginx did not take it.", person: true } },
    { place: "mail", program: "postfix", certificate: later.fingerprint, waits: true, trouble: { reason: "silent", text: "No answer.", person: false } }] });
  await fresh();
  assert.deepEqual(strip(), [
    ["bad", "shop lacks its new certificate nginx did not take it.", ...theirs],
    ["soon", "The new shop.test is to be installed Rootwell got it. Your servers use the one before until you install it.", ...theirs]]);

  // A certificate's own sheet says what Rootwell does with it, and offers the rest.
  const offers = async (r, more) => {
    api.records = [r];
    self(more);
    await fresh();
    await go(r);
    const out = $("sheet-self").hidden ? null : [$("sheet-self-text").hidden ? "" : $("sheet-self-text").textContent, ...$("sheet-self-links").children.map((a) => [a.textContent, a.href])];
    $("sheet-close").listeners.click();
    return out;
  };
  const plain = "#" + fine.fingerprint.replace(/:/g, "").toLowerCase(), put = "#put-" + plain.slice(1);
  const kept = { ...fine, has_private_key: true, key_status: "matched" };
  const could = "Rootwell can get the next one from Let's Encrypt before this one ends.";
  assert.deepEqual(await offers(fine), [could, ["Renew it by itself", "/renewals" + plain]]);
  assert.deepEqual(await offers(kept), [could, ["Renew it by itself", "/renewals" + plain], ["Put it on this server", "/renewals" + put]]);
  assert.deepEqual(await offers({ ...kept, key_status: "mismatch" }), [could, ["Renew it by itself", "/renewals" + plain]]);
  assert.equal(await offers({ ...fine, authority: true }), null);
  assert.equal(await offers({ ...fine, ip_addresses: ["192.0.2.1"] }), null, "a certificate for an address is not renewed");
  const next = await offers(kept, { renewals: [renews(fine, { at: iso(Date.now() + 40 * 86400000) })], deliveries: [{ place: "shop", certificate: fine.fingerprint }] });
  assert.match(next[0], /^Rootwell renews it by itself, about .+\d{4}\. It goes to shop on this server\.$/);
  assert.deepEqual(next.slice(1), [["Renewals", "/renewals"]]);
  assert.equal((await offers(fine, { renewals: [renews(fine, stuck)] }))[0], stuck.trouble.text);
  assert.equal((await offers(fine, { held: true, renewals: [renews(fine, stuck)] }))[0], "Rootwell renews it once you let renewals go on.");
  assert.equal((await offers(fine, { renewals: [renews(fine, { works: true, at: iso(Date.now()) })] }))[0], "Rootwell is at work on it now.");
  for (const at of [{ works: true }, { step: "showing" }]) assert.equal((await offers(fine, { renewals: [renews(fine, { ...stuck, ...at })] }))[0], "Rootwell is at work on it now.");
  assert.deepEqual((await offers(kept, { deliveries: [{ place: "mail", certificate: near.fingerprint }] })).slice(0, 2), [could, ["Renew it by itself", "/renewals" + plain]], "another one's place is not its own");
  assert.equal(await offers({ ...kept, replaced_by: near.fingerprint }), null, "one that was replaced is left alone");
  self({});
  location_.hash = "";

  // Above the counts, named by its heading; it rises in as it arrives, unless
  // motion is reduced (scripts/test-motion.mjs holds the motion rules).
  assert.match(html, /<section class="card attention arrive" id="attention" aria-labelledby="attention-title" hidden>\s*<div class="card-head"><h3 id="attention-title">Needs your attention<\/h3>/);
  assert.ok(html.indexOf('id="attention"') < html.indexOf('id="all-clear"') && html.indexOf('id="all-clear"') < html.indexOf('id="stats"'));
  assert.match(html, /<div class="all-clear arrive" id="all-clear" hidden>/);
  const css = read("rootwell.css");
  assert.match(css, /\n\.arrive, \.result-enter \{ animation: enter /);
  assert.match(css, /@media \(prefers-reduced-motion: reduce\) \{\s*\*, \*::before, \*::after \{ transition: none !important; animation: none !important; \}/);
}

console.log("Certificates lists, filters, edits, downloads, deletes and adds certificates through the inventory API, and says what needs attention.");
