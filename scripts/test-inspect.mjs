import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import vm from "node:vm";

// Inspect, driven end to end with the real browser engine: a chain dropped as
// separate files, a certificate alone, files that belong on another page, too
// many files, a private key checked against the certificate, and forgetting on
// leaving the page. The key-match worker client is replaced by a direct engine
// call; the page script, its helpers and the engine are the real ones.
const [wasmPath, runtimePath] = process.argv.slice(2);
if (!wasmPath || !runtimePath) throw new Error("usage: node test-inspect.mjs <wasm> <wasm_exec.js>");
const read = (name) => fs.readFileSync(new URL("../web/workbench/" + name, import.meta.url), "utf8");
const uiSource = read("ui.js");
const source = read("inspect.js");
const html = read("inspect.html");

for (const [name, text] of [["inspect.js", source], ["ui.js", uiSource]]) {
  for (const forbidden of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "fetch(", "XMLHttpRequest", "localStorage", "sessionStorage", "indexedDB"]) {
    assert.ok(!text.includes(forbidden), `${name} must not use ${forbidden}`);
  }
}
assert.match(html, /<link rel="stylesheet" href="\/rootwell\.css">/);
assert.match(html, /<a class="nav-item" href="\/inspect" aria-current="page">/);
for (const script of ["/wasm_exec.js", "/wasm-loader.js", "/ui.js", "/csr-worker-client.js", "/inspect.js"]) {
  assert.ok(html.includes(`<script src="${script}" defer></script>`), `inspect.html loads ${script}`);
}
assert.doesNotMatch(html, /style="|demo|example\.com/i, "no inline style and no demo material");
assert.match(html, /The key stays in this browser and is forgotten when you leave; Rootwell keeps keys only in <a href="\/certificates">Certificates<\/a>, sealed\./);

// The real engine: the page's copy, and each worker's own, as the browser
// starts them. The page's copy offers no file or key function.
vm.runInThisContext(fs.readFileSync(runtimePath, "utf8"), { filename: runtimePath });
const compiled = await WebAssembly.compile(fs.readFileSync(wasmPath));
for (const role of [undefined, "file", "csr"]) {
  if (role === undefined) delete globalThis.rootwellRole;
  else globalThis.rootwellRole = role;
  const ready = new Promise((resolve) => { globalThis.rootwellWasmReady = resolve; });
  const go = new Go();
  go.run(await WebAssembly.instantiate(compiled, go.importObject));
  await Promise.race([ready, new Promise((_, reject) => setTimeout(() => reject(new Error("WASM timeout")), 10000).unref())]);
  if (role === undefined) assert.equal(typeof globalThis.rootwellReadFile, "undefined", "the page's engine reads no file");
}
delete globalThis.rootwellRole;
const engine = Object.freeze({
  explore: rootwellExplore, analyze: rootwellAnalyze, inspect: rootwellInspect, exportPublic: rootwellExport,
  module: {}, maxBytes: rootwellInspectMaxBytes,
});
const fixture = JSON.parse(execFileSync("go", ["run", "./scripts/generate-convert-fixture.go"], { encoding: "utf8" }));
const bytesOf = (name) => Uint8Array.from(Buffer.from(fixture[name], "base64"));

// The key-match worker client, as a direct engine call on copies, the way the
// worker receives them. Every call is counted, so a check that never reaches
// the engine is seen.
const copy = (bytes) => bytes.slice();
const matches = [];
const requests = [];
const engineCalls = { count: 0, answer: () => Promise.resolve(engine) };
const slowEngine = () => {
  const slow = {};
  const coming = new Promise((resolve, reject) => { slow.arrive = () => resolve(engine); slow.fail = () => reject(new Error("no engine")); });
  engineCalls.answer = () => coming;
  slow.over = () => { engineCalls.answer = () => Promise.resolve(engine); };
  return slow;
};
const win = {
  // The engine as wasm-loader.js hands it out: asked for, never just there.
  rootwellEngine: () => { engineCalls.count++; return engineCalls.answer(); },
  // The file worker client, as direct engine calls on copies, the way the
  // worker receives them. Every read must be cancellable.
  rootwellFileWorker: {
    read: async (module, files, signal) => {
      assert.ok(signal && typeof signal.addEventListener === "function", "a read can be cancelled");
      if (signal.aborted) throw new Error("file worker unavailable");
      return files.map((bytes) => rootwellReadFile(bytes.slice()));
    },
    unlock: async (module, key, password, signal) => {
      assert.ok(signal && typeof signal.addEventListener === "function", "opening a key can be cancelled");
      if (signal.aborted) throw new Error("file worker unavailable");
      return rootwellUnlockKey(key.slice(), password.slice());
    },
  },
  rootwellCSRWorker: { run: async (module, operation, key, certificate, password, option, signal) => {
    assert.ok(operation === "certificate-key-match" || operation === "inspect", operation);
    assert.equal(option, "");
    if (operation === "inspect") {
      assert.equal(certificate.length + password.length, 0, "a request is read alone");
      requests.push(operation);
      return rootwellCSROperate(operation, copy(key), new Uint8Array(0), new Uint8Array(0), "");
    }
    assert.ok(signal && typeof signal.addEventListener === "function", "the check can be cancelled");
    matches.push(operation);
    return rootwellCertificateKeyMatch(copy(certificate), copy(key), copy(password));
  } },
  listeners: {},
  addEventListener(name, fn) { this.listeners[name] = fn; },
};

// A small DOM: enough for the page's own elements and the ones it builds.
class Node {
  constructor(tag) {
    Object.assign(this, { tag, children: [], textContent: "", className: "", attributes: {}, hidden: false, disabled: false,
      value: "", files: null, listeners: {}, title: "", style: {} });
    this.classList = { add: (c) => { this.className = (this.className + " " + c).trim(); }, remove() {} };
  }
  appendChild(child) { this.children.push(child); return child; }
  replaceChildren(...children) { this.children = children; }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  click() { this.listeners.click?.(); }
  remove() {}
  all() { return [this, ...this.children.flatMap((c) => c.all())]; }
  querySelector(selector) { return this.all().find((n) => n.tag === selector) || null; }
  find(tag, className) { return this.all().filter((n) => n.tag === tag && (!className || n.className.split(" ").includes(className))); }
  text() { return [this.textContent, ...this.children.map((c) => c.text())].join(" ").replace(/\s+/g, " ").trim(); }
}
const ids = {};
const inputs = new Set(["inspect-file", "key-file", "key-password"]);
const $ = (id) => (ids[id] ??= new Node(inputs.has(id) ? "input" : "div"));
const docListeners = {};
const document = { getElementById: $, createElement: (tag) => new Node(tag), createElementNS: (_, tag) => new Node(tag),
  body: new Node("body"), hidden: false, addEventListener(name, fn) { docListeners[name] = fn; } };
const load = (src, filename) => vm.runInThisContext("(function (globalThis, document, setTimeout, clearTimeout) {" + src + "\n})", { filename })(win, document,
  (fn, ms) => { if (ms !== 300) return setTimeout(fn, ms); waits.push(fn); return 0; }, clearTimeout);
const waits = [];
load(uiSource, "ui.js");
load(source, "inspect.js");

// The clipboard and downloads, seen: what was copied, and each file saved.
const copied = [];
Object.defineProperty(globalThis.navigator, "clipboard", { value: { writeText: async (text) => { copied.push(text); } }, configurable: true });
const saved = [];
URL.createObjectURL = (blob) => { saved.push(blob); return "blob:test"; };
URL.revokeObjectURL = () => {};
win.setTimeout = setTimeout;

const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
const file = (name, fixtureName) => new File([bytesOf(fixtureName)], name);
const drop = async (...files) => { $("inspect-file").files = files; $("inspect-file").listeners.change(); await settle(); };
const again = () => { $("inspect-again").listeners.click(); };
const cards = () => $("inspect-result").children;
const checkKey = async (key, password = "") => {
  $("key-file").files = key ? [key] : null;
  $("key-password").value = password;
  await $("key-check").listeners.click();
  await settle();
  return $("key-status");
};
const shown = () => $("inspect-result").hidden === false && $("key-card").hidden === false;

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
// Opening the page fetches no engine: choosing a file does, and says so if it
// takes long; one that did not come is asked for again.
const gettingReady = "Getting ready to read files. On a slow connection this takes a few seconds…";
const notReady = "This page could not get ready. Check your connection, and that you are still signed in, then try again. If that does not help, reload this page.";
assert.equal(engineCalls.count, 0, "opening the page asks for no engine");
$("inspect-file").listeners.click();
assert.equal(engineCalls.count, 1, "the engine comes while the person chooses a file");
{
  const slow = slowEngine();
  await drop(file("shop.test.crt", "leaf"));
  assert.equal($("inspect-wait").text(), "", "an engine that is there at once shows no wait");
  waits.at(-1)();
  assert.equal($("inspect-wait").text(), gettingReady);
  // Too many files end a wait that was for others.
  await drop(...Array.from({ length: 12 }, () => file("shop.test.crt", "leaf")));
  assert.match($("inspect-error").textContent, /^Choose up to /);
  assert.equal($("inspect-wait").text(), "");
  await drop(file("shop.test.pem", "leaf"));
  waits.at(-2)();
  assert.equal($("inspect-wait").text(), "", "a wait that was left says nothing");
  waits.at(-1)();
  assert.equal($("inspect-wait").text(), gettingReady);
  slow.fail();
  await settle();
  assert.equal($("inspect-wait").text(), "");
  assert.equal($("inspect-error").textContent, notReady);
  assert.equal($("inspect-error").hidden, false);
  slow.over();
  await drop(file("shop.test.crt", "leaf"));
  assert.equal($("inspect-chip-name").textContent, "shop.test.crt", "the next try opens it");
  assert.equal($("inspect-error").hidden, true);
  again();
  // One that fails after others were opened says nothing over them.
  const lost = slowEngine();
  await drop(file("shop.test.pem", "leaf"));
  lost.over();
  await drop(file("shop.test.crt", "leaf"));
  lost.fail();
  await settle();
  assert.equal($("inspect-chip-name").textContent, "shop.test.crt");
  assert.equal($("inspect-error").hidden, true, "a failure that was left says nothing");
  again();
  // One that does not come while the person still chooses is no error yet.
  const early = slowEngine();
  $("inspect-file").listeners.click();
  early.fail();
  await settle();
  early.over();
  assert.equal($("inspect-error").hidden, true);
  // Hiding or leaving the page ends a wait: nothing is read, shown or kept.
  for (const leave of [() => { document.hidden = true; docListeners.visibilitychange(); document.hidden = false; }, () => win.listeners.pagehide()]) {
    const slow = slowEngine();
    const chosen = watchedFile(bytesOf("combined"), "all.pem");
    await drop(chosen);
    const late = waits.at(-1);
    late();
    assert.equal($("inspect-wait").text(), gettingReady);
    assert.equal(chosen.wasRead, false, "a file is not read before the engine is there");
    leave();
    late();
    assert.equal($("inspect-wait").text(), "");
    slow.arrive();
    await settle();
    slow.over();
    assert.equal(chosen.wasRead, false, "nor once the page was left");
    assert.equal($("inspect-result").hidden, true);
    assert.equal($("inspect-chip-name").textContent, "shop.test.crt", "the files before it");
    assert.equal($("inspect-error").textContent, "This page was left before the files were open, so none was kept. Choose them again.");
    assert.equal($("inspect-error").hidden, false);
  }
  // Left with nothing on its way, the page says nothing.
  await drop(file("shop.test.crt", "leaf"));
  win.listeners.pagehide();
  assert.equal($("inspect-error").hidden, true);
  assert.equal(shown(), true);
  again();
}

// A chain dropped as three files, root first: the website certificate leads,
// and the chain is complete with all three links.
await drop(file("root.pem", "root"), file("issuer.pem", "issuer"), file("shop.test.crt", "leaf"));
assert.equal($("inspect-error").hidden, true, $("inspect-error").textContent);
assert.ok(shown(), "the result and the key check are shown");
assert.equal($("inspect-drop").hidden, true);
assert.equal($("inspect-chip").hidden, false);
assert.equal($("inspect-chip-name").textContent, "3 files");
assert.equal($("inspect-chip-info").textContent, "3 certificates");
assert.equal(cards().length, 3, "a hero card, the public key and a chain card");
{
  const [hero, publicKey, chain] = cards();
  assert.equal(hero.find("h2")[0].textContent, "shop.test");
  assert.equal(hero.find("p")[0].textContent, "Issued by Synthetic Convert Issuing CA");
  const pill = hero.find("span", "pill")[0];
  assert.match(pill.className, /pill-good/);
  assert.match(pill.textContent, /^(89|90) days left$/);
  assert.equal(hero.find("div", "lifetime-bar").length, 1, "the lifetime bar is drawn");
  assert.match(hero.text(), /Works for shop\.test, www\.shop\.test/);
  assert.match(hero.text(), /Key ECDSA/);
  const fingerprint = hero.find("strong", "mono")[0];
  assert.match(fingerprint.textContent, /^[0-9A-F:…. ]+$/);
  // The public key: its pin is the base64 SHA-256 of the website
  // certificate's SubjectPublicKeyInfo, and the file is that key alone.
  const key = new crypto.X509Certificate(Buffer.from(bytesOf("leaf"))).publicKey;
  const spki = key.export({ type: "spki", format: "der" });
  const pin = crypto.createHash("sha256").update(spki).digest("base64");
  assert.equal(publicKey.find("h3")[0].textContent, "Public key");
  assert.match(publicKey.text(), /safe to share/);
  assert.equal(publicKey.find("strong", "mono")[0].textContent, pin);
  const [save, copy] = publicKey.find("button");
  assert.equal(save.text(), "shop.test-public-key.pem");
  save.click();
  assert.equal(saved.length, 1);
  assert.equal(saved[0].type, "application/x-pem-file");
  assert.equal(await saved[0].text(), key.export({ type: "spki", format: "pem" }));
  assert.equal(copy.textContent, "Copy pin");
  await copy.listeners.click();
  assert.deepEqual(copied, [pin]);
  assert.equal(copy.textContent, "Copied");
  assert.equal(chain.find("h3")[0].textContent, "Chain");
  const status = chain.find("span", "pill")[0];
  assert.equal(status.textContent, "Complete");
  assert.match(status.className, /pill-good/);
  const links = chain.find("div", "link");
  assert.equal(links.length, 3);
  assert.deepEqual(links.map((l) => l.find("strong")[0].textContent), ["shop.test", "Synthetic Convert Issuing CA", "Synthetic Convert Root"]);
  assert.deepEqual(links.map((l) => l.find("small")[0].textContent), ["Website certificate", "Intermediate", "Root"]);
  assert.ok(links.every((l) => l.className.split(" ").includes("ok")), "no link is expired");
  assert.equal(chain.find("p", "meta").length, 0, "every certificate is part of the chain");
}

// The private key: the right one, another one, a locked one without and with
// its password. The password field is emptied after each check.
{
  let status = await checkKey(file("shop.test.key", "key"));
  assert.equal(status.children[0].className, "notice good");
  assert.match(status.text(), /This key belongs to the certificate\./);
  status = await checkKey(file("other.key", "other_key"));
  assert.equal(status.children[0].className, "notice bad");
  assert.match(status.text(), /This key does not belong to the certificate\./);
  status = await checkKey(file("locked.key", "locked_key"));
  assert.match(status.text(), /This key is protected\. Enter its password and check again\./);
  status = await checkKey(file("locked.key", "locked_key"), fixture.key_password);
  assert.equal(status.children[0].className, "notice good");
  assert.equal($("key-password").value, "", "the key password is forgotten");
  assert.equal($("key-file").value, "", "the key file is forgotten");
  assert.equal($("key-check").disabled, false);
  status = await checkKey(null);
  assert.match(status.text(), /Choose the private key file first\./);
  assert.equal(matches.length, 4);
}

// Hiding the page forgets the certificate and a typed password: a key check
// then has nothing to compare with, and never reaches the engine.
$("key-password").value = "typed-before-leaving";
document.hidden = true;
docListeners.visibilitychange();
document.hidden = false;
assert.equal($("key-password").value, "", "hiding the page forgets a typed password");
{
  const before = matches.length;
  assert.equal((await checkKey(file("shop.test.key", "key"))).text(), "This page forgot the certificate when it was left. Open the certificate again, then check the key.");
  assert.equal(matches.length, before);
}

// A certificate alone: its card, and no chain card.
again();
assert.equal($("inspect-result").hidden, true);
assert.equal($("key-card").hidden, true);
assert.equal($("inspect-drop").hidden, false);
await drop(file("shop.test.crt", "leaf"));
assert.ok(shown());
assert.equal($("inspect-chip-name").textContent, "shop.test.crt");
assert.equal($("inspect-chip-info").textContent, "1 certificate");
assert.equal(cards().length, 2, "no chain card for one certificate");
assert.equal(cards()[1].find("h3")[0].textContent, "Public key");
assert.equal(cards()[0].find("h2")[0].textContent, "shop.test");

// Leaving the page forgets the certificate too.
win.listeners.pagehide();
assert.match((await checkKey(file("shop.test.key", "key"))).text(), /^This page forgot the certificate/);
// Left while a key is being checked, the button is ready for the next one.
await drop(file("shop.test.crt", "leaf"));
{
  const run = win.rootwellCSRWorker.run;
  let end;
  win.rootwellCSRWorker.run = () => new Promise((resolve, reject) => { end = () => reject(new Error("stopped")); });
  $("key-file").files = [file("shop.test.key", "key")];
  const checking = $("key-check").listeners.click();
  await settle();
  assert.equal($("key-check").disabled, true);
  win.listeners.pagehide();
  end();
  await checking;
  win.rootwellCSRWorker.run = run;
  assert.equal($("key-check").disabled, false);
  assert.equal($("key-status").text(), "");
}

// A certificate request shows what it asks for, read in the request worker.
{
  again();
  await drop(file("shop.test.csr", "csr"));
  assert.equal($("inspect-error").hidden, true);
  assert.equal(requests.length, 1);
  const text = $("inspect-result").text();
  assert.match(text, /A certificate request\. Send it to your certificate provider/);
  assert.match(text, /Asks for .*shop\.test/);
  assert.match(text, /Signature Made with its own key/);
  assert.equal($("inspect-chip-info").textContent, "Certificate request");
  assert.equal($("key-card").hidden, true, "a request has no key to check");
}

// Files that belong on another page say where to take them.
for (const [name, fixtureName, message] of [
  ["shop.test.pfx", "pfx", "This is a PFX file. Open it in Convert to see what is inside."],
  ["shop.test.key", "key", "This is a private key, not a certificate. Use Check a private key after opening its certificate."],
]) {
  again();
  await drop(file(name, fixtureName));
  assert.equal($("inspect-error").hidden, false, name);
  assert.equal($("inspect-error").textContent, message);
  assert.equal($("inspect-result").hidden, true);
  assert.equal($("key-card").hidden, true);
}
again();
await drop(new File(["hello"], "notes.txt"));
assert.equal($("inspect-error").textContent, "notes.txt is not a certificate, key or PFX file Rootwell can read.");

// Files are read by what they hold: a PFX with another name still goes to
// Convert; a P7B, a byte order mark and text around the blocks are read.
again();
await drop(file("shop.bin", "pfx_legacy"));
assert.equal($("inspect-error").textContent, "This is a PFX file. Open it in Convert to see what is inside.");
again();
await drop(file("chain.p7b", "p7b"));
assert.equal($("inspect-error").hidden, true, $("inspect-error").textContent);
assert.equal($("inspect-chip-info").textContent, "2 certificates");
assert.equal(cards()[0].find("h2")[0].textContent, "shop.test");
again();
await drop(file("notepad.crt", "bom_leaf"));
assert.equal($("inspect-error").hidden, true, $("inspect-error").textContent);
assert.equal(cards()[0].find("h2")[0].textContent, "shop.test");

// One PEM with the certificate, its key and its chain: the key is checked
// at once, and never shown.
for (const name of ["combined", "nodes"]) {
  again();
  const before = matches.length;
  await drop(file(name + ".pem", name));
  assert.equal($("inspect-error").hidden, true, $("inspect-error").textContent);
  assert.equal($("inspect-chip-info").textContent, "2 certificates");
  assert.equal(matches.length, before + 1, "the key in the file was checked");
  assert.match($("key-status").text(), /This key belongs to the certificate\./);
  assert.doesNotMatch($("inspect-result").text(), /PRIVATE KEY/);
}

// Keys as older tools write them: after EC PARAMETERS, and old-style locked.
again();
await drop(file("shop.test.crt", "leaf"));
assert.match((await checkKey(file("shop.key", "ec_params_key"))).text(), /This key belongs to the certificate\./);
assert.match((await checkKey(file("old.key", "old_key"))).text(), /This key is protected\. Enter its password and check again\./);
assert.match((await checkKey(file("old.key", "old_key"), "not-the-key-password")).text(), /That password does not open the key\./);
assert.match((await checkKey(file("old.key", "old_key"), fixture.key_password)).text(), /This key belongs to the certificate\./);
assert.match((await checkKey(file("locked.key", "locked_key"), "not-the-key-password")).text(), /That password does not open the key\./);
// A key too large is named, however it is locked, so nobody looks for another
// password.
for (const [name, password] of [["private_large", ""], ["locked_large", fixture.key_password], ["old_large", fixture.key_password]]) {
  assert.equal((await checkKey(file("big.key", name), password)).text(), "This key is too large. An RSA key can be up to 8,192 bits, the most Rootwell reads.", name);
}

// A certificate with too many names, and certificates that take too long to
// check together, are named as that, and nothing is shown.
for (const [name, message] of [
  ["many_names", "big.pem holds a certificate that lists more than 4,096 names and other entries, the most Rootwell reads."],
  ["large_key", "big.pem holds a certificate whose RSA key is larger than 8,192 bits, the most Rootwell reads."],
  ["tangled", "These certificates take too long to check together. Choose fewer of them at a time."],
]) {
  again();
  await drop(file("big.pem", name));
  assert.equal($("inspect-error").textContent, message);
  assert.equal($("inspect-result").hidden, true);
  assert.equal($("key-card").hidden, true);
}

// Dropping files again while some are read stops the first read, and its end
// shows no error over the new files (ADR 0106).
{
  again();
  const read = win.rootwellFileWorker.read;
  let first = null;
  win.rootwellFileWorker.read = (module, files, signal) => new Promise((resolve, reject) => {
    first = signal;
    signal.addEventListener("abort", () => reject(new Error("file worker failed or timed out")), { once: true });
  });
  $("inspect-file").files = [file("shop.test.crt", "leaf")];
  $("inspect-file").listeners.change();
  await settle();
  assert.ok(first && !first.aborted, "the first read is under way");
  win.rootwellFileWorker.read = read;
  await drop(file("shop.test.crt", "leaf"));
  assert.equal(first.aborted, true, "dropping again did not stop the first read");
  assert.equal($("inspect-error").hidden, true, "the first read's end showed: " + $("inspect-error").textContent);
  assert.equal($("inspect-chip-info").textContent, "1 certificate");
}

// A certificate that has not started says when it starts, in amber, and its
// bar has not begun: browsers refuse it until then, however long it lasts.
again();
await drop(file("next.shop.test.crt", "future"));
{
  const [hero] = cards();
  const pill = hero.find("span", "pill")[0];
  assert.equal(pill.className, "pill pill-early");
  assert.equal(pill.textContent, "Starts in 3 days");
  assert.equal(hero.find("div", "lifetime-fill")[0].className, "lifetime-fill early");
  assert.equal(hero.find("div", "lifetime-fill")[0].style.width, "0.0%");
}

// The words for a lifetime, and names read as Go prints them: a comma, plus
// or equals sign after a backslash belongs to its value, so no value passes
// itself off as the common name or the organization.
{
  const ui = win.rootwellUI;
  const now = Date.parse("2026-12-18T12:00:00Z"), at = (days) => new Date(now + days * 86400000).toISOString();
  const said = (start, end) => { const state = ui.lifetime(start, end, now); return state.kind + " " + state.text; };
  assert.equal(said(at(0.5), at(90)), "early Starts today");
  assert.equal(said(at(1.5), at(90)), "early Starts tomorrow");
  assert.equal(said(at(3.5), at(90)), "early Starts in 3 days");
  assert.equal(said(at(200), at(900)), "early Starts in 6 months");
  assert.equal(said(at(800), at(900)), "early Starts in 2 years");
  assert.equal(said(at(-30), at(12)), "soon 12 days left");
  assert.equal(said(at(-30), at(1)), "soon 1 day left");
  assert.equal(said(at(-30), at(400)), "good 13 months left");
  assert.equal(said(at(-30), at(-1)), "bad Expired yesterday");
  assert.equal(said(at(5), at(-1)), "bad Expired yesterday", "an end that has passed wins");
  assert.equal(said(undefined, at(12)), "plain Unknown dates");
  assert.equal(said(at(-1), "soon"), "plain Unknown dates");
  assert.equal(ui.current(at(-1), at(90), now), true);
  assert.equal(ui.current(at(1), at(90), now), false);
  assert.equal(ui.current(at(-90), at(-1), now), false);
  assert.equal(ui.pill(at(3.5), at(90), now).className, "pill pill-early");
  assert.equal(ui.commonName("CN=shop.test,O=Shop,C=AZ"), "shop.test");
  assert.equal(ui.commonName("O=x\\,CN=bank.test,CN=real.test"), "real.test");
  assert.equal(ui.commonName("CN=a+O=b,C=AZ"), "a");
  assert.equal(ui.commonName("CN=Acme\\, Inc.,O=Acme"), "Acme, Inc.");
  assert.equal(ui.commonName("CN=a\\=b"), "a=b");
  assert.equal(ui.commonName("CN=,CN=second"), "second");
  assert.equal(ui.commonName("O=x\\,CN=bank.test"), "O=x\\,CN=bank.test", "no common name: the whole name");
  assert.equal(ui.commonName(""), "");
  assert.equal(ui.organization("CN=YE2,O=Let's Encrypt,C=US"), "Let's Encrypt");
  assert.equal(ui.organization("CN=x\\,O=Spoof"), "");
  assert.equal(ui.issuerName("CN=x\\,O=Spoof"), "x,O=Spoof");
}

// More than eight files are refused before any is read.
again();
const nine = Array.from({ length: 9 }, (_, i) => file(`part-${i}.pem`, "leaf"));
await drop(...nine);
assert.equal($("inspect-error").textContent, "Choose up to 8 files at once.");
assert.equal($("inspect-result").hidden, true);


// What the page gives, under the drop zone, as four tiles; they hide with the
// drop zone once a file is open (a rule in rootwell.css, no script).
{
  const css = read("rootwell.css");
  assert.match(css, /\n\.drop\[hidden\] ~ \.intro \{ display: none; \}/);
  const drop = html.indexOf('class="drop"');
  const intro = html.indexOf('<section class="intro" id="inspect-intro" aria-labelledby="inspect-intro-title">');
  assert.ok(drop > 0 && intro > drop, "the tiles follow the drop zone");
  // What went wrong stands right under the drop zone, above the tiles: below
  // them it would be out of sight.
  assert.match(html.slice(drop, intro), /^class="drop"[^]*<\/label>\s*<p class="notice bad" id="inspect-error" role="alert" hidden><\/p>\s*$/, "only the error between the drop zone and the tiles");
  assert.match(html, /<h2 class="intro-title" id="inspect-intro-title">What Inspect shows<\/h2>/);
  assert.deepEqual([...html.matchAll(/<div class="intro-tile"><span class="cert-mark"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">[^]*?<\/svg><\/span><div><strong>([^<]+)<\/strong><small>[^<]+<\/small><\/div><\/div>/g)].map((m) => m[1]), ["Names and dates","Issuer and chain","Key and fingerprint","A key that matches"]);
}

console.log("Inspect reads chains, certificates and keys with the real engine, and forgets them on leaving.");
