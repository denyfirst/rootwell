import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createPrivateKey } from "node:crypto";
import fs from "node:fs";
import vm from "node:vm";
import zlib from "node:zlib";

// Convert, driven end to end with the real browser engine: a PFX, a
// certificate with its key, a certificate alone, and keys alone, each turned
// into every format the page offers. The worker clients are replaced by direct
// engine calls; the page script, its helpers and the engine are the real ones.
const [wasmPath, runtimePath] = process.argv.slice(2);
if (!wasmPath || !runtimePath) throw new Error("usage: node test-convert.mjs <wasm> <wasm_exec.js>");
const read = (name) => fs.readFileSync(new URL("../web/workbench/" + name, import.meta.url), "utf8");
const uiSource = read("ui.js");
const source = read("convert.js");
const html = read("convert.html");

for (const [name, text] of [["convert.js", source], ["ui.js", uiSource]]) {
  for (const forbidden of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "fetch(", "XMLHttpRequest", "localStorage", "sessionStorage", "indexedDB"]) {
    assert.ok(!text.includes(forbidden), `${name} must not use ${forbidden}`);
  }
}
assert.match(html, /<link rel="stylesheet" href="\/rootwell\.css">/);
assert.match(html, /<a class="nav-item" href="\/convert" aria-current="page">/);
for (const script of ["/wasm_exec.js", "/wasm-loader.js", "/ui.js", "/private-worker-client.js", "/pfx-worker-client.js", "/csr-worker-client.js", "/convert.js"]) {
  assert.ok(html.includes(`<script src="${script}" defer></script>`), `convert.html loads ${script}`);
}
assert.doesNotMatch(html, /style="|demo|example\.com/i, "no inline style and no demo material");
// Where keys stay: in this browser here; only Certificates keeps one, sealed.
assert.match(html, /Files, keys and passwords stay in this browser; Rootwell keeps nothing from this page\. Keys you want kept go in <a href="\/certificates">Certificates<\/a>, sealed\./);

// The real engine: the page's copy, and each worker's own, as the browser
// starts them. The page's copy offers no file or key function.
vm.runInThisContext(fs.readFileSync(runtimePath, "utf8"), { filename: runtimePath });
const compiled = await WebAssembly.compile(fs.readFileSync(wasmPath));
for (const role of [undefined, "file", "private-key", "pfx", "csr"]) {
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
const text = (bytes) => new TextDecoder().decode(bytes);
const certificates = (bytes) => JSON.parse(engine.explore(bytes)).result.certificates;

// The worker clients, as direct engine calls on copies, the way the workers
// receive them.
const copy = (bytes) => bytes.slice();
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
  rootwellPFXWorker: { run: async (module, operation, inputs, password, second, option) => operation === "inspect" ?
    rootwellPFXInspect(copy(inputs[0]), copy(password)) :
    rootwellPFXOutput(operation, copy(inputs[0]), copy(inputs[1]), copy(inputs[2]), copy(password), copy(second), option) },
  rootwellPrivateWorker: { run: async (module, operation, input, current, fingerprint, format, output) => operation === "inspect" ?
    rootwellPrivateInspect(copy(input), copy(current)) :
    rootwellPrivateExport(copy(input), fingerprint, copy(current), format, copy(output)) },
  rootwellCSRWorker: { run: async (module, operation, input, certificate, password) => {
    assert.equal(operation, "certificate-key-match");
    return rootwellCertificateKeyMatch(copy(certificate), copy(input), copy(password));
  } },
  listeners: {},
  addEventListener(name, fn) { this.listeners[name] = fn; },
};

// A small DOM: enough for the page's own elements and the ones it builds.
class Node {
  constructor(tag) {
    Object.assign(this, { tag, children: [], textContent: "", className: "", attributes: {}, hidden: false, disabled: false,
      value: "", type: "", checked: false, name: "", placeholder: "", files: null, listeners: {}, download: "", href: "" });
    this.classList = { add: (c) => { this.className = (this.className + " " + c).trim(); }, remove() {} };
  }
  appendChild(child) { this.children.push(child); return child; }
  replaceChildren(...children) { this.children = children; }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  focus() {}
  remove() {}
  click() {
    if (this.tag === "a" && this.download) downloads.push({ name: this.download, blob: lastBlob });
    else this.listeners.click?.();
  }
  all() { return [this, ...this.children.flatMap((c) => c.all())]; }
  querySelector(selector) {
    if (selector === "input:checked") return this.all().find((n) => n.tag === "input" && n.checked) || null;
    return this.all().find((n) => n.tag === selector) || null;
  }
  text() { return [this.textContent, ...this.children.map((c) => c.text())].join(" ").replace(/\s+/g, " ").trim(); }
}
const ids = {};
const $ = (id) => (ids[id] ??= new Node(id.endsWith("-file") || id === "convert-password" || id === "convert-secret" ? "input" : "div"));
const document = { getElementById: $, createElement: (tag) => new Node(tag), createElementNS: (_, tag) => new Node(tag), body: new Node("body") };
const downloads = [];
let lastBlob = null;
const URL_ = { createObjectURL(blob) { lastBlob = blob; return "blob:test"; }, revokeObjectURL() {} };
const timers = [];
const fakeSetTimeout = (fn, ms) => { timers.push({ fn, ms, cleared: false }); return timers.length; };
const fakeClearTimeout = (id) => { if (timers[id - 1]) timers[id - 1].cleared = true; };
const clipboard = [];
const navigator_ = { clipboard: { writeText: async (value) => { clipboard.push(value); } } };
const load = (src, filename) => vm.runInThisContext("(function (globalThis, document, setTimeout, clearTimeout, navigator, URL) {" + src + "\n})", { filename })(
  win, document, fakeSetTimeout, fakeClearTimeout, navigator_, URL_);
load(uiSource, "ui.js");
load(source, "convert.js");

const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
const file = (name, fixtureName) => new File([bytesOf(fixtureName)], name);
const drop = async (...files) => { $("convert-file").files = files; $("convert-file").listeners.change(); await settle(); };
const again = () => { $("convert-again").listeners.click(); };
const choices = () => $("convert-choices").children.map((label) => label.children[0].value);
const pick = (id) => {
  for (const label of $("convert-choices").children) label.children[0].checked = label.children[0].value === id;
  $("convert-choices").children.find((label) => label.children[0].value === id).children[0].listeners.change();
};
const unlock = async (password) => { $("convert-password").value = password; await $("convert-unlock").listeners.submit({ preventDefault() {} }); await settle(); };
const save = async () => {
  const before = downloads.length;
  await $("convert-download").listeners.click();
  await settle();
  if (downloads.length === before) return { status: $("convert-status").text() };
  const got = downloads[downloads.length - 1];
  return { name: got.name, type: got.blob.type, bytes: new Uint8Array(await got.blob.arrayBuffer()), status: $("convert-status").text() };
};
function unzip(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const end = bytes.byteLength - 22;
  assert.equal(view.getUint32(end, true), 0x06054b50, "end of central directory");
  const count = view.getUint16(end + 10, true);
  let at = view.getUint32(end + 16, true);
  const files = {};
  for (let i = 0; i < count; i++) {
    assert.equal(view.getUint32(at, true), 0x02014b50, "central directory entry");
    const crc = view.getUint32(at + 16, true), size = view.getUint32(at + 24, true), nameLength = view.getUint16(at + 28, true);
    const offset = view.getUint32(at + 42, true);
    const name = text(bytes.subarray(at + 46, at + 46 + nameLength));
    assert.equal(view.getUint32(offset, true), 0x04034b50, "local header");
    const start = offset + 30 + view.getUint16(offset + 26, true) + view.getUint16(offset + 28, true);
    const body = bytes.slice(start, start + size);
    assert.equal(zlib.crc32(body), crc, name + " CRC");
    files[name] = body;
    at += 46 + nameLength;
  }
  return files;
}

// Opening the page fetches no engine. Choosing or dragging a file does, and
// says so if it takes long; one that did not come is asked for again.
const gettingReady = "Getting ready to read files. On a slow connection this takes a few seconds…";
const notReady = "This page could not get ready. Check your connection, and that you are still signed in, then try again. If that does not help, reload this page.";
assert.equal(engineCalls.count, 0, "opening the page asks for no engine");
$("convert-file").listeners.click();
assert.equal(engineCalls.count, 1, "the engine comes while the person chooses a file");
$("convert-drop").listeners.dragenter();
assert.equal(engineCalls.count, 2, "or while they drag one in");
{
  const slow = slowEngine();
  const first = file("shop.test.pfx", "pfx");
  let read = false;
  for (const name of ["arrayBuffer", "slice", "stream", "text"]) first[name] = () => { read = true; throw new Error("read"); };
  await drop(first);
  const waiting = timers.at(-1);
  assert.equal(waiting.ms, 300);
  assert.equal($("convert-wait").text(), "", "an engine that is there at once shows no wait");
  waiting.fn();
  assert.equal($("convert-wait").text(), gettingReady);
  // Other files chosen meanwhile take the first ones' place.
  await drop(file("shop.test.crt", "leaf"));
  slow.arrive();
  await settle();
  assert.equal($("convert-wait").text(), "", "the wait is over");
  assert.ok(waiting.cleared, "and is not shown afterwards");
  assert.equal($("convert-chip-name").textContent, "shop.test");
  assert.match($("convert-chip-info").textContent, /^shop\.test\.crt/, "the files chosen last are opened");
  assert.equal($("convert-unlock").hidden, true, "the PFX chosen before them is not");
  assert.equal(read, false, "nor even read");
  again();
}
{
  // Too many files end a wait that was for others.
  const slow = slowEngine();
  await drop(file("shop.test.pfx", "pfx"));
  timers.at(-1).fn();
  await drop(...Array.from({ length: 12 }, () => file("shop.test.crt", "leaf")));
  assert.match($("convert-error").textContent, /^Choose up to /);
  assert.equal($("convert-wait").text(), "");
  slow.arrive();
  await settle();
  assert.match($("convert-error").textContent, /^Choose up to /);
  assert.equal($("convert-unlock").hidden, true);
}
{
  const slow = slowEngine();
  await drop(file("shop.test.pfx", "pfx"));
  timers.at(-1).fn();
  slow.fail();
  await settle();
  assert.equal($("convert-wait").text(), "");
  assert.equal($("convert-error").textContent, notReady);
  assert.equal($("convert-error").hidden, false);
  // Leaving the page while it waits leaves nothing behind.
  const left = slowEngine();
  await drop(file("shop.test.pfx", "pfx"));
  const late = timers.at(-1);
  late.fn();
  win.listeners.pagehide();
  assert.equal($("convert-wait").text(), "");
  late.fn();
  assert.equal($("convert-wait").text(), "", "a wait that ended says nothing");
  left.fail();
  await settle();
  assert.equal($("convert-error").hidden, true, "nor does its end");
  left.over();
}

// A PFX: locked until its password opens it, then every format.
await drop(file("shop.test.pfx", "pfx"));
assert.equal($("convert-unlock").hidden, false);
assert.equal($("convert-password-label").textContent, "PFX password");
assert.equal($("convert-formats").hidden, true);
await unlock("not-the-password");
assert.match($("convert-unlock-error").textContent, /does not open this PFX/);
await unlock(fixture.pfx_password);
assert.equal($("convert-unlock").hidden, true);
assert.equal($("convert-password").value, "", "the password field is emptied");
assert.equal($("convert-chip-name").textContent, "shop.test");
assert.match($("convert-chip-info").textContent, /^shop\.test\.pfx · Certificate, 1 intermediate and the private key$/);
assert.deepEqual(choices(), ["pem-files", "crt", "der", "pfx", "pfx-older"]);
assert.match($("convert-download-name").textContent, /^Download shop\.test\.zip$/);
assert.equal($("convert-contents").textContent, "fullchain.pem · cert.pem · chain.pem · privkey.pem");
// Whatever carries the key says whether a password locks it.
const lock = () => ($("convert-protection").hidden ? "none" : $("convert-protection").textContent + " " + $("convert-protection").className);
assert.equal(lock(), "Key not locked pill pill-soon");
{
  const zip = await save();
  assert.equal(zip.name, "shop.test.zip");
  assert.equal(zip.type, "application/zip");
  const files = unzip(zip.bytes);
  assert.deepEqual(Object.keys(files), ["fullchain.pem", "cert.pem", "chain.pem", "privkey.pem"]);
  assert.deepEqual(certificates(files["fullchain.pem"]).map((c) => c.subject), ["CN=shop.test", "CN=Synthetic Convert Issuing CA"]);
  assert.deepEqual(certificates(files["cert.pem"]).map((c) => c.subject), ["CN=shop.test"]);
  assert.deepEqual(certificates(files["chain.pem"]).map((c) => c.subject), ["CN=Synthetic Convert Issuing CA"]);
  assert.match(text(files["privkey.pem"]), /^-----BEGIN PRIVATE KEY-----\n/);
  assert.equal(createPrivateKey(Buffer.from(files["privkey.pem"])).asymmetricKeyType, "ec");
  assert.match(zip.status, /Downloaded shop\.test\.zip/);
}
{
  // Changing the password drops the message about the file made before it:
  // it would seem to name the new password.
  assert.match($("convert-status").text(), /Downloaded shop\.test\.zip/);
  $("convert-secret").value = "too-short";
  $("convert-secret").listeners.input();
  assert.equal($("convert-status").text(), "", "a changed password drops the last download's message");
  assert.match((await save()).status, /20 to 128/);
  const password = "Separate-Key-Password-2026-zz";
  $("convert-secret").value = password;
  $("convert-secret").listeners.input();
  assert.equal($("convert-secret").type, "password", "a typed password stays hidden");
  assert.equal($("convert-secret-again-field").hidden, false, "a typed password is asked twice");
  assert.equal(lock(), "Key locked pill pill-good");
  assert.match((await save()).status, /Type the password again/, "one typing is not enough");
  $("convert-secret-again").value = password.slice(0, -1) + "y";
  $("convert-secret-again").listeners.input();
  assert.match((await save()).status, /two passwords differ/, "a slip is caught before the file is made");
  $("convert-secret-again").value = password;
  $("convert-secret-again").listeners.input();
  const files = unzip((await save()).bytes);
  assert.match(text(files["privkey.pem"]), /^-----BEGIN ENCRYPTED PRIVATE KEY-----\n/);
  assert.equal(createPrivateKey({ key: Buffer.from(files["privkey.pem"]), passphrase: password }).asymmetricKeyType, "ec");
  $("convert-secret").value = "";
  $("convert-secret").listeners.input();
  assert.equal($("convert-secret-again-field").hidden, true, "no password, nothing to type twice");
  assert.equal($("convert-secret-again").value, "", "the second typing is forgotten with the first");
  assert.equal(lock(), "Key not locked pill pill-soon");
}
pick("crt");
assert.equal(lock(), "none", "a certificate alone carries no key");
{
  const crt = await save();
  assert.equal(crt.name, "shop.test.crt");
  assert.deepEqual(certificates(crt.bytes).map((c) => c.subject + " " + c.encoding), ["CN=shop.test pem"]);
}
pick("der");
{
  const der = await save();
  assert.equal(der.name, "shop.test.cer");
  assert.equal(der.bytes[0], 0x30);
  assert.deepEqual(certificates(der.bytes).map((c) => c.encoding), ["der"]);
}
pick("pfx");
assert.equal(lock(), "Key locked pill pill-good");
assert.equal($("convert-secret-row").hidden, false);
assert.equal($("convert-secret-optional").hidden, true);
assert.match((await save()).status, /20 to 128/, "a new PFX needs a password");
$("convert-secret").value = fixture.pfx_password;
$("convert-secret").listeners.input();
$("convert-secret-again").value = fixture.pfx_password;
$("convert-secret-again").listeners.input();
assert.match((await save()).status, /different from the current one/);
$("convert-generate").listeners.click();
const generated = $("convert-secret").value;
assert.match(generated, /^[A-HJ-NP-Za-km-z2-9]{24}$/);
assert.equal($("convert-secret").type, "text");
assert.equal($("convert-secret-note").hidden, false);
assert.equal($("convert-secret-again-field").hidden, true, "a made password, shown to copy, is not typed twice");
assert.equal($("convert-generate").hidden, true, "Generate turns into Copy");
await $("convert-copy").listeners.click();
assert.deepEqual(clipboard, [generated]);
{
  const made = await save();
  assert.equal(made.name, "shop.test.pfx");
  assert.equal(made.type, "application/x-pkcs12");
  const opened = JSON.parse(rootwellPFXInspect(made.bytes, new TextEncoder().encode(generated)));
  assert.equal(opened.ok, true);
  assert.deepEqual(opened.result.certificates.map((c) => c.subject + (c.matching_key ? " +key" : "")), ["CN=shop.test +key", "CN=Synthetic Convert Issuing CA"]);
}
// A made password changed by hand is the person's own: hidden, typed twice,
// and the message about the file made with the old one goes.
$("convert-secret").value = "Test12345";
$("convert-secret").listeners.input();
assert.equal($("convert-secret").type, "password", "an edited password is hidden again");
assert.equal($("convert-secret-again-field").hidden, false);
assert.equal($("convert-secret-note").hidden, true);
assert.equal($("convert-generate").hidden, false, "Copy turns back into Generate");
assert.equal($("convert-status").text(), "", "Downloaded no longer shows beside another password");
assert.match((await save()).status, /20 to 128/);

// A certificate with its chain and key, dropped together.
again();
assert.equal($("convert-card").hidden, true);
assert.equal($("convert-secret").value, "", "other files forget the password");
assert.equal($("convert-secret-again").value, "", "and its second typing");
assert.equal($("convert-secret-again-field").hidden, true);
await drop(new File([bytesOf("leaf"), bytesOf("issuer")], "fullchain.pem"), file("root.pem", "root"), file("shop.test.key", "key"));
assert.equal($("convert-error").hidden, true, $("convert-error").textContent);
assert.equal($("convert-chip-info").textContent, "3 files · Certificate, 1 intermediate, the root and the private key");
assert.deepEqual(choices(), ["pem-files", "crt", "der", "pfx", "pfx-older"]);
{
  const files = unzip((await save()).bytes);
  assert.deepEqual(certificates(files["fullchain.pem"]).map((c) => c.subject), ["CN=shop.test", "CN=Synthetic Convert Issuing CA"], "the full chain leaves the root out");
  pick("pfx");
  $("convert-generate").listeners.click();
  const made = await save();
  const opened = JSON.parse(rootwellPFXInspect(made.bytes, new TextEncoder().encode($("convert-secret").value)));
  assert.equal(opened.result.certificates.length, 2);
}

// A key that belongs to another certificate is refused.
again();
await drop(file("shop.test.crt", "leaf"), file("other.key", "other_key"));
assert.equal($("convert-error").hidden, false);
assert.match($("convert-error").textContent, /does not belong to the certificate/);
assert.equal($("convert-card").hidden, true);

// A certificate alone: PEM, and a PFX once its key is added.
again();
await drop(file("shop.test.crt", "leaf"), file("chain.pem", "issuer"));
assert.equal($("convert-chip-info").textContent, "2 files · Certificate and 1 intermediate");
assert.deepEqual(choices(), ["pem", "crt", "der", "pfx", "pfx-older"]);
{
  const pem = await save();
  assert.equal(pem.name, "shop.test-fullchain.pem");
  assert.deepEqual(certificates(pem.bytes).map((c) => c.subject), ["CN=shop.test", "CN=Synthetic Convert Issuing CA"]);
}
pick("pfx");
assert.equal($("convert-key-row").hidden, false);
assert.equal($("convert-go").hidden, true, "no download until the key is there");
$("convert-key-file").files = [file("locked.key", "locked_key")];
await $("convert-key-file").listeners.change();
await settle();
assert.equal($("convert-unlock").hidden, false);
assert.equal($("convert-password-label").textContent, "Key password");
await unlock(fixture.key_password);
assert.equal($("convert-key-row").hidden, true);
assert.equal($("convert-go").hidden, false);
assert.equal($("convert-choices").querySelector("input:checked").value, "pfx", "the choice is kept");
{
  $("convert-generate").listeners.click();
  const made = await save();
  assert.match(made.status, /Downloaded shop\.test\.pfx/);
  assert.equal(JSON.parse(rootwellPFXInspect(made.bytes, new TextEncoder().encode($("convert-secret").value))).ok, true);
}

// An RSA key alone: modern PEM, the older RSA form and DER.
again();
await drop(file("server.key", "rsa_key"));
assert.equal($("convert-chip-name").textContent, "server.key");
assert.equal($("convert-chip-info").textContent, "Private key · RSA 2048");
assert.deepEqual(choices(), ["key-pem", "key-der", "key-traditional"]);
{
  const pem = await save();
  assert.equal(pem.name, "server.key");
  assert.match(text(pem.bytes), /^-----BEGIN PRIVATE KEY-----\n/);
  pick("key-traditional");
  assert.match(text((await save()).bytes), /^-----BEGIN RSA PRIVATE KEY-----\n/);
  assert.equal(lock(), "Key not locked pill pill-soon");
  pick("key-der");
  assert.equal(lock(), "Key not locked pill pill-soon");
  const der = await save();
  assert.equal(der.name, "server-key.der");
  assert.equal(createPrivateKey({ key: Buffer.from(der.bytes), format: "der", type: "pkcs8" }).asymmetricKeyType, "rsa");
}

// A protected key alone: opened with its password, saved plain or with a new one.
again();
await drop(file("locked.key", "locked_key"));
assert.equal($("convert-chip-info").textContent, "Private key · protected");
await unlock("wrong-password-for-this-key");
assert.match($("convert-unlock-error").textContent, /does not open this key/);
await unlock(fixture.key_password);
assert.equal($("convert-chip-info").textContent, "Private key · ECDSA P-256 · protected");
assert.deepEqual(choices(), ["key-pem", "key-der", "key-traditional"]);
assert.match(text((await save()).bytes), /^-----BEGIN PRIVATE KEY-----\n/);
const typeTwice = (value) => {
  $("convert-secret").value = value;
  $("convert-secret").listeners.input();
  $("convert-secret-again").value = value;
  $("convert-secret-again").listeners.input();
};
typeTwice(fixture.key_password);
assert.match((await save()).status, /different from the current one/);
typeTwice("Another-Strong-Password-2026");
assert.match(text((await save()).bytes), /^-----BEGIN ENCRYPTED PRIVATE KEY-----\n/);
pick("key-traditional");
assert.match(text((await save()).bytes), /^-----BEGIN EC PRIVATE KEY-----\n/);

// PFX files as other tools write them, whatever their names.
const tripleDES = Buffer.from("060a2a864886f70d010c0103", "hex");
const sha1 = Buffer.from("06052b0e03021a", "hex");
again();
await drop(file("shop-export.bin", "pfx_legacy"));
assert.equal($("convert-password-label").textContent, "PFX password");
await unlock("not-the-password");
assert.equal($("convert-unlock-error").textContent, "That password does not open this PFX.");
await unlock(fixture.pfx_password);
assert.equal($("convert-unlock").hidden, true);
assert.match($("convert-chip-info").textContent, /Certificate, 1 intermediate and the private key$/);
again();
await drop(file("nas.pfx", "pfx_empty"));
assert.equal($("convert-password").placeholder, "Leave empty if it has none");
await unlock("");
assert.equal($("convert-unlock").hidden, true, "a PFX without a password opens with none");
again();
await drop(file("mail.p12", "pfx_rc2"));
await unlock("");
assert.equal($("convert-unlock-error").textContent, "This PFX has a password. Enter it.");
again();
await drop(file("newest.pfx", "pfx_unsupported"));
await unlock(fixture.pfx_password);
assert.equal($("convert-unlock-error").textContent, "This PFX uses a protection Rootwell cannot read. Export it again with AES-256 or TripleDES.");

// A PFX for older Windows is TripleDES under a SHA-1 MAC; the default stays AES-256.
again();
await drop(file("shop.test.crt", "leaf"), file("chain.pem", "issuer"), file("shop.test.key", "key"));
pick("pfx-older");
assert.equal($("convert-secret-row").hidden, false);
$("convert-generate").listeners.click();
{
  const made = await save();
  assert.equal(made.name, "shop.test.pfx");
  assert.ok(Buffer.from(made.bytes).includes(tripleDES) && Buffer.from(made.bytes).includes(sha1), "TripleDES and a SHA-1 MAC");
  const opened = JSON.parse(rootwellPFXInspect(made.bytes, new TextEncoder().encode($("convert-secret").value)));
  assert.deepEqual(opened.result.certificates.map((c) => c.subject + (c.matching_key ? " +key" : "")), ["CN=shop.test +key", "CN=Synthetic Convert Issuing CA"]);
  pick("pfx");
  const modern = await save();
  assert.ok(!Buffer.from(modern.bytes).includes(tripleDES), "the default PFX is not TripleDES");
}

// One PEM with the certificate, its key and its chain; a P7B with an EC key
// after its parameters; a certificate after a byte order mark.
for (const name of ["combined", "nodes"]) {
  again();
  await drop(file(name + ".pem", name));
  assert.equal($("convert-error").hidden, true, $("convert-error").textContent);
  assert.equal($("convert-chip-info").textContent, name + ".pem · Certificate, 1 intermediate and the private key");
  const files = unzip((await save()).bytes);
  assert.match(text(files["privkey.pem"]), /^-----BEGIN PRIVATE KEY-----\n/);
  assert.deepEqual(certificates(files["fullchain.pem"]).map((c) => c.subject), ["CN=shop.test", "CN=Synthetic Convert Issuing CA"]);
}
again();
await drop(file("chain.p7b", "p7b"), file("shop.key", "ec_params_key"));
assert.equal($("convert-error").hidden, true, $("convert-error").textContent);
assert.equal($("convert-chip-info").textContent, "2 files · Certificate, 1 intermediate and the private key");
again();
await drop(file("notepad.crt", "bom_leaf"));
assert.equal($("convert-chip-name").textContent, "shop.test");

// An old-style locked key: opened with its password, never saved in its form.
again();
await drop(file("old.key", "old_key"));
assert.equal($("convert-chip-info").textContent, "Private key · protected");
await unlock("not-the-key-password");
assert.match($("convert-unlock-error").textContent, /does not open this key/);
await unlock(fixture.key_password);
assert.equal($("convert-chip-info").textContent, "Private key · ECDSA P-256 · protected");
assert.match(text((await save()).bytes), /^-----BEGIN PRIVATE KEY-----\n/);

// A worker that does not start, as after the session ended, blames neither the
// file nor its password, and the same password opens it once the worker runs.
for (const [worker, name, dropped, info, password] of [
  ["rootwellPrivateWorker", "old.key", "old_key", "Private key · ECDSA P-256 · protected", fixture.key_password],
  ["rootwellPFXWorker", "shop.pfx", "pfx", null, fixture.pfx_password],
]) {
  const silent = "This page could not open it. Check that you are still signed in, then try again.";
  const run = win[worker].run;
  again();
  await drop(file(name, dropped));
  win[worker].run = async () => { throw new Error("worker failed or timed out"); };
  await unlock(password);
  assert.equal($("convert-unlock-error").textContent, silent, name);
  assert.equal($("convert-formats").hidden, true);
  win[worker].run = run;
  await unlock(password);
  assert.equal($("convert-formats").hidden, false, $("convert-unlock-error").textContent);
  if (info) assert.equal($("convert-chip-info").textContent, info);
  if (worker === "rootwellPrivateWorker") {
    again();
    win[worker].run = async () => { throw new Error("worker failed or timed out"); };
    await drop(file(name, dropped));
    assert.equal($("convert-error").textContent, silent);
    win[worker].run = run;
  }
}

// The same when a file is made: neither the key nor its certificate is blamed.
// Where the worker did answer, the file is, and the PFX names what to check.
for (const [worker, format, dropped] of [["rootwellPFXWorker", "pfx", ["leaf", "issuer", "key"]], ["rootwellPrivateWorker", "key-pem", ["key"]],
  ["rootwellPrivateWorker", "pem-files", ["leaf", "issuer", "key"]], ["rootwellPFXWorker", "crt", ["pfx"]]]) {
  const run = win[worker].run;
  again();
  await drop(...dropped.map((name) => file(name + (name === "pfx" ? ".pfx" : ".pem"), name)));
  if (dropped[0] === "pfx") await unlock(fixture.pfx_password);
  pick(format);
  if (format === "pfx") $("convert-generate").listeners.click();
  let signal;
  win[worker].run = async (...args) => { signal = args.at(-1); throw new Error("worker failed or timed out"); };
  assert.equal((await save()).status, "This page could not make it. Check that you are still signed in, then try again.", format);
  assert.ok(signal instanceof AbortSignal, "another file ends the work on this one");
  win[worker].run = async () => ({ ok: false, error: "refused" });
  assert.match((await save()).status, format === "pfx" ? /^The PFX could not be made\. Check that the key belongs/ : /could not be made\. Try again\.$/, format);
  win[worker].run = run;
  assert.match((await save()).status, /^Downloaded /, format);
}

// A private key too large is named, plain when it is dropped and locked when
// its password is right; a wrong password is still a wrong password.
{
  const tooLarge = "This key is too large. An RSA key can be up to 8,192 bits, the most Rootwell reads.";
  again();
  await drop(file("big.key", "private_large"));
  assert.equal($("convert-error").textContent, tooLarge);
  assert.equal($("convert-card").hidden, true);
  for (const name of ["locked_large", "old_large"]) {
    again();
    await drop(file("big.key", name));
    assert.equal($("convert-chip-info").textContent, "Private key · protected");
    await unlock("not-the-key-password");
    assert.equal($("convert-unlock-error").textContent, "That password does not open this key.");
    await unlock(fixture.key_password);
    assert.equal($("convert-unlock-error").textContent, tooLarge, name);
    assert.equal($("convert-formats").hidden, true);
  }
  // Two PFX files: one key is refused after the password, one before it.
  for (const name of ["pfx_large", "pfx_far_large"]) {
    again();
    await drop(file("big.pfx", name));
    await unlock(fixture.pfx_password);
    assert.equal($("convert-unlock-error").textContent, "The private key in this PFX is too large. An RSA key can be up to 8,192 bits, the most Rootwell reads.", name);
    assert.equal($("convert-formats").hidden, true);
  }
  for (const [name, words] of [
    ["pfx_tangled", "The certificates in this PFX take too long to check together."],
    ["pfx_many_names", "A certificate in this PFX lists more names than Rootwell reads."],
    ["pfx_large_cert", "This PFX holds a certificate whose RSA key is larger than 8,192 bits, the most Rootwell reads."],
  ]) {
    again();
    await drop(file("costly.pfx", name));
    await unlock(fixture.pfx_password);
    assert.equal($("convert-unlock-error").textContent, words, name);
    assert.equal($("convert-formats").hidden, true);
  }
  again();
  await drop(file("tangled.pem", "tangled"));
  assert.equal($("convert-error").textContent, "These certificates take too long to check together. Choose fewer of them at a time.");
  again();
  await drop(file("big.pem", "many_names"));
  assert.equal($("convert-error").textContent, "big.pem holds a certificate that lists more than 4,096 names and other entries, the most Rootwell reads.");
}

// Files that are none of these, too many files, and two PFX-like mixes.
again();
await drop(new File(["hello"], "notes.txt"));
assert.match($("convert-error").textContent, /notes\.txt is not a certificate, key or PFX file/);
again();
await drop(file("a.pem", "leaf"), file("b.pem", "leaf"), file("c.pem", "leaf"), file("d.pem", "leaf"), file("e.pem", "leaf"));
assert.match($("convert-error").textContent, /up to 4 files/);
again();
await drop(file("shop.test.pfx", "pfx"), file("shop.test.key", "key"));
assert.match($("convert-error").textContent, /Open a PFX on its own/);

// Ten idle minutes, or leaving the page, forget everything.
again();
await drop(file("shop.test.pfx", "pfx"));
await unlock(fixture.pfx_password);
const idle = timers.filter((t) => t.ms === 10 * 60 * 1000).pop();
idle.fn();
assert.equal($("convert-card").hidden, true);
assert.match($("convert-error").textContent, /cleared after ten idle minutes/);
await drop(file("shop.test.pfx", "pfx"));
await unlock(fixture.pfx_password);
win.listeners.pagehide();
assert.equal($("convert-card").hidden, true);
assert.equal($("convert-choices").children.length, 0);

// Helpers the page leans on.
{
  const ui = win.rootwellUI;
  assert.equal(ui.isStrongPassword("a".repeat(19)), false);
  assert.equal(ui.isStrongPassword("a".repeat(20)), true);
  assert.equal(ui.isStrongPassword("a".repeat(129)), false);
  assert.equal(ui.isStrongPassword("with space and more letters"), false);
  const seen = new Set(Array.from({ length: 50 }, () => ui.strongPassword()));
  assert.equal(seen.size, 50);
  const empty = unzip(ui.zip([{ name: "a.txt", bytes: new Uint8Array() }, { name: "ü.pem", bytes: new TextEncoder().encode("x") }]));
  assert.deepEqual(Object.keys(empty), ["a.txt", "ü.pem"]);
  // Download names come from certificate names, which anyone can write.
  assert.equal(ui.friendlyName("*.shop.test", "certificate"), "wildcard.shop.test");
  assert.equal(ui.friendlyName("../../etc/passwd", "certificate"), "etc-passwd");
  assert.equal(ui.friendlyName(String.raw`..\..\Windows\win.ini`, "certificate"), "Windows-win.ini");
  assert.equal(ui.friendlyName("\u202egnp.exe", "certificate"), "gnp.exe");
  assert.equal(ui.friendlyName("a\u0000b\r\nc", "certificate"), "a-b-c");
  assert.equal(ui.friendlyName("....", "certificate"), "certificate");
  assert.equal(ui.friendlyName("", "request"), "request");
  assert.equal(ui.friendlyName("a".repeat(79) + "-b", "certificate"), "a".repeat(79));
  assert.equal(ui.friendlyName("x".repeat(200), "certificate").length, 80);
}


// What the page gives, under the drop zone, as four tiles; they hide with the
// drop zone once a file is open (a rule in rootwell.css, no script).
{
  const css = read("rootwell.css");
  assert.match(css, /\n\.drop\[hidden\] ~ \.intro \{ display: none; \}/);
  const drop = html.indexOf('class="drop"');
  const intro = html.indexOf('<section class="intro" id="convert-intro" aria-labelledby="convert-intro-title">');
  assert.ok(drop > 0 && intro > drop, "the tiles follow the drop zone");
  // What went wrong stands right under the drop zone, above the tiles: below
  // them it would be out of sight.
  assert.match(html.slice(drop, intro), /^class="drop"[^]*<\/label>\s*<p class="notice bad" id="convert-error" role="alert" hidden><\/p>\s*$/, "only the error between the drop zone and the tiles");
  assert.match(html, /<h2 class="intro-title" id="convert-intro-title">What Convert makes<\/h2>/);
  assert.deepEqual([...html.matchAll(/<div class="intro-tile"><span class="cert-mark"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">[^]*?<\/svg><\/span><div><strong>([^<]+)<\/strong><small>[^<]+<\/small><\/div><\/div>/g)].map((m) => m[1]), ["PFX for Windows and IIS","PEM files for nginx and Apache","DER for Java and older systems","A key with a new password"]);
}

// A PFX whose first other certificate copies the issuer's name with another
// key: the chain follows the signatures, so the real issuer is next, and the
// copy is only one more certificate, in no file.
{
  again();
  await drop(file("decoy.pfx", "pfx_decoy"));
  await unlock(fixture.pfx_password);
  assert.equal($("convert-chip-info").textContent, "decoy.pfx · Certificate, 1 intermediate, the root, 1 more certificate and the private key");
  pick("pem-files");
  const files = unzip((await save()).bytes);
  const issuer = certificates(bytesOf("issuer"))[0].sha256;
  assert.deepEqual(certificates(files["fullchain.pem"]).map((c) => c.subject), ["CN=shop.test", "CN=Synthetic Convert Issuing CA"]);
  assert.deepEqual(certificates(files["chain.pem"]).map((c) => c.sha256), [issuer], "the chain holds the issuer that signed, not the copy of its name");
  assert.deepEqual(certificates(files["fullchain.pem"]).map((c) => c.sha256).slice(1), [issuer]);
  // Links that point nowhere, at the leaf itself, or are not numbers make no
  // chain, and the page still works.
  const run = win.rootwellPFXWorker.run;
  win.rootwellPFXWorker.run = async (...args) => {
    const reply = await run(...args);
    if (args[1] !== "inspect") return reply;
    const answer = JSON.parse(reply);
    answer.result.certificates[0].parents = [9, -1, "2", 0.5, null, 0];
    answer.result.certificates[0].self_signed = false;
    return JSON.stringify(answer);
  };
  try {
    again();
    await drop(file("decoy.pfx", "pfx_decoy"));
    await unlock(fixture.pfx_password);
    assert.equal($("convert-unlock-error").textContent, "", "links that point nowhere stopped the page");
    assert.equal($("convert-chip-info").textContent, "decoy.pfx · Certificate, 3 more certificates and the private key");
    pick("pem-files");
    assert.deepEqual(Object.keys(unzip((await save()).bytes)), ["fullchain.pem", "cert.pem", "privkey.pem"]);
  } finally {
    win.rootwellPFXWorker.run = run;
  }
  // A root that another certificate signed too still ends the chain.
  win.rootwellPFXWorker.run = async (...args) => {
    const reply = await run(...args);
    if (args[1] !== "inspect") return reply;
    const answer = JSON.parse(reply);
    const [, copy, , top] = answer.result.certificates;
    top.parents = [1];
    copy.self_signed = false;
    return JSON.stringify(answer);
  };
  try {
    again();
    await drop(file("decoy.pfx", "pfx_decoy"));
    await unlock(fixture.pfx_password);
    assert.equal($("convert-chip-info").textContent, "decoy.pfx · Certificate, 1 intermediate, the root, 1 more certificate and the private key", "the chain went past its root");
    pick("pem-files");
    assert.deepEqual(certificates(unzip((await save()).bytes)["chain.pem"]).map((c) => c.sha256), [issuer]);
  } finally {
    win.rootwellPFXWorker.run = run;
  }
}

console.log("Convert opens PFX files, certificates and keys, and makes every format with the real engine.");
