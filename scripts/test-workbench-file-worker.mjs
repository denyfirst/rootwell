import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

// The file worker: chosen files are read, and an old-style locked key opened,
// in a fresh worker for each operation (ADR 0106). These checks run the
// client and the worker scripts against stand-ins for Worker and the engine.

class Module {}
const workers = [];
const timers = new Map();
let timerID = 0;
class FakeWorker {
  constructor(path, options) {
    assert.equal(path, "file-worker.js");
    assert.equal(Object.keys(options).join(), "name");
    assert.equal(options.name, "rootwell-file");
    this.messages = [];
    workers.push(this);
  }
  postMessage(message, transfer = []) {
    this.messages.push(structuredClone(message, { transfer }));
  }
  terminate() { this.terminated = true; }
}
const context = vm.createContext({
  WebAssembly: { Module }, Worker: FakeWorker, Uint8Array, AbortController,
  setTimeout(fn, ms) { const id = ++timerID; timers.set(id, { fn, ms }); return id; },
  clearTimeout(id) { timers.delete(id); }
});
vm.runInContext(fs.readFileSync("web/workbench/file-worker-client.js", "utf8"), context);
const { read, unlock } = context.rootwellFileWorker;
const signal = () => new AbortController().signal;

const certificates = () => ({ schema_version: "rootwell.browser.file.v1", ok: true, error: null,
  result: { kind: "certificates-and-key", certificates: Uint8Array.of(1, 2), count: 1, key: Uint8Array.of(9, 9), key_locked: false, key_old_style: false } });
const refusal = (code = "unreadable") => ({ schema_version: "rootwell.browser.file.v1", ok: false, error: code, result: null });
const opened = () => ({ schema_version: "rootwell.browser.file.v1", ok: true, error: null, result: { key: Uint8Array.of(7, 7) } });
const zeroed = (answer) => ["certificates", "key"].every((name) => !(answer.result && answer.result[name] instanceof Uint8Array) || answer.result[name].every((b) => b === 0));

// Reading: the files go only after the worker is ready, as copies; the
// answers come back in order, and the caller's bytes stay its own.
{
  const first = Uint8Array.of(1, 2), second = Uint8Array.of(3);
  const pending = read(new Module(), [first, second], signal());
  const worker = workers.at(-1);
  assert.equal(worker.messages.length, 1, "files were sent before the worker was ready");
  assert.deepEqual(Object.keys(worker.messages[0]).sort(), ["module", "type"], "files were sent before the worker was ready");
  assert.equal([...timers.values()].at(-1).ms, 30000);
  worker.onmessage({ data: { type: "ready" } });
  assert.equal(worker.messages[1].type, "operate");
  assert.equal(worker.messages[1].operation, "read");
  assert.deepEqual(worker.messages[1].inputs.map((b) => [...new Uint8Array(b)]), [[1, 2], [3]]);
  const answers = [certificates(), refusal("certificate-request")];
  worker.onmessage({ data: { type: "result", operation: "read", answers } });
  const got = await pending;
  assert.deepEqual([...got[0].result.certificates], [1, 2]);
  assert.equal(got[1].error, "certificate-request");
  assert.equal(worker.terminated, true);
  assert.equal(timers.size, 0);
  assert.deepEqual([...first], [1, 2], "the caller's file must stay clearable by the caller");
}

// Opening an old-style key: the key and its password go as copies.
{
  const key = Uint8Array.of(5, 6), password = Uint8Array.of(80);
  const pending = unlock(new Module(), key, password, signal());
  const worker = workers.at(-1);
  worker.onmessage({ data: { type: "ready" } });
  assert.equal(worker.messages[1].operation, "unlock");
  assert.deepEqual([...new Uint8Array(worker.messages[1].key)], [5, 6]);
  assert.deepEqual([...new Uint8Array(worker.messages[1].password)], [80]);
  worker.onmessage({ data: { type: "result", operation: "unlock", answers: [opened()] } });
  assert.deepEqual([...(await pending).result.key], [7, 7]);
  assert.deepEqual([...password], [80]);
  assert.equal(worker.terminated, true);
}

// A deadline before readiness sends nothing; a late answer is cleared.
{
  const pending = read(new Module(), [Uint8Array.of(1)], signal());
  const worker = workers.at(-1);
  timers.values().next().value.fn();
  await assert.rejects(pending);
  assert.equal(worker.terminated, true);
  worker.onmessage({ data: { type: "ready" } });
  assert.equal(worker.messages.length, 1, "a late worker was sent the files");
  const late = certificates();
  worker.onmessage({ data: { type: "result", operation: "read", answers: [late] } });
  assert.ok(zeroed(late), "a late answer kept its bytes");
}

// Leaving the page, or choosing again, stops the worker.
{
  const controller = new AbortController();
  const pending = read(new Module(), [Uint8Array.of(1)], controller.signal);
  const worker = workers.at(-1);
  worker.onmessage({ data: { type: "ready" } });
  controller.abort();
  await assert.rejects(pending);
  assert.equal(worker.terminated, true);
  assert.equal(timers.size, 0);
}

// An answer that is not exactly the engine's shape is refused and cleared.
for (const [label, operation, spoil] of [
  ["another schema", "read", (a) => { a[0].schema_version = "rootwell.browser.other.v1"; }],
  ["an extra field", "read", (a) => { a[0].result.extra = 1; }],
  ["an unknown kind", "read", (a) => { a[0].result.kind = "secret"; }],
  ["a count that is not a number", "read", (a) => { a[0].result.count = "1"; }],
  ["a part that is not bytes", "read", (a) => { a[0].result.certificates = [1, 2]; }],
  ["an empty part", "read", (a) => { a[0].result.key = new Uint8Array(0); }],
  ["a refusal with odd words", "read", (a) => { a[0] = refusal("Wrong password: hunter2"); }],
  ["a refusal with a result", "read", (a) => { a[0] = { ...refusal(), result: { key: Uint8Array.of(1) } }; }],
  ["one answer too many", "read", (a) => { a.push(certificates()); }],
  ["an opened key too large", "unlock", (a) => { a[0].result.key = new Uint8Array(128 * 1024 + 1).fill(1); }],
  ["an opened key with more fields", "unlock", (a) => { a[0].result.certificates = null; }],
]) {
  const pending = operation === "read" ? read(new Module(), [Uint8Array.of(1)], signal()) : unlock(new Module(), Uint8Array.of(1), new Uint8Array(0), signal());
  const worker = workers.at(-1);
  worker.onmessage({ data: { type: "ready" } });
  const answers = [operation === "read" ? certificates() : opened()];
  spoil(answers);
  worker.onmessage({ data: { type: "result", operation, answers } });
  await assert.rejects(pending, label);
  assert.equal(worker.terminated, true, label);
  for (const answer of answers) assert.ok(zeroed(answer), label + ": a refused answer kept its bytes");
}
{
  const pending = read(new Module(), [Uint8Array.of(1)], signal());
  const worker = workers.at(-1);
  worker.onmessage({ data: { type: "ready" } });
  worker.onmessage({ data: { type: "result", operation: "unlock", answers: [opened()] } });
  await assert.rejects(pending, "an answer to another operation");
}

// What the client will not send: no worker starts.
const before = workers.length;
const nine = Array.from({ length: 9 }, () => Uint8Array.of(1));
for (const [label, call] of [
  ["no module", () => read(null, [Uint8Array.of(1)], signal())],
  ["no file", () => read(new Module(), [], signal())],
  ["ten files", () => read(new Module(), [...nine, Uint8Array.of(1)], signal())],
  ["an empty file", () => read(new Module(), [new Uint8Array(0)], signal())],
  ["more than 16 MB together", () => read(new Module(), [new Uint8Array(8 << 20), new Uint8Array((8 << 20) + 1)], signal())],
  ["not bytes", () => read(new Module(), ["text"], signal())],
  ["no signal", () => read(new Module(), [Uint8Array.of(1)])],
  ["a stopped signal", () => { const c = new AbortController(); c.abort(); return read(new Module(), [Uint8Array.of(1)], c.signal); }],
  ["a key over 64 KB", () => unlock(new Module(), new Uint8Array((64 << 10) + 1), new Uint8Array(0), signal())],
  ["no key", () => unlock(new Module(), new Uint8Array(0), new Uint8Array(0), signal())],
  ["a password over 256 bytes", () => unlock(new Module(), Uint8Array.of(1), new Uint8Array(257), signal())],
]) {
  await assert.rejects(call(), label);
}
assert.equal(workers.length, before, "a refused call started a worker");
const most = read(new Module(), nine, signal());
assert.equal(workers.length, before + 1, "nine files are allowed");
workers.at(-1).onmessage({ data: { type: "failure" } });
await assert.rejects(most);

// The worker itself.
async function boot({ engine = {}, role = "file" } = {}) {
  const posted = [];
  const scope = {
    WebAssembly: { Module, instantiate: async () => ({}) }, Uint8Array, ArrayBuffer,
    importScripts(path) { assert.equal(path, "wasm_exec.js"); },
    postMessage(message, transfer = []) { posted.push(structuredClone(message, { transfer })); },
    close() { this.closed = true; },
  };
  scope.self = scope;
  scope.Go = class {
    constructor() { this.importObject = {}; }
    run() {
      assert.equal(scope.rootwellRole, role, "the worker names its role before its engine starts");
      Object.assign(scope, engine);
      scope.rootwellWasmReady();
      return new Promise(() => {});
    }
  };
  vm.runInContext(fs.readFileSync("web/workbench/file-worker.js", "utf8"), vm.createContext(scope));
  scope.onmessage({ origin: "", source: null, data: { type: "init", module: new Module() } });
  await new Promise((resolve) => setImmediate(resolve));
  const send = (data) => scope.onmessage({ origin: "", source: null, data });
  return { scope, posted, send };
}

{
  const seen = [];
  const made = [];
  const { scope, posted, send } = await boot({ engine: {
    rootwellReadFile(bytes) { seen.push(bytes); const answer = certificates(); made.push(answer); return answer; },
    rootwellUnlockKey() { throw new Error("not asked"); },
  } });
  assert.equal(posted[0].type, "ready");
  send({ type: "operate", operation: "read", inputs: [Uint8Array.of(1, 2).buffer, Uint8Array.of(3).buffer] });
  assert.equal(posted[1].type, "result");
  assert.equal(posted[1].operation, "read");
  assert.equal(posted[1].answers.length, 2);
  assert.deepEqual([...posted[1].answers[0].result.certificates], [1, 2]);
  assert.ok(seen.every((bytes) => bytes.every((b) => b === 0)), "the worker kept the files after answering");
  assert.ok(made.every((answer) => answer.result.key.byteLength === 0), "the answers' bytes were not handed over");
  assert.equal(scope.closed, true, "the worker did not close after one operation");
  send({ type: "operate", operation: "read", inputs: [Uint8Array.of(1).buffer] });
  assert.equal(posted.at(-1).type, "failure", "the worker was used twice");
}
{
  let key, password;
  const { scope, posted, send } = await boot({ engine: {
    rootwellReadFile() { throw new Error("not asked"); },
    rootwellUnlockKey(k, p) { key = k; password = p; return opened(); },
  } });
  send({ type: "operate", operation: "unlock", key: Uint8Array.of(5).buffer, password: Uint8Array.of(80).buffer });
  assert.equal(posted[1].type, "result");
  assert.deepEqual([...posted[1].answers[0].result.key], [7, 7]);
  assert.equal(key[0], 0, "the worker kept the locked key");
  assert.equal(password[0], 0, "the worker kept the password");
  assert.equal(scope.closed, true);
}
// An engine answer of the wrong shape is not sent, and its bytes are cleared.
{
  const answer = certificates();
  answer.result.extra = true;
  const { posted, send } = await boot({ engine: { rootwellReadFile: () => answer, rootwellUnlockKey() {} } });
  send({ type: "operate", operation: "read", inputs: [Uint8Array.of(1).buffer] });
  assert.equal(posted[1].type, "failure");
  assert.ok(zeroed(answer), "a refused engine answer kept its bytes");
}
// Requests the worker will not take.
for (const [label, request] of [
  ["ten files", { type: "operate", operation: "read", inputs: Array.from({ length: 10 }, () => Uint8Array.of(1).buffer) }],
  ["an empty file", { type: "operate", operation: "read", inputs: [new ArrayBuffer(0)] }],
  ["not buffers", { type: "operate", operation: "read", inputs: [[1, 2]] }],
  ["a key over 64 KB", { type: "operate", operation: "unlock", key: new ArrayBuffer((64 << 10) + 1), password: new ArrayBuffer(0) }],
  ["a password over 256 bytes", { type: "operate", operation: "unlock", key: Uint8Array.of(1).buffer, password: new ArrayBuffer(257) }],
  ["another operation", { type: "operate", operation: "export", inputs: [Uint8Array.of(1).buffer] }],
]) {
  let called = false;
  const { scope, posted, send } = await boot({ engine: {
    rootwellReadFile() { called = true; return refusal(); }, rootwellUnlockKey() { called = true; return refusal(); },
  } });
  send(request);
  assert.equal(called, false, label + " reached the engine");
  assert.equal(posted.at(-1).type, "failure", label);
  assert.equal(scope.closed, true, label);
}
// An engine without both file functions is not used.
{
  const { posted } = await boot({ engine: { rootwellReadFile() {} } });
  assert.equal(posted[0].type, "failure");
}
// Only the page that started the worker can speak to it.
for (const foreign of [{ origin: "https://untrusted.invalid", source: null }, { origin: "", source: {} }, {}]) {
  const sent = [];
  let started = false;
  const scope = {
    WebAssembly: { Module, instantiate: async () => { started = true; return {}; } }, Uint8Array, ArrayBuffer,
    importScripts() {}, postMessage(message) { sent.push(message); }, close() { this.closed = true; },
  };
  scope.self = scope;
  scope.Go = class { constructor() { this.importObject = {}; } run() { started = true; return new Promise(() => {}); } };
  vm.runInContext(fs.readFileSync("web/workbench/file-worker.js", "utf8"), vm.createContext(scope));
  scope.onmessage({ ...foreign, data: { type: "init", module: new Module() } });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(started, false, "a foreign message started the worker");
  assert.equal(sent[0] && sent[0].type, "failure");
  assert.equal(scope.closed, true);
}

console.log("File one-shot worker: ready-only transfer, deadline, cancel, exact answers, cleared buffers and one use passed.");
