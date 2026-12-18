"use strict";

// This worker reads chosen files and opens old-style locked keys, once, and
// is gone with whatever its engine held. It cannot read files or access the
// DOM; the response CSP denies network connections. The engine offers it only
// the file functions.
self.rootwellRole = "file";
importScripts("wasm_exec.js");

const MAX_FILES = 9;
const MAX_TOTAL = 16 * 1024 * 1024;
const MAX_PART = 2 * MAX_TOTAL;
const MAX_KEY = 64 * 1024;
const MAX_OPENED = 2 * MAX_KEY;
const MAX_PASSWORD = 256;
const SCHEMA = "rootwell.browser.file.v1";
const KINDS = ["pfx", "certificates-and-key", "key", "certificates"];
const CODE = /^[a-z0-9-]{1,40}$/;

let initialized = false;
let ready = false;
let used = false;

function refuse() {
  self.postMessage({ type: "failure" });
  self.close();
}

function parts(answer) {
  const result = answer && typeof answer === "object" ? answer.result : null;
  if (!result || typeof result !== "object") return [];
  return ["certificates", "key"].map((name) => result[name]).filter((bytes) => bytes instanceof Uint8Array);
}

function valid(answer, operation) {
  if (!answer || typeof answer !== "object" || answer.schema_version !== SCHEMA || typeof answer.ok !== "boolean") return false;
  if (!answer.ok) return answer.result === null && typeof answer.error === "string" && CODE.test(answer.error);
  const result = answer.result;
  if (answer.error !== null || !result || typeof result !== "object") return false;
  if (operation === "unlock") {
    return Object.keys(result).join(",") === "key" && result.key instanceof Uint8Array &&
      result.key.length >= 1 && result.key.length <= MAX_OPENED;
  }
  const sized = (bytes) => bytes === null || (bytes instanceof Uint8Array && bytes.length >= 1 && bytes.length <= MAX_PART);
  return Object.keys(result).sort().join(",") === "certificates,count,key,key_locked,key_old_style,kind" &&
    KINDS.includes(result.kind) && Number.isSafeInteger(result.count) && result.count >= 0 &&
    typeof result.key_locked === "boolean" && typeof result.key_old_style === "boolean" &&
    sized(result.certificates) && sized(result.key);
}

self.rootwellWasmReady = function () {
  if (typeof self.rootwellReadFile !== "function" || typeof self.rootwellUnlockKey !== "function") {
    refuse();
    return;
  }
  ready = true;
  self.postMessage({ type: "ready" });
};

self.onmessage = function (event) {
  // Dedicated-worker messages use a private MessagePort channel: empty
  // origin and null source, not Window.postMessage or a shared-worker port.
  if (!event || event.origin !== "" || event.source !== null) { refuse(); return; }
  const request = event.data;
  if (!initialized) {
    initialized = true;
    if (!request || request.type !== "init" || !(request.module instanceof WebAssembly.Module)) {
      refuse();
      return;
    }
    try {
      const go = new Go();
      WebAssembly.instantiate(request.module, go.importObject).then(function (instance) {
        return go.run(instance);
      }).then(refuse, refuse);
    } catch {
      refuse();
    }
    return;
  }
  if (!ready || used || !request || request.type !== "operate") {
    refuse();
    return;
  }
  used = true;
  let inputs = [];
  let answers = [];
  try {
    if (request.operation === "read") {
      if (!Array.isArray(request.inputs) || request.inputs.length < 1 || request.inputs.length > MAX_FILES ||
          !request.inputs.every((buffer) => buffer instanceof ArrayBuffer)) throw new Error("invalid request");
      inputs = request.inputs.map((buffer) => new Uint8Array(buffer));
      if (inputs.some((bytes) => bytes.length < 1) || inputs.reduce((total, bytes) => total + bytes.length, 0) > MAX_TOTAL) {
        throw new Error("invalid request");
      }
      for (const bytes of inputs) answers.push(self.rootwellReadFile(bytes));
    } else if (request.operation === "unlock") {
      if (!(request.key instanceof ArrayBuffer) || !(request.password instanceof ArrayBuffer)) throw new Error("invalid request");
      inputs = [new Uint8Array(request.key), new Uint8Array(request.password)];
      if (inputs[0].length < 1 || inputs[0].length > MAX_KEY || inputs[1].length > MAX_PASSWORD) throw new Error("invalid request");
      answers.push(self.rootwellUnlockKey(inputs[0], inputs[1]));
    } else {
      throw new Error("invalid request");
    }
    if (!answers.every((answer) => valid(answer, request.operation))) throw new Error("invalid response");
    self.postMessage({ type: "result", operation: request.operation, answers }, answers.flatMap(parts).map((bytes) => bytes.buffer));
  } catch {
    refuse();
  } finally {
    for (const bytes of inputs) bytes.fill(0);
    // Sent parts are detached here; anything not sent is cleared.
    for (const answer of answers) for (const bytes of parts(answer)) if (bytes.byteLength) bytes.fill(0);
    self.close();
  }
};
