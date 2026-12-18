"use strict";

(function () {
  // Chosen files are read, and an old-style locked key is opened, in a fresh
  // worker for each operation: the page's engine has no function that parses
  // a private key, and whatever the worker's engine held goes with it.
  const DEADLINE_MS = 30000;
  const MAX_FILES = 9;
  const MAX_TOTAL = 16 * 1024 * 1024;
  const MAX_PART = 2 * MAX_TOTAL;
  const MAX_KEY = 64 * 1024;
  const MAX_OPENED = 2 * MAX_KEY;
  const MAX_PASSWORD = 256;
  const SCHEMA = "rootwell.browser.file.v1";
  const KINDS = ["pfx", "certificates-and-key", "key", "certificates"];
  const CODE = /^[a-z0-9-]{1,40}$/;

  // The byte arrays one answer carries.
  function parts(answer) {
    const result = answer && typeof answer === "object" ? answer.result : null;
    if (!result || typeof result !== "object") return [];
    return ["certificates", "key"].map((name) => result[name]).filter((bytes) => bytes instanceof Uint8Array);
  }

  function wipe(answers) {
    if (!Array.isArray(answers)) return;
    for (const answer of answers) for (const bytes of parts(answer)) if (bytes.byteLength) bytes.fill(0);
  }

  // An answer has exactly the engine's shape, or it is not taken.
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

  function run(module, operation, owned, request, count, signal) {
    return new Promise(function (resolve, reject) {
      let worker;
      let timer;
      let finished = false;
      let sent = false;
      function finish(error, answers) {
        if (finished) {
          wipe(answers);
          return;
        }
        finished = true;
        clearTimeout(timer);
        signal.removeEventListener("abort", abort);
        if (worker) worker.terminate();
        for (const bytes of owned) if (bytes.byteLength) bytes.fill(0);
        if (error) {
          wipe(answers);
          reject(new Error("file worker failed or timed out"));
        } else {
          resolve(answers);
        }
      }
      function abort() { finish(true); }
      try {
        worker = new Worker("file-worker.js", { name: "rootwell-file" });
        signal.addEventListener("abort", abort, { once: true });
        timer = setTimeout(function () { finish(true); }, DEADLINE_MS);
        worker.onerror = function () { finish(true); };
        worker.onmessage = function (event) {
          const message = event.data;
          const answers = message && typeof message === "object" && Array.isArray(message.answers) ? message.answers : null;
          if (finished) { wipe(answers); return; }
          if (!message || typeof message !== "object") { finish(true); return; }
          if (!sent && message.type === "ready") {
            sent = true;
            try {
              worker.postMessage({ type: "operate", operation, ...request }, owned.map((bytes) => bytes.buffer));
            } catch { finish(true); }
          } else if (sent && message.type === "result" && message.operation === operation && answers &&
                     answers.length === count && answers.every((answer) => valid(answer, operation))) {
            finish(false, answers);
          } else {
            finish(true, answers);
          }
        };
        worker.postMessage({ type: "init", module });
        if (signal.aborted) finish(true);
      } catch {
        finish(true);
      }
    });
  }

  // read says what each chosen file holds, in the engine's answers, in order.
  function read(module, files, signal) {
    if (!(module instanceof WebAssembly.Module) || !Array.isArray(files) || files.length < 1 || files.length > MAX_FILES ||
        !files.every((bytes) => bytes instanceof Uint8Array && bytes.length >= 1) ||
        files.reduce((total, bytes) => total + bytes.length, 0) > MAX_TOTAL ||
        !signal || signal.aborted || typeof Worker !== "function") {
      return Promise.reject(new Error("file worker unavailable"));
    }
    // Distinct bounded copies go to the worker; the caller's stay clearable.
    const owned = files.map((bytes) => bytes.slice());
    return run(module, "read", owned, { inputs: owned.map((bytes) => bytes.buffer) }, files.length, signal);
  }

  // unlock opens an old-style locked key that read returned.
  function unlock(module, key, password, signal) {
    if (!(module instanceof WebAssembly.Module) || !(key instanceof Uint8Array) || key.length < 1 || key.length > MAX_KEY ||
        !(password instanceof Uint8Array) || password.length > MAX_PASSWORD ||
        !signal || signal.aborted || typeof Worker !== "function") {
      return Promise.reject(new Error("file worker unavailable"));
    }
    const owned = [key.slice(), password.slice()];
    return run(module, "unlock", owned, { key: owned[0].buffer, password: owned[1].buffer }, 1, signal)
      .then(function (answers) { return answers[0]; });
  }

  Object.defineProperty(globalThis, "rootwellFileWorker", {
    configurable: false, enumerable: false, writable: false, value: Object.freeze({ read, unlock })
  });
})();
