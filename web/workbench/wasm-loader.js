"use strict";

// The engine is what works with certificates in the page, and megabytes to
// fetch. So opening a page fetches nothing: the first call of
// rootwellEngine() does, and later ones get the same engine (ADR 0129).
(function () {
  // Functions only a one-shot worker may hold: the page's engine offers none
  // of them, and the page does not start if it does (audit RW-20).
  const workerOnly = ["rootwellReadFile", "rootwellUnlockKey", "rootwellPrivateInspect", "rootwellPrivateExport",
    "rootwellPFXInspect", "rootwellPFXOutput", "rootwellPFXImport", "rootwellCSROperate", "rootwellCertificateKeyMatch"];
  // As long as the server gives it to arrive (downloadTime in static.go).
  const longest = 5 * 60 * 1000;
  let started = null;

  const start = () => new Promise(function (resolve, reject) {
    let settled = false;
    let wasmModule = null;

    function fail() {
      if (settled) return;
      settled = true;
      reject(new Error("Rootwell local engine unavailable"));
    }

    globalThis.rootwellWasmReady = function () {
      if (settled) return;
      if (typeof globalThis.rootwellInspect !== "function" ||
          typeof globalThis.rootwellExplore !== "function" ||
          typeof globalThis.rootwellAnalyze !== "function" ||
          typeof globalThis.rootwellExportBundle !== "function" ||
          typeof globalThis.rootwellVerifySimple !== "function" ||
          typeof globalThis.rootwellVerifyExplicit !== "function" ||
          typeof globalThis.rootwellExportVerifiedSimple !== "function" ||
          typeof globalThis.rootwellExportVerifiedExplicit !== "function" ||
          typeof globalThis.rootwellExport !== "function" ||
          workerOnly.some(function (name) { return typeof globalThis[name] === "function"; }) ||
          !(wasmModule instanceof WebAssembly.Module) ||
          !Number.isSafeInteger(globalThis.rootwellInspectMaxBytes)) {
        fail();
        return;
      }
      settled = true;
      resolve(Object.freeze({
        inspect: globalThis.rootwellInspect,
        explore: globalThis.rootwellExplore,
        analyze: globalThis.rootwellAnalyze,
        exportBundle: globalThis.rootwellExportBundle,
        verifySimple: globalThis.rootwellVerifySimple,
        verifyExplicit: globalThis.rootwellVerifyExplicit,
        exportVerifiedSimple: globalThis.rootwellExportVerifiedSimple,
        exportVerifiedExplicit: globalThis.rootwellExportVerifiedExplicit,
        exportPublic: globalThis.rootwellExport,
        module: wasmModule,
        maxBytes: globalThis.rootwellInspectMaxBytes
      }));
    };

    if (typeof Go !== "function" || typeof WebAssembly !== "object") {
      fail();
      return;
    }

    const go = new Go();
    fetch("rootwell.wasm", {
      cache: "no-cache",
      credentials: "same-origin",
      redirect: "error",
      signal: AbortSignal.timeout(longest)
    }).then(function (response) {
      if (!response.ok) throw new Error("Rootwell WebAssembly asset unavailable");
      if (typeof WebAssembly.instantiateStreaming === "function") {
        return WebAssembly.instantiateStreaming(response, go.importObject);
      }
      return response.arrayBuffer().then(function (bytes) {
        return WebAssembly.instantiate(bytes, go.importObject);
      });
    }).then(function (result) {
      wasmModule = result.module;
      return go.run(result.instance);
    }).then(fail, fail);
  }).finally(function () {
    try {
      delete globalThis.rootwellWasmReady;
    } catch {
      // The one-shot callback has no file or network capability.
    }
  });

  // One engine for the page. One that did not come is fetched anew at the
  // next call: a line that broke then needs no reload.
  function engine() {
    if (!started) {
      started = start();
      started.catch(function () { started = null; });
    }
    return started;
  }

  Object.defineProperty(globalThis, "rootwellEngine", {
    configurable: false,
    enumerable: false,
    writable: false,
    value: engine
  });
})();
