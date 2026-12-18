"use strict";

(function () {
  // Functions only a one-shot worker may hold: the page's engine offers none
  // of them, and the page does not start if it does (audit RW-20).
  const workerOnly = ["rootwellReadFile", "rootwellUnlockKey", "rootwellPrivateInspect", "rootwellPrivateExport",
    "rootwellPFXInspect", "rootwellPFXOutput", "rootwellPFXImport", "rootwellCSROperate", "rootwellCertificateKeyMatch"];
  const ready = new Promise(function (resolve, reject) {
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
      redirect: "error"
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
  });

  Object.defineProperty(globalThis, "rootwellWorkbenchReady", {
    configurable: false,
    enumerable: false,
    writable: false,
    value: ready.finally(function () {
      try {
        delete globalThis.rootwellWasmReady;
      } catch {
        // The one-shot callback has no file or network capability.
      }
    })
  });
})();
