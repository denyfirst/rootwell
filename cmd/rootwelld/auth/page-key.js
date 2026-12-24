"use strict";

// The page key: 32 random bytes this browser makes for Rootwell once and keeps
// in the storage of this address. Every request carries it beside the session
// cookie, and Rootwell answers only to both. Browsers send a cookie to every
// port of localhost, so another program there may receive the cookie; storage
// is kept apart by port, so it cannot read this. The key alone opens nothing.
(() => {
  const place = "rootwell-page-key";
  const shape = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
  // The key while the browser keeps nothing for this address.
  let unkept = "";

  function read() {
    try {
      const value = globalThis.localStorage.getItem(place);
      return typeof value === "string" && shape.test(value) ? value : "";
    } catch {
      return "";
    }
  }

  // key reads the storage each time, so every tab uses the same one.
  function key() {
    const kept = read();
    if (kept) return kept;
    if (!unkept) {
      const bytes = globalThis.crypto.getRandomValues(new Uint8Array(32));
      unkept = btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    }
    try {
      globalThis.localStorage.setItem(place, unkept);
    } catch {
      // kept() tells the sign-in page.
    }
    return read() || unkept;
  }

  // headers are what Rootwell asks of every request a page makes; json says
  // that the request has a body.
  function headers(json) {
    const all = { "X-Rootwell-Request": "1", "X-Rootwell-Page-Key": key() };
    if (json) all["Content-Type"] = "application/json";
    return all;
  }

  // kept says whether the key will be there on the next page.
  function kept() {
    key();
    return read() !== "";
  }

  Object.defineProperty(globalThis, "rootwellPage", { value: Object.freeze({ headers, kept }), configurable: false, writable: false });
})();
