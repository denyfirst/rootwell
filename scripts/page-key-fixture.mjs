// The page key for the page tests: the real page-key.js in a browser of its own,
// so that every test sends and checks what a page really sends.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { webcrypto } from "node:crypto";

export const source = fs.readFileSync(new URL("../cmd/rootwelld/auth/page-key.js", import.meta.url), "utf8");
export const shape = /^[A-Za-z0-9_-]{43}$/;

// Storage is what a browser keeps for one address.
export class Storage {
  constructor(values = {}) { this.values = new Map(Object.entries(values)); }
  getItem(name) { return this.values.has(name) ? this.values.get(name) : null; }
  setItem(name, value) { this.values.set(name, String(value)); }
}

// pageFor is rootwellPage on a page of that browser. Without localStorage, as
// where a browser keeps nothing, give null.
export function pageFor(localStorage = new Storage(), crypto = webcrypto) {
  const context = { btoa, crypto, Uint8Array };
  Object.defineProperty(context, "localStorage", localStorage ? { value: localStorage } :
    { get() { throw new Error("SecurityError: storage is off"); } });
  vm.createContext(context);
  vm.runInContext(source, context, { filename: "page-key.js" });
  return context.rootwellPage;
}

// checkHeaders checks what Rootwell asks of every request: the page header, and
// the key of the page that sent it.
export function checkHeaders(page, options) {
  const headers = { ...options.headers }, own = { ...page.headers(options.body !== undefined) };
  assert.equal(headers["X-Rootwell-Request"], "1");
  assert.match(headers["X-Rootwell-Page-Key"], shape);
  assert.deepEqual(headers, own, "a request carries the page's headers, and says JSON when it has a body");
}
