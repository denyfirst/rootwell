import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

// The page's engine loader with the real engine: nothing is fetched until a
// page asks, everybody who asks gets the one engine, and one that did not
// come is fetched again at the next call (ADR 0129).
const [wasmPath, runtimePath] = process.argv.slice(2);
if (!wasmPath || !runtimePath) throw new Error("usage: node test-engine-loader.mjs <wasm> <wasm_exec.js>");
const source = fs.readFileSync(new URL("../web/workbench/wasm-loader.js", import.meta.url), "utf8");
const runtime = fs.readFileSync(runtimePath, "utf8");
const wasm = fs.readFileSync(wasmPath);

// A page of its own, with only what the loader and Go's runtime use. Each
// fetch is answered by the next of answers.
function page(answers, prepare = "") {
  const fetches = [];
  const limits = [];
  const window = vm.createContext({ crypto, performance, TextEncoder, TextDecoder, setTimeout, clearTimeout, queueMicrotask,
    AbortSignal: { timeout: (ms) => { limits.push(ms); return AbortSignal.timeout(ms); } },
    fetch: async (url, options) => { fetches.push({ url, options }); return answers.shift()(); } });
  vm.runInContext(prepare, window);
  vm.runInContext(runtime, window, { filename: runtimePath });
  vm.runInContext(source, window, { filename: "wasm-loader.js" });
  return { window, fetches, limits };
}
const answer = (status) => () => new Response(wasm, { status, headers: { "Content-Type": "application/wasm" } });
const whole = answer(200);
const broken = () => { throw new TypeError("Failed to fetch"); };
const refused = answer(403);
const unavailable = { message: "Rootwell local engine unavailable" };

{
  const { window, fetches, limits } = page([whole]);
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(fetches.length, 0, "a page that opens fetches no engine");
  assert.equal(window.rootwellWasmReady, undefined);
  const property = vm.runInContext(`Object.getOwnPropertyDescriptor(globalThis, "rootwellEngine")`, window);
  assert.equal(typeof property.value, "function");
  assert.deepEqual([property.writable, property.configurable, property.enumerable], [false, false, false], "nothing can take its place");

  const [first, second] = await Promise.all([window.rootwellEngine(), window.rootwellEngine()]);
  assert.equal(first, second, "two who ask at once get the same engine");
  assert.equal(await window.rootwellEngine(), first, "and so does a later one");
  assert.equal(fetches.length, 1, "it is fetched once");
  const { url, options } = fetches[0];
  assert.equal(url, "rootwell.wasm");
  assert.deepEqual([options.cache, options.credentials, options.redirect], ["no-cache", "same-origin", "error"]);
  assert.ok(options.signal instanceof AbortSignal, "a line that hangs ends");
  // Not before the server gives up: a slow line needs its minutes (ADR 0127).
  const [, minutes] = /downloadTime\s*=\s*(\d+) \* time\.Minute/.exec(fs.readFileSync(new URL("../cmd/rootwelld/static.go", import.meta.url), "utf8"));
  assert.deepEqual(limits, [Number(minutes) * 60 * 1000]);
  assert.ok(Object.isFrozen(first));
  assert.equal(Object.prototype.toString.call(first.module), "[object WebAssembly.Module]");
  assert.equal(first.maxBytes, 16 * 1024 * 1024);
  assert.equal(JSON.parse(first.explore(new Uint8Array([1, 2, 3]))).ok, false, "it answers");
  assert.equal(window.rootwellWasmReady, undefined, "its one-shot callback is gone");
}
// A line that breaks, or an answer that refuses, whatever it carries: the
// next call tries again, also one made as soon as the first has failed. A
// browser that cannot compile the engine as it arrives does the same.
for (const prepare of ["", "delete WebAssembly.instantiateStreaming;"]) {
  const { window, fetches } = page([broken, refused, whole], prepare);
  await assert.rejects(window.rootwellEngine(), unavailable);
  const engine = await window.rootwellEngine().catch((failure) => {
    assert.equal(failure.message, unavailable.message);
    return window.rootwellEngine();
  });
  assert.equal(fetches.length, 3);
  assert.equal(typeof engine.analyze, "function");
  assert.equal(await window.rootwellEngine(), engine);
  assert.equal(fetches.length, 3);
}
{
  // An engine that offers a page what only a worker may hold is refused, at
  // every try (audit RW-20, ADR 0106).
  const { window } = page([whole, whole]);
  window.rootwellReadFile = () => {};
  await assert.rejects(window.rootwellEngine(), unavailable);
  await assert.rejects(window.rootwellEngine(), unavailable);
}

console.log("A page fetches its engine once it is needed, once, and again if it did not come.");
process.exit(0);
