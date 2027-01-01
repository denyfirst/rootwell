// Drives the sign-in, setup and Account pages' real scripts (auth.js, qr.js, codes.js,
// fresh.js) against a stand-in DOM and server, and checks what they send and
// show.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { Storage, checkHeaders, pageFor } from "./page-key-fixture.mjs";

const read = (path) => fs.readFileSync(new URL(path, import.meta.url), "utf8");
const scripts = {
  auth: read("../cmd/rootwelld/auth/auth.js"),
  qr: read("../cmd/rootwelld/auth/qr.js"),
  fresh: read("../web/workbench/fresh.js"),
  passkey: read("../cmd/rootwelld/auth/passkey.js"),
  codes: read("../cmd/rootwelld/auth/codes.js"),
};
for (const [name, source] of Object.entries(scripts)) {
  assert.doesNotMatch(source, /innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage|console\.|sendBeacon|eval\(|new Function/, name);
}

// What is hidden stays hidden whatever else its class says.
assert.match(read("../web/workbench/rootwell.css"), /\n\[hidden\] \{ display: none !important; \}\n/);

const secrets = /an account password for testing|aaaaaa-bbbbbb|123456|abcd-efgh/;
const json = (status, value) => new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json" } });
const empty = (status) => new Response(null, { status });
const text = (status, body) => new Response(body, { status, headers: { "content-type": "text/plain; charset=utf-8" } });
const rows = Array.from({ length: 21 }, (_, y) => Array.from({ length: 21 }, (_, x) => ((x * y + x) % 3 === 0 ? "1" : "0")).join(""));
const key = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const codes = Array.from({ length: 10 }, (_, i) => "abcd-efgh-ijkl-mn" + "234567ab".slice(i % 8, i % 8 + 1) + "q");

class Node {
  constructor(tag, id) {
    Object.assign(this, { tag, id, value: "", hidden: false, disabled: false, textContent: "", children: [], attributes: {}, dataset: {}, listeners: {}, className: "" });
  }
  addEventListener(name, fn) { (this.listeners[name] ??= []).push(fn); }
  async fire(name, event = {}) {
    for (const fn of this.listeners[name] || []) await fn({ preventDefault() {}, stopPropagation() {}, key: event.key, ...event });
  }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  replaceChildren(...nodes) { this.children = nodes; }
  append(...nodes) { this.children.push(...nodes); }
  appendChild(node) { this.children.push(node); return node; }
  remove() {}
  focus(options) { this.focused = true; this.focusOptions = options; }
  scrollIntoView(options) { this.scrolledTo = options; }
  click() { this.clicked = true; }
  querySelectorAll() { return this.buttons || []; }
}

// typeIn puts text in a field as typing, pasting or autofill does: the value
// changes, then the field hears "input".
const typeIn = (node, value, inputType = "insertText") => { node.value = value; return node.fire("input", { inputType }); };

// ── The six boxes for a code from the phone (codes.js) ─────────────────────
{
  const attach = (options = {}) => {
    const context = {};
    context.globalThis = context;
    vm.createContext(context);
    vm.runInContext(scripts.codes, context, { filename: "codes.js" });
    assert.equal(Object.isFrozen(context.rootwellCodes), true);
    const input = new Node("input");
    const box = new Node("div");
    const toggle = options.toggle ? new Node("button") : undefined;
    const sent = [];
    input.form = { requestSubmit: () => sent.push(input.value) };
    const field = context.rootwellCodes.attach(input, box, { ...options, toggle });
    return { input, box, toggle, field, sent };
  };

  // Sign-in and the dialog: the sixth digit goes, a letter takes a recovery code.
  const signIn = attach({ auto: true, recovery: true, toggle: true });
  const { input, box, toggle, field, sent } = signIn;
  assert.deepEqual([field.mode, box.dataset.mode, box.dataset.filled, input.inputMode, input.value], ["phone", "phone", "0", "numeric", ""]);
  assert.equal(toggle.textContent, "Use a recovery code");
  await typeIn(input, "12");
  assert.deepEqual([input.value, box.dataset.filled, sent.length], ["12", "2", 0]);
  await typeIn(input, "123-45 ", "insertText");
  assert.deepEqual([input.value, box.dataset.filled, field.mode, sent.length], ["12345", "5", "phone", 0], "a dash or space is dropped, not taken as a recovery code");
  await typeIn(input, "123456");
  assert.deepEqual([input.value, box.dataset.filled, sent], ["123456", "6", ["123456"]], "the sixth digit sends the form");
  await typeIn(input, "123456", "deleteContentBackward");
  assert.equal(sent.length, 1, "never while deleting");
  await typeIn(input, "12345678901234567890", "insertFromPaste");
  assert.deepEqual([input.value, sent.at(-1), sent.length], ["123456", "123456", 2], "a longer paste keeps its first six digits");
  await typeIn(input, "١٢٣٤٥٦");
  assert.deepEqual([input.value, box.dataset.filled, field.mode], ["", "0", "phone"], "only the digits 0 to 9 count");
  await typeIn(input, " ab");
  assert.deepEqual([field.mode, box.dataset.mode, input.value, box.dataset.filled, input.inputMode], ["recovery", "recovery", "ab", "0", "text"], "a letter turns to a recovery code, keeping what was typed");
  assert.equal(toggle.textContent, "Use the code from your phone");
  await typeIn(input, "abcd-efgh-ijkl-mnop");
  assert.deepEqual([input.value, box.dataset.filled, sent.length], ["abcd-efgh-ijkl-mnop", "0", 2], "a recovery code is left as typed and never goes by itself");
  await typeIn(input, "<img src=x onerror=alert(1)>");
  assert.equal(input.value, "<img src=x onerror=alert(1)>", "a field value, never markup");
  field.clear();
  assert.deepEqual([input.value, field.mode], ["", "recovery"], "clear keeps a recovery code a recovery code");
  field.reset();
  assert.deepEqual([input.value, field.mode, box.dataset.mode, input.inputMode, toggle.textContent], ["", "phone", "phone", "numeric", "Use a recovery code"]);
  input.focused = false;
  await toggle.fire("click");
  assert.deepEqual([field.mode, input.value, input.focused], ["recovery", "", true], "the switch takes a recovery code");
  await typeIn(input, "123456");
  assert.deepEqual([input.value, sent.length], ["123456", 2], "digits in a recovery field stay as typed and do not send");
  await toggle.fire("click");
  assert.deepEqual([field.mode, input.value, box.dataset.filled], ["phone", "", "0"], "and back to the boxes, emptied");
  // Without a form, or without requestSubmit, the sixth digit only fills the boxes.
  delete input.form;
  await typeIn(input, "654321");
  assert.deepEqual([box.dataset.filled, sent.length], ["6", 2]);

  // Setting up a phone: digits only, and the sixth one sends as well.
  const phone = attach({ auto: true });
  await typeIn(phone.input, "12ab34");
  assert.deepEqual([phone.input.value, phone.field.mode, phone.sent.length], ["1234", "phone", 0], "a letter is dropped where no recovery code is taken, and four digits stay");
  await typeIn(phone.input, "123456");
  assert.deepEqual([phone.box.dataset.filled, phone.sent], ["6", ["123456"]], "the sixth digit sends the phone's first code");
  // Without auto the boxes only fill.
  const setup = attach();
  await typeIn(setup.input, "12ab34");
  assert.deepEqual([setup.input.value, setup.field.mode, setup.box.dataset.filled], ["1234", "phone", "4"], "a letter is dropped where no recovery code is taken");
  await typeIn(setup.input, "123456");
  assert.deepEqual([setup.box.dataset.filled, setup.sent.length], ["6", 0], "the sixth digit does not send");
  await typeIn(setup.input, "1".repeat(100000), "insertFromPaste");
  assert.equal(setup.input.value, "111111");
  // A switch is ignored where no recovery code is taken.
  const noSwitch = attach({ recovery: false, toggle: true });
  await noSwitch.toggle.fire("click");
  assert.equal(noSwitch.field.mode, "phone");
  assert.equal(noSwitch.toggle.textContent, "", "nothing is written on a switch it does not use");
}

// The Account page's sign-in summary starts with these hidden, and the script
// shows each one only once it has an answer to draw.
const startHidden = ["safety-pill", "safety-codes", "safety-passkeys", "safety-codes-go", "safety-passkeys-go"];
{
  const html = read("../cmd/rootwelld/auth/account.html");
  for (const id of startHidden) {
    const tag = html.match(new RegExp('<[a-z]+ [^>]*id="' + id + '"[^>]*>'));
    assert.ok(tag, id + " is on the Account page");
    assert.match(tag[0], / hidden>$/, id + " starts hidden");
  }
  // The summary sits beside the cards, inside the same page, and says only
  // what is so: the password and the phone code are asked at every sign-in.
  assert.match(html, /<aside class="account-side" aria-labelledby="safety-title">/);
  assert.match(html, /<small id="safety-phone">Asked at every sign-in.<\/small>/);
  assert.match(html, /from the last ten minutes\.<\/p>/);
  assert.doesNotMatch(html, /narrow-page/, "the Account page uses the full width");
  // On a narrow screen the summary comes first, as it is first in the page.
  assert.ok(html.indexOf('class="account-side"') < html.indexOf('class="stack account-main"'), "the summary comes before the cards");
}

function load(mode, server, { fresh = async () => true, credentials = null, hash = "", storage = new Storage(), account } = {}) {
  const rootwellPage = pageFor(storage);
  const replaced = [];
  const nodes = {};
  const $ = (id) => (nodes[id] ??= new Node("div", id));
  const requests = [];
  const redirects = [];
  const pageHandlers = {};
  const forms = ["password-form", "code-form", "setup-form", "phone-form"];
  for (const id of forms) $(id).buttons = [new Node("button")];
  $("code-form").hidden = true;
  // As the pages start them: hidden until the script has something to show.
  for (const id of ["phone-step", "codes-step", "lost-step", ...startHidden]) $(id).hidden = true;
  const body = new Node("body");
  body.dataset.mode = mode;
  // What the server says in the setup page once there is an account.
  if (account) body.dataset.account = account;
  const document = {
    body,
    getElementById: $,
    createElement: (tag) => new Node(tag),
    createElementNS: (_, tag) => new Node(tag),
    addEventListener() {},
  };
  const context = {
    rootwellPage,
    document, URL: { createObjectURL: () => "blob:x", revokeObjectURL() {} }, Blob,
    navigator: { clipboard: { writeText: async (value) => { context.copied = value; } }, ...(credentials ? { credentials } : {}) },
    ...(credentials ? { PublicKeyCredential: function PublicKeyCredential() {} } : {}),
    atob, btoa, Uint8Array, URLSearchParams,
    window: {
      location: { assign: (url) => redirects.push(url), reload: () => { redirects.push("reload"); }, hash, pathname: "/" + mode },
      history: { replaceState: (_, __, url) => { replaced.push(url); context.window.location.hash = ""; } },
      addEventListener: (name, fn) => { pageHandlers[name] = fn; },
    },
    AbortController, setTimeout: (fn, delay) => { assert.ok(delay <= 30000); return 0; }, clearTimeout() {},
    fetch: async (url, options) => {
      const sent = options.body ? JSON.parse(options.body) : undefined;
      requests.push({ url, method: options.method, body: sent, headers: { ...options.headers } });
      assert.equal(options.credentials, "same-origin");
      assert.equal(options.redirect, "error");
      checkHeaders(rootwellPage, options);
      return server(url, options.method, sent);
    },
  };
  context.globalThis = context;
  vm.createContext(context);
  vm.runInContext(scripts.qr, context, { filename: "qr.js" });
  vm.runInContext(scripts.passkey, context, { filename: "passkey.js" });
  vm.runInContext(scripts.codes, context, { filename: "codes.js" });
  context.rootwellFresh = fresh;
  vm.runInContext(scripts.auth, context, { filename: "auth.js" });
  // type puts text in a field as typing, pasting or autofill does: the value
  // changes, then the field hears "input".
  const type = (id, value, inputType = "insertText") => { $(id).value = value; return $(id).fire("input", { inputType }); };
  // openHere is a link opened in this page while it is open: only the fragment changes.
  const openHere = (fragment) => { context.window.location.hash = fragment; return pageHandlers.hashchange(); };
  return { $, body, requests, redirects, replaced, context, rootwellPage, pageHandlers, type, openHere, submit: (id) => $(id).fire("submit"), settle: () => new Promise((r) => setTimeout(r, 0)) };
}

function noSecrets(page) {
  assert.doesNotMatch(page.$("status").textContent, secrets);
}

// ── Whoever is signed in goes on, and a browser that keeps nothing is told ──
{
  const stage = (value) => (url, method) => {
    assert.deepEqual([url, method], ["/api/session", "GET"]);
    return json(200, { stage: value });
  };
  const link = "#code=aaaaaa-bbbbbb-cccccc-dddddd&name=ada";
  for (const [mode, value, hash, goes] of [["login", "ready", "", ["/certificates"]], ["login", "none", "", []],
    ["setup", "ready", "", ["/certificates"]], ["setup", "none", "", []], ["setup", "code", "", []]]) {
    const page = load(mode, stage(value), { hash });
    await page.settle();
    await page.settle();
    assert.deepEqual(page.redirects, goes, `${mode} at stage ${value}`);
  }
  // A setup link is there to be used, signed in or not.
  const linked = load("setup", () => { throw new Error("nothing is asked"); }, { hash: link });
  await linked.settle();
  assert.deepEqual([linked.requests.length, linked.redirects.length], [0, 0]);
  assert.equal(linked.$("setup-code").value, "aaaaaa-bbbbbb-cccccc-dddddd");

  // The browser keeps no data for the address: the next page would have no
  // page key. The page says so before a password or a setup code leaves it.
  const password = "an account password for testing";
  for (const [mode, form, fields] of [["login", "password-form", { name: "ada", password }],
    ["setup", "setup-form", { "setup-code": "aaaaaa-bbbbbb-cccccc-dddddd", name: "ada", password, confirm: password }]]) {
    const page = load(mode, stage("none"), { storage: null });
    await page.settle();
    for (const [id, value] of Object.entries(fields)) page.$(id).value = value;
    await page.submit(form);
    assert.deepEqual(page.requests.map((r) => r.method), ["GET"], `${mode} sends nothing`);
    assert.match(page.$("status").textContent, /^This browser keeps no data for this address, .* Allow site data for it, then reload this page\.$/);
  }
}

// ── Sign in: the password, then the phone code ─────────────────────────────
{
  let codeAnswer = empty(401);
  const page = load("login", (url, method) => {
    if (url === "/api/session" && method === "GET") return json(200, { stage: "none" });
    if (url === "/api/session" && method === "POST") return empty(204);
    if (url === "/api/session/code") return codeAnswer;
    if (url === "/api/session" && method === "DELETE") return empty(204);
    throw new Error("unexpected " + url);
  });
  await page.settle();
  page.$("name").value = "not a name";
  page.$("password").value = "an account password for testing";
  await page.submit("password-form");
  assert.equal(page.requests.length, 1, "a malformed name is refused before anything is sent");
  assert.equal(page.$("password").value, "", "the password field is emptied");
  page.$("name").value = " ada ";
  page.$("password").value = "an account password for testing";
  await page.submit("password-form");
  assert.deepEqual(page.requests.at(-1), { url: "/api/session", method: "POST", body: { name: "ada", password: "an account password for testing" },
    headers: { ...page.rootwellPage.headers(true) } });
  assert.equal(page.$("password-form").hidden, true);
  assert.equal(page.$("code-form").hidden, false);
  assert.equal(page.$("code").focused, true);
  page.$("code").value = "123456";
  await page.submit("code-form");
  assert.deepEqual(page.requests.at(-1).body, { code: "123456" });
  assert.equal(page.$("status").textContent, "That code does not match.");
  assert.equal(page.$("code").value, "");
  noSecrets(page);
  codeAnswer = text(429, "Too many tries.");
  page.$("code").value = "123456";
  await page.submit("code-form");
  assert.match(page.$("status").textContent, /Too many tries/);
  codeAnswer = text(401, "Too many wrong codes. Sign in again.");
  page.$("code").value = "123456";
  await page.submit("code-form");
  assert.equal(page.$("code-form").hidden, true, "five wrong codes go back to the password");
  assert.equal(page.$("password-form").hidden, false);
  assert.match(page.$("status").textContent, /Sign in again/);
  await page.submit("password-form");
  codeAnswer = empty(204);
  page.$("code").value = "123456";
  await page.submit("code-form");
  assert.deepEqual(page.redirects, ["/certificates"]);
}
// ── Sign in with a recovery code: how many are left, before going on ───────
for (const [left, says, tone, next] of [
  [9, "9 recovery codes are left.", "notice info", /Each one works once\. Make new codes before they run out\. .*Move to a new phone/],
  [2, "2 recovery codes are left.", "notice weak", /Each one works once/],
  [1, "1 recovery code is left.", "notice weak", /Each one works once/],
  [0, "No recovery code is left.", "notice bad", /^Make new codes now\. .*needs a setup link from the server\.$/],
]) {
  const page = load("login", (url, method) => {
    if (url === "/api/session" && method === "GET") return json(200, { stage: "code" });
    if (url === "/api/session/code") return json(200, { recovery_left: left });
    throw new Error("unexpected " + url);
  });
  await page.settle();
  page.$("recovery-step").hidden = true;
  await page.type("code", "abcd-efgh-ijkl-mnop");
  await page.submit("code-form");
  assert.deepEqual(page.redirects, [], "the page stays to say how many codes are left");
  assert.equal(page.$("code-form").hidden, true);
  assert.equal(page.$("recovery-step").hidden, false);
  assert.equal(page.$("title").textContent, "You used a recovery code");
  assert.equal(page.$("recovery-left").textContent, says);
  assert.equal(page.$("recovery-left").className, tone);
  assert.match(page.$("recovery-next").textContent, next);
  assert.equal(page.$("recovery-new").focused, true, "Make new codes is the next step");
  assert.equal(page.$("code").value, "");
  noSecrets(page);
}
for (const answer of [json(200, { recovery_left: 11 }), json(200, { recovery_left: -1 }), json(200, { recovery_left: "3" }),
  json(200, { recovery_left: 2.5 }), json(200, {}), json(200, null), text(200, "3")]) {
  // An answer of another shape still signed in: the page goes on, saying nothing.
  const page = load("login", (url, method) => {
    if (url === "/api/session" && method === "GET") return json(200, { stage: "code" });
    if (url === "/api/session/code") return answer;
    throw new Error("unexpected " + url);
  });
  await page.settle();
  page.$("recovery-step").hidden = true;
  await page.type("code", "abcd-efgh-ijkl-mnop");
  await page.submit("code-form");
  assert.deepEqual(page.redirects, ["/certificates"]);
  assert.equal(page.$("recovery-step").hidden, true);
  assert.equal(page.$("recovery-left").textContent, "");
}
{
  // Reloading after the password goes straight to the code.
  const page = load("login", () => json(200, { stage: "code" }));
  await page.settle();
  await page.settle();
  assert.equal(page.$("code-form").hidden, false);
}
{
  // The code in six boxes: short of six digits nothing is sent, the sixth
  // digit signs in by itself, and a letter takes a recovery code.
  let codeAnswer = text(401, "That code does not match.");
  const page = load("login", (url, method) => {
    if (url === "/api/session" && method === "GET") return json(200, { stage: "code" });
    if (url === "/api/session/code") return codeAnswer;
    if (url === "/api/session" && method === "POST") return empty(204);
    if (url === "/api/session" && method === "DELETE") return empty(204);
    throw new Error("unexpected " + url);
  });
  await page.settle();
  const sent = () => page.requests.filter((r) => r.url === "/api/session/code").length;
  assert.deepEqual([page.$("code-boxes").dataset.mode, page.$("code").inputMode, page.$("code-switch").textContent], ["phone", "numeric", "Use a recovery code"]);
  await page.type("code", "12345");
  page.$("code").focused = false;
  await page.submit("code-form");
  assert.equal(sent(), 0, "five digits are not sent: they would spend a try");
  assert.equal(page.$("status").textContent, "Enter the six digits your phone shows.");
  assert.equal(page.$("code").focused, true);
  assert.deepEqual([page.$("code").value, page.$("code-boxes").dataset.filled], ["12345", "5"], "the digits stay to be finished");
  await page.type("code", "");
  await page.submit("code-form");
  assert.equal(page.$("status").textContent, "Enter the code your phone shows.");
  await page.type("code", "1");
  assert.equal(page.$("status").textContent, "", "typing again clears the last message");
  page.$("code").form = { requestSubmit: () => page.submit("code-form") };
  await page.type("code", "123456", "insertFromPaste");
  await page.settle();
  assert.deepEqual(page.requests.at(-1).body, { code: "123456" }, "the sixth digit signs in");
  assert.equal(page.$("status").textContent, "That code does not match.");
  assert.deepEqual([page.$("code").value, page.$("code-boxes").dataset.filled], ["", "0"], "a wrong code empties the boxes");
  await page.$("code-switch").fire("click");
  assert.equal(page.$("code-boxes").dataset.mode, "recovery");
  await page.submit("code-form");
  assert.equal(page.$("status").textContent, "Enter one of your recovery codes.");
  assert.equal(sent(), 1);
  await page.type("code", "abcd-efgh-ijkl-mnop");
  await page.submit("code-form");
  assert.deepEqual(page.requests.at(-1).body, { code: "abcd-efgh-ijkl-mnop" });
  assert.equal(page.$("code-boxes").dataset.mode, "recovery", "a wrong recovery code is typed again as one");
  noSecrets(page);
  // Back at the password, nothing typed is kept; the next code step starts
  // with the six boxes again.
  codeAnswer = text(401, "Too many wrong codes. Sign in again.");
  await page.type("code", "abcd-efgh-ijkl-mnop");
  await page.submit("code-form");
  assert.equal(page.$("password-form").hidden, false);
  assert.equal(page.$("code").value, "");
  page.$("name").value = "ada";
  page.$("password").value = "an account password for testing";
  await page.submit("password-form");
  assert.equal(page.$("code-form").hidden, false);
  assert.deepEqual([page.$("code-boxes").dataset.mode, page.$("code").value, page.$("code-switch").textContent], ["phone", "", "Use a recovery code"]);
  // Use another name forgets a code typed and not sent.
  await page.type("code", "123");
  await page.$("start-over").fire("click");
  assert.deepEqual([page.$("password-form").hidden, page.$("code").value], [false, ""]);
}

// ── Setup link: the code, and for a reset the name, come in the fragment ───
{
  const server = (url) => { throw new Error("unexpected " + url); };
  const plain = load("setup", server);
  assert.deepEqual(plain.replaced, [], "without a fragment the address stays");
  assert.equal(plain.$("setup-code").value, "");

  const first = load("setup", server, { hash: "#code=aaaaaa-bbbbbb-cccccc-dddddd" });
  assert.deepEqual(first.replaced, ["/setup"], "the fragment leaves the address bar and the history");
  assert.equal(first.$("setup-code").value, "aaaaaa-bbbbbb-cccccc-dddddd");
  assert.equal(first.$("setup-code-note").textContent, "Filled in from your link");
  assert.equal(first.$("name").value, "");
  assert.equal(first.$("name").focused, true);
  assert.equal(first.$("title").textContent, "", "the first account keeps its title");

  const reset = load("setup", server, { hash: "#code=aaaaaa-bbbbbb-cccccc-dddddd&name=ada" });
  assert.equal(reset.$("name").value, "ada");
  assert.equal(reset.$("title").textContent, "Choose a new password");
  assert.match(reset.$("setup-intro").textContent, /replaces the password and the phone of ada\./);
  assert.equal(reset.$("password").focused, true);

  for (const hash of ["#code=<b>x</b>", "#code=AAAAAA-BBBBBB-CCCCCC-DDDDDD", "#code=aaaaaa-bbbbbb-cccccc", "#name=ada", "#code=aaaaaa-bbbbbb-cccccc-dddddd-eeeeee"]) {
    const page = load("setup", server, { hash });
    assert.deepEqual(page.replaced, ["/setup"], hash + ": the fragment is removed all the same");
    assert.equal(page.$("setup-code").value, "", hash + ": nothing malformed is filled in");
    assert.equal(page.$("name").value, "", hash);
    assert.equal(page.$("setup-code-note").textContent, "", hash);
  }
  const odd = load("setup", server, { hash: "#code=aaaaaa-bbbbbb-cccccc-dddddd&name=not%20a%20name" });
  assert.equal(odd.$("setup-code").value, "aaaaaa-bbbbbb-cccccc-dddddd");
  assert.equal(odd.$("name").value, "", "a malformed name is not filled in");
  assert.equal(odd.$("title").textContent, "");

  // A link opened where the page is open already (ADR 0131): the page loads
  // again, with the link in the address for it to read.
  const code = "aaaaaa-bbbbbb-cccccc-dddddd";
  for (const [account, fragment] of [[undefined, "#code=" + code], [undefined, "#code=" + code + "&name=ada"], ["made", "#code=" + code + "&name=ada"], ["made", "#code=" + code], ["made", "#lost"]]) {
    const page = load("setup", () => json(200, { stage: "none" }), { account });
    await page.settle();
    page.openHere(fragment);
    assert.deepEqual([page.redirects, page.replaced, page.context.window.location.hash], [["reload"], [], fragment], fragment);
  }
  // Anything else that comes there only leaves the address.
  for (const fragment of ["#code=<b>x</b>", "#code=aaaaaa", "#name=ada", "#other"]) {
    const page = load("setup", () => json(200, { stage: "none" }));
    page.openHere(fragment);
    assert.deepEqual([page.redirects, page.replaced], [[], ["/setup"]], fragment);
    page.openHere("");
    assert.deepEqual([page.redirects, page.replaced], [[], ["/setup"]], "an empty one is nothing");
  }

  // The whole link in the field, as it is copied from the terminal, or the part
  // of it after the #.
  for (const [pasted, name] of [
    ["https://localhost:4180/setup#code=" + code, ""], ["  https://rootwell.lan:4180/setup#code=" + code + "  ", ""], ["code=" + code, ""],
    ["https://localhost:4180/setup#code=" + code + "&name=ada", "ada"], ["https://localhost:4180/setup#code=" + code + "&name=a%20b", ""],
  ]) {
    const page = load("setup", () => json(200, { stage: "none" }));
    await page.type("setup-code", pasted, "insertFromPaste");
    assert.deepEqual([page.$("setup-code").value, page.$("name").value, page.$("setup-code-note").textContent], [code, name, "Filled in from your link"], pasted);
    assert.equal(page.$("title").textContent, name ? "Choose a new password" : "", pasted);
    assert.equal(page.$(name ? "password" : "name").focused, true, pasted + ": the next field is ready");
  }
  // What is no whole link stays as it was typed.
  for (const typed of [code, "aaaaaa-bbb", "https://localhost:4180/setup", "https://localhost:4180/setup#code=aaaaaa-bbbbbb", "code=<img src=x>"]) {
    const page = load("setup", () => json(200, { stage: "none" }));
    await page.type("setup-code", typed);
    assert.deepEqual([page.$("setup-code").value, page.$("name").value, page.$("setup-code-note").textContent], [typed, "", ""], typed);
  }
  // Both pages name the step of install.sh that ends the browser's warning, and
  // do not tell anybody to go past it: a false page would say the same.
  const installer = read("../scripts/install.sh");
  for (const page of ["login", "setup"]) {
    const text = read("../cmd/rootwelld/auth/" + page + ".html");
    const named = /The installer's step “([^”]+)” has one line for that\./.exec(text);
    assert.ok(named && installer.includes(`step 'ON YOUR OWN COMPUTER' "${named[1]}"`), page + " names a step that install.sh has");
    assert.doesNotMatch(text, /encrypted/, page);
  }
  // The page says where the code is, and has room for the longest link there is.
  const html = read("../cmd/rootwelld/auth/setup.html");
  const longest = "https://" + "a".repeat(253) + ":65535/setup#code=" + code + "&name=" + "a".repeat(64);
  assert.ok(Number(/id="setup-code"[^>]* maxlength="(\d+)"/.exec(html)[1]) >= longest.length, "the field takes the whole link");
  assert.match(html, /Setup link<span class="muted" id="setup-code-note">Or only its code, after code=<\/span>/);
}

// ── Setup where there is an account: the page leads to signing in ──────────
const serverLine = (name) => "cd /etc/rootwell && sudo docker compose stop rootwell && sudo docker compose run --rm maintenance setup-code /data /key/instance.key" + name + "; sudo docker compose up -d rootwell";
{
  // The page holds both, and the style sheet shows one: which, the server says
  // in the body's tag, so the wrong one never shows for a moment.
  const html = read("../cmd/rootwelld/auth/setup.html");
  const css = read("../web/workbench/rootwell.css");
  assert.match(html, /<body data-mode="setup">/, "the server adds what it knows to this tag (gate.go, setupPage)");
  assert.match(html, /<div class="stack once-made" id="account-step">\s*<h1>Already set up<\/h1>/);
  assert.match(html, /<a class="btn btn-block" href="\/login">Sign in<\/a>/);
  assert.match(html, /<div class="until-made" id="setup-step">/);
  assert.match(html, /<p class="meta center on-replace"><a href="\/login">Sign in instead<\/a><\/p>/);
  assert.match(html, /<div class="stack" id="lost-step" hidden>/);
  assert.ok(html.includes('id="setup-line">' + serverLine("").replaceAll("&&", "&amp;&amp;") + "</p>"), "the first account's line has no name");
  assert.ok(css.includes('body:not([data-account="made"]) .once-made, body[data-account="made"] .until-made, body:not([data-account="replace"]) .on-replace { display: none; }'));
  assert.match(read("../cmd/rootwelld/auth/login.html"), /<a href="\/setup#lost">A setup link from the server<\/a>/);
  // The page a browser meets first is the one that warned: it has the authority too.
  for (const page of ["login", "setup"]) assert.match(read("../cmd/rootwelld/auth/" + page + ".html"), /<a href="\/rootwell-ca\.pem">/, page);

  const none = () => json(200, { stage: "none" });
  const plain = load("setup", none, { account: "made" });
  await plain.settle();
  assert.deepEqual(plain.requests.map((r) => [r.method, r.url]), [["GET", "/api/session"]]);
  assert.deepEqual([plain.body.dataset.account, plain.$("setup-code").value, Boolean(plain.$("lost").open)], ["made", "", false]);
  const signedIn = load("setup", () => json(200, { stage: "ready" }), { account: "made" });
  await signedIn.settle();
  await signedIn.settle();
  assert.deepEqual(signedIn.redirects, ["/certificates"], "whoever is signed in goes on");

  // The first account's link, opened again, makes no second account. A link
  // whose name is damaged is no better: neither shows the form.
  for (const hash of ["#code=aaaaaa-bbbbbb-cccccc-dddddd", "#code=aaaaaa-bbbbbb-cccccc-dddddd&name=not%20a%20name", "#code=x&name=ada", "#name=ada"]) {
    const page = load("setup", none, { account: "made", hash });
    await page.settle();
    assert.equal(page.body.dataset.account, "made", hash);
    assert.deepEqual(page.replaced, ["/setup"], hash + ": the fragment is removed all the same");
    assert.deepEqual([page.$("setup-code").value, page.$("name").value, page.$("title").textContent], ["", "", ""], hash);
    assert.equal(page.requests.length, 1, hash + ": it asks who is signed in, as without a link");
  }
  // The link for this account shows the form, and asks for nothing first.
  const linked = load("setup", () => { throw new Error("nothing is asked"); }, { account: "made", hash: "#code=aaaaaa-bbbbbb-cccccc-dddddd&name=ada" });
  await linked.settle();
  assert.equal(linked.body.dataset.account, "replace");
  assert.deepEqual([linked.$("setup-code").value, linked.$("name").value, linked.$("title").textContent], ["aaaaaa-bbbbbb-cccccc-dddddd", "ada", "Choose a new password"]);
  assert.equal(linked.$("setup-line").textContent, serverLine(" ada"), "a new link for this account needs its name");
  assert.equal(linked.$("password").focused, true);

  // Without a link, the server's line shows once a name is typed: with
  // "ada; reboot" in it, it would be another line.
  let answer = text(401, "no");
  const lost = load("setup", (url) => (url === "/api/setup" ? answer : none()), { account: "made", hash: "#lost" });
  await lost.settle();
  assert.deepEqual([lost.$("lost").open, lost.$("lost-name").focused, lost.replaced], [true, true, ["/setup"]], "the sign-in page's link opens this part");
  assert.equal(lost.$("lost-step").hidden, true);
  for (const name of ["", " ", "ada; reboot", "ada$(id)", "-ada", "ada lovelace", "a".repeat(65), "ada&name=eve", "ада"]) {
    await lost.type("lost-name", "ada");
    assert.equal(lost.$("lost-step").hidden, false);
    await lost.type("lost-name", name);
    assert.deepEqual([lost.$("lost-step").hidden, lost.$("lost-line").textContent], [true, ""], JSON.stringify(name));
    await lost.$("lost-code").fire("click");
    assert.equal(lost.body.dataset.account, "made", JSON.stringify(name) + " opens no form");
  }
  await lost.type("lost-name", " Ada.L-1_x ");
  assert.deepEqual([lost.$("lost-step").hidden, lost.$("lost-line").textContent], [false, serverLine(" Ada.L-1_x")]);
  await lost.type("lost-name", "ada");
  await lost.$("lost-code").fire("click");
  assert.deepEqual([lost.body.dataset.account, lost.$("name").value, lost.$("title").textContent, lost.$("setup-code").focused], ["replace", "ada", "Choose a new password", true]);
  assert.match(lost.$("setup-intro").textContent, /^The setup code replaces the password and the phone of ada\./);
  assert.equal(lost.$("setup-code-note").textContent, "Or only its code, between code= and &name");
  // A code refused under another name gives the line for that name.
  for (const [id, value] of Object.entries({ "setup-code": "aaaaaa-bbbbbb-cccccc-dddddd", name: "grace", password: "an account password for testing", confirm: "an account password for testing" })) lost.$(id).value = value;
  await lost.submit("setup-form");
  assert.deepEqual([lost.$("setup-line").textContent, lost.$("setup-more").open], [serverLine(" grace"), true]);
  noSecrets(lost);
  // Before the first account there is none to have lost.
  const early = load("setup", none, { hash: "#lost" });
  await early.settle();
  assert.equal(Boolean(early.$("lost").open), false);
}

// ── Setup: the code, then the phone, then the recovery codes ───────────────
const notSaved = "The code was right, but Rootwell could not save it. The server's disk may be full: make room, then enter the code the phone shows now.";
{
  let setupAnswer = text(401, "no");
  let confirmAnswer = text(401, "That code does not match.");
  const page = load("setup", (url) => {
    if (url === "/api/session") return json(200, { stage: "none" });
    if (url === "/api/setup") return setupAnswer;
    if (url === "/api/setup/confirm") { assert.equal(page.$("phone-code").value, "", "the code leaves its field before it is sent"); return confirmAnswer; }
    if (url === "/setup") return text(200, '<body data-mode="setup">');
    throw new Error("unexpected " + url);
  });
  await page.settle();
  assert.deepEqual(page.requests.map((r) => [r.method, r.url]), [["GET", "/api/session"]], "the page asks once who is signed in");
  page.requests.length = 0;
  const fill = () => {
    page.$("setup-code").value = "aaaaaa-bbbbbb-cccccc-dddddd";
    page.$("name").value = "ada";
    page.$("password").value = "an account password for testing";
    page.$("confirm").value = "an account password for testing";
  };
  fill();
  page.$("confirm").value = "something else entirely here";
  await page.submit("setup-form");
  assert.equal(page.requests.length, 0, "differing passwords are caught on the page");
  fill();
  page.$("setup-code").value = "https://localhost:4180/setup#code=aaaaaa-bbbbbb and then some more that is no code";
  await page.submit("setup-form");
  assert.equal(page.requests.length, 0, "more than a code is caught on the page");
  assert.match(page.$("status").textContent, /^That is not a setup link or its code\. /);
  page.$("confirm").value = "something else entirely here";
  page.$("setup-code").value = "aaaaaa-bbbbbb-cccccc-dddddd";
  await page.submit("setup-form");
  assert.match(page.$("status").textContent, /differ/);
  fill();
  await page.submit("setup-form");
  assert.deepEqual(page.requests.find((r) => r.url === "/api/setup").body, { code: "aaaaaa-bbbbbb-cccccc-dddddd", name: "ada", password: "an account password for testing" });
  // A refused code points at the line that makes a new link, on this page,
  // and opens it: no command the person cannot run as typed.
  assert.equal(page.$("status").textContent, "That setup code does not work, or it has run out. Make a new link with the line under “No link, or it ran out?”.");
  assert.equal(page.$("setup-more").open, true, "the new-link line is opened");
  assert.equal(page.$("setup-line").textContent, "", "before the first account the line stays as the page has it, without a name");
  assert.doesNotMatch(page.$("status").textContent, /rootwelld|this name/);
  assert.equal(page.$("phone-step").hidden, true);
  noSecrets(page);
  // A link that comes while the form is on its way, or once the phone's key is on
  // the screen, takes neither away.
  const another = "#code=eeeeee-ffffff-gggggg-hhhhhh";
  page.$("setup-form").dataset.busy = "1";
  page.openHere(another);
  delete page.$("setup-form").dataset.busy;
  assert.deepEqual([page.redirects, page.replaced], [[], ["/setup"]], "the form on its way goes on");
  setupAnswer = json(200, { name: "ada", key, qr: rows });
  fill();
  await page.submit("setup-form");
  page.openHere(another);
  assert.deepEqual([page.redirects, page.replaced, page.$("phone-step").hidden], [[], ["/setup", "/setup"], false], "the phone's key stays on the screen");
  assert.equal(page.$("setup-step").hidden, true);
  assert.equal(page.$("phone-step").hidden, false);
  for (const id of ["password", "confirm", "setup-code"]) assert.equal(page.$(id).value, "", id + " is emptied");
  assert.equal(page.$("phone-key").textContent, "JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP");
  const qr = page.$("phone-qr");
  assert.equal(qr.attributes.viewBox, "-4 -4 29 29");
  assert.match(qr.children[0].attributes.d, /^(M\d+ \d+h\d+v1h-\d+z)+$/);
  page.$("phone-code").value = "12345";
  await page.submit("phone-form");
  assert.deepEqual(page.requests.map((r) => r.url), ["/api/setup", "/setup", "/api/setup"], "a code that is not six digits is not sent");
  assert.equal(page.$("phone-code").value, "12345", "the digits stay to be finished");
  page.$("phone-code").value = "123456";
  await page.submit("phone-form");
  assert.match(page.$("status").textContent, /does not match/);
  // A right code that could not be saved is not called a wrong one.
  confirmAnswer = text(503, "accounts unavailable");
  page.$("phone-code").value = "123456";
  await page.submit("phone-form");
  assert.equal(page.$("status").textContent, notSaved);
  assert.equal(page.$("phone-step").hidden, false);
  confirmAnswer = json(200, { recovery_codes: codes });
  // The sixth digit sends it, once, as signing in does.
  let going = null;
  page.$("phone-code").form = { requestSubmit: () => { assert.equal(going, null, "it goes once"); going = page.submit("phone-form"); } };
  const before = page.requests.length;
  await page.type("phone-code", "12ab");
  assert.deepEqual([page.$("phone-code").value, page.$("phone-boxes").dataset.mode], ["12", "phone"], "no recovery code is taken here");
  await page.type("phone-code", "12345");
  assert.deepEqual([going, page.requests.length], [null, before], "five digits stay");
  await page.type("phone-code", "123456");
  // Return pressed on top of it sends nothing more.
  await page.submit("phone-form");
  await going;
  assert.equal(page.$("status").textContent, "", "nor does it say anything");
  assert.deepEqual([page.requests.length, page.requests.at(-1).url, page.requests.at(-1).body], [before + 1, "/api/setup/confirm", { code: "123456" }], "the sixth digit confirms the phone");
  assert.equal(page.$("phone-step").hidden, true);
  assert.equal(page.$("codes-step").hidden, false);
  assert.deepEqual(page.$("codes").children.map((li) => li.textContent), codes);
  await page.$("codes-copy").onclick();
  assert.match(page.context.copied, /^Rootwell recovery codes for ada\n/);
  assert.deepEqual(page.context.copied.split("\n").filter((line) => /^[a-z2-7]{4}(-[a-z2-7]{4}){3}$/.test(line)), codes, "every code is copied");
  // Leaving forgets the phone key, its QR code and the recovery codes.
  page.pageHandlers.pagehide();
  assert.equal(page.$("phone-key").textContent, "", "the phone key is forgotten on leaving");
  assert.equal(page.$("phone-qr").children.length, 0, "the QR code is forgotten on leaving");
  assert.equal(page.$("codes").children.length, 0, "the recovery codes are forgotten on leaving");
  assert.equal(page.$("codes-copy").onclick, null, "Copy forgets the codes on leaving");
  assert.equal(page.$("codes-download").onclick, null, "Download forgets the codes on leaving");
  assert.equal(page.$("codes-step").hidden, true);
}
{
  // A reset link's refused code names the account it was for; a code spent
  // or replaced while the phone was being added says so the same way.
  let confirmAnswer = empty(500);
  const page = load("setup", (url) => {
    if (url === "/api/setup") return page.$("password").value === "first try for the reset" ? text(401, "no") : json(200, { name: "ada", key, qr: rows });
    if (url === "/api/setup/confirm") return confirmAnswer;
    if (url === "/setup") return text(200, '<body data-mode="setup">');
    throw new Error("unexpected " + url);
  }, { hash: "#code=aaaaaa-bbbbbb-cccccc-dddddd&name=ada" });
  page.$("password").value = page.$("confirm").value = "first try for the reset";
  await page.submit("setup-form");
  assert.equal(page.$("status").textContent, "That setup code does not work for ada, or it has run out. Make a new link with the line under “No link, or it ran out?”.");
  page.$("setup-more").open = false;
  page.$("setup-code").value = "aaaaaa-bbbbbb-cccccc-dddddd";
  page.$("password").value = page.$("confirm").value = "an account password for testing";
  await page.submit("setup-form");
  assert.equal(page.$("phone-step").hidden, false);
  confirmAnswer = text(409, "spent");
  page.$("phone-code").value = "123456";
  await page.submit("phone-form");
  assert.equal(page.$("status").textContent, "That setup code no longer works. Make a new link with the line under “No link, or it ran out?”.");
  assert.equal(page.$("setup-more").open, true);
  assert.equal(page.$("setup-step").hidden, false);
}
{
  // Leaving empties what was typed, and a page the browser brings back from its
  // cache asks the server again.
  const page = load("setup", () => json(200, { stage: "none" }));
  const typed = ["setup-code", "password", "confirm", "phone-code"];
  for (const id of typed) page.$(id).value = "typed";
  page.pageHandlers.pagehide();
  assert.deepEqual(typed.map((id) => page.$(id).value), ["", "", "", ""]);
  page.pageHandlers.pageshow({ persisted: false });
  assert.deepEqual(page.redirects, []);
  page.pageHandlers.pageshow({ persisted: true });
  assert.deepEqual(page.redirects, ["reload"]);
}
{
  // An account that came to be meanwhile, here or in another browser: the page
  // loads again and leads to signing in, where the line it would show is one the
  // server refuses. Whether there is one, only the server knows.
  const link = "#code=aaaaaa-bbbbbb-cccccc-dddddd";
  const begin = async (hash = link, account) => {
    const state = { made: false, setup: json(200, { name: "ada", key, qr: rows }), confirm: () => { throw new Error("no answer"); } };
    const page = load("setup", (url) => {
      if (url === "/api/setup") return state.setup;
      if (url === "/api/setup/confirm") return state.confirm();
      if (url === "/setup") return text(200, state.made ? '<body data-mode="setup" data-account="made">' : '<body data-mode="setup">');
      return json(200, { stage: "none" });
    }, { hash, account });
    const start = async () => {
      page.$("name").value = "ada";
      page.$("password").value = page.$("confirm").value = "an account password for testing";
      await page.submit("setup-form");
    };
    const confirm = async () => { page.$("phone-code").value = "123456"; await page.submit("phone-form"); };
    page.$("password").focused = false;
    return { page, state, start, confirm };
  };
  {
    const { page, state, start } = await begin();
    state.setup = text(401, "no");
    state.made = true;
    await start();
    assert.deepEqual([page.redirects, page.$("status").textContent, Boolean(page.$("setup-more").open)], [["reload"], "", false]);
  }
  {
    // A form on its way goes once, however often it is sent.
    const { page, state, start } = await begin();
    let release;
    state.setup = new Promise((resolve) => { release = resolve; });
    const twice = [start(), page.submit("setup-form")];
    release(json(200, { name: "ada", key, qr: rows }));
    await Promise.all(twice);
    assert.deepEqual([page.requests.map((r) => r.url), page.$("phone-step").hidden], [["/api/setup"], false]);
  }
  {
    // The last step made the account and its answer was lost on the way.
    const { page, state, start, confirm } = await begin();
    await start();
    await confirm();
    assert.match(page.$("status").textContent, /did not go through/);
    assert.deepEqual(page.redirects, []);
    state.made = true;
    state.confirm = () => text(401, "Start the setup again.");
    await confirm();
    assert.deepEqual(page.redirects, ["/login#done=account"], "signing in says that the recovery codes were not shown");
  }
  {
    // The answer was lost and nothing was made: the setup begins again, with the
    // code it was begun with, which still works.
    const { page, state, start, confirm } = await begin();
    await start();
    await confirm();
    state.confirm = () => text(401, "Too many wrong codes. Start the setup again.");
    await confirm();
    assert.deepEqual([page.redirects, page.$("setup-step").hidden, page.$("phone-step").hidden], [[], false, true]);
    assert.equal(page.$("status").textContent, "Too many wrong codes, or the time ran out. Choose the password again.");
    assert.deepEqual([page.$("setup-code").value, page.$("setup-code-note").textContent, page.$("password").value, page.$("password").focused], ["aaaaaa-bbbbbb-cccccc-dddddd", "Filled in from your link", "", true]);
    // Five wrong codes alone ask nothing about an account.
    const plain = await begin();
    await plain.start();
    plain.state.confirm = () => text(401, "Too many wrong codes. Start the setup again.");
    await plain.confirm();
    assert.deepEqual(plain.page.requests.map((r) => r.url), ["/api/setup", "/api/setup/confirm"]);
    assert.equal(plain.page.$("password").focused, true);
    // A code that was spent leaves its field empty, and nothing says it came
    // from the link.
    const spent = await begin();
    await spent.start();
    spent.state.confirm = () => text(409, "spent");
    await spent.confirm();
    assert.deepEqual([spent.page.$("setup-code").value, spent.page.$("setup-code-note").textContent, spent.page.$("setup-code").focused], ["", "", true]);
    assert.match(spent.page.$("status").textContent, /^That setup code no longer works\./);
  }
  {
    // With an account from the start the page knows it, and asks nothing.
    const { page, state, start } = await begin(link + "&name=ada", "made");
    state.setup = text(401, "no");
    state.made = true;
    await start();
    assert.deepEqual([page.redirects, page.requests.map((r) => r.url)], [[], ["/api/setup"]]);
    assert.equal(page.$("setup-line").textContent, serverLine(" ada"));
  }
}
{
  // The account was saved, but this browser's session is gone: sign in.
  const page = load("setup", (url) => url === "/api/setup" ? json(200, { name: "ada", key, qr: rows }) : text(401, "The account is ready. Sign in again."));
  page.$("setup-code").value = "aaaaaa-bbbbbb-cccccc-dddddd";
  page.$("name").value = "ada";
  page.$("password").value = page.$("confirm").value = "an account password for testing";
  await page.submit("setup-form");
  page.$("phone-code").value = "123456";
  await page.submit("phone-form");
  assert.deepEqual(page.redirects, ["/login#done=account"]);
}
{
  // The sign-in page then says what went through, in its own words alone, and
  // takes it out of its address. What it does not know it does not say.
  const words = new Map([
    ["account", "The account is ready, but its recovery codes were not shown. Sign in, then make new ones on the Account page."],
    ["codes", "The recovery codes are replaced, but the new ones were not shown. Sign in, then make new ones on the Account page."],
    ["phone", "The new phone is in use. Sign in with the code it shows."],
    ["passkey-added", "The passkey is added. Sign in again."],
    ["passkey-removed", "The passkey is removed. Sign in again."],
  ]);
  for (const [change, says] of words) {
    const page = load("login", () => text(401, "sign in first"), { hash: "#done=" + change });
    assert.equal(page.$("status").textContent, says);
    assert.deepEqual(page.replaced, ["/login"]);
    await page.settle();
    assert.equal(page.$("status").textContent, says);
  }
  for (const hash of ["", "#done=", "#done=nothing", "#done=constructor", "#done=codes&x=1", "#codes", "#done=<b>codes"]) {
    const page = load("login", () => text(401, "sign in first"), { hash });
    assert.equal(page.$("status").textContent, "", hash);
    assert.deepEqual(page.replaced, hash ? ["/login"] : []);
  }
}
{
  // A QR that is not modules is refused, and nothing is drawn.
  const page = load("setup", () => json(200, { name: "ada", key, qr: ["0101", "x"] }));
  page.$("setup-code").value = "aaaaaa-bbbbbb-cccccc-dddddd";
  page.$("name").value = "ada";
  page.$("password").value = page.$("confirm").value = "an account password for testing";
  await page.submit("setup-form");
  assert.equal(page.$("phone-step").hidden, true);
  assert.match(page.$("status").textContent, /did not go through/);
}

// ── Account: a change that needs a fresh code asks once, then repeats ──────
{
  let asked = 0;
  const sent = [];
  const page = load("account", (url, method, body) => {
    if (url === "/api/session") return json(200, { stage: "ready", name: "ada", recovery_left: 4, fresh: false });
    sent.push(url);
    if (sent.filter((u) => u === url).length === 1) return text(428, "Enter a code from your phone first.");
    if (url === "/api/password") return empty(204);
    if (url === "/api/recovery-codes") return json(200, { recovery_codes: codes });
    if (url === "/api/phone") return json(200, { name: "ada", key, qr: rows });
    if (url === "/api/phone/confirm") return empty(204);
    throw new Error("unexpected " + url);
  }, { fresh: async () => { asked++; return true; } });
  await page.settle();
  await page.settle();
  assert.equal(page.$("account-name").textContent, "ada");
  // The line that makes a setup link for this account is ready to paste.
  assert.equal(page.$("lost-line").textContent, "cd /etc/rootwell && sudo docker compose stop rootwell && sudo docker compose run --rm maintenance setup-code /data /key/instance.key ada; sudo docker compose up -d rootwell");
  assert.equal(page.$("codes-left").textContent, "4 are left.");
  await page.$("codes-new").fire("click");
  assert.equal(asked, 1);
  assert.deepEqual(page.$("codes").children.map((li) => li.textContent), codes);
  assert.equal(page.$("codes-left").textContent, "10 are left.");
  await page.$("phone-start").fire("click");
  assert.equal(page.$("phone-step").hidden, false);
  // The sixth digit sends the new phone's first code too.
  let going = null;
  page.$("phone-code").form = { requestSubmit: () => { going = page.submit("phone-form"); } };
  await page.type("phone-code", "12345");
  assert.equal(going, null);
  await page.type("phone-code", "123456");
  assert.notEqual(going, null, "the sixth digit sends the new phone's code");
  await going;
  assert.match(page.$("status").textContent, /new phone/);
  page.$("password").value = "an account password for testing";
  page.$("next").value = page.$("confirm").value = "a different long test password";
  await page.submit("password-form");
  assert.deepEqual(page.redirects, ["/login"]);
  assert.equal(asked, 4);
  page.pageHandlers.pagehide();
  for (const id of ["password", "next", "confirm", "phone-code"]) assert.equal(page.$(id).value, "", id + " is emptied on leaving");
  assert.equal(page.$("codes").children.length, 0, "the new recovery codes are forgotten on leaving");
  assert.equal(page.$("phone-key").textContent, "", "the new phone key is forgotten on leaving");
}
{
  // The new phone: a code that could not be saved, a wrong one, one asked for
  // first, and a session that ended meanwhile. Only the last leaves the page.
  let confirmAnswer;
  const page = load("account", (url) => url === "/api/session" ? json(200, { stage: "ready", name: "ada", recovery_left: 4 }) :
    url === "/api/phone" ? json(200, { name: "ada", key, qr: rows }) : url === "/api/phone/confirm" ? confirmAnswer : json(200, { passkeys: [] }), { fresh: async () => false });
  await page.settle();
  await page.$("phone-start").fire("click");
  for (const [answer, says] of [
    [text(503, "accounts unavailable"), notSaved],
    [text(401, "That code does not match."), "That code does not match. Check the phone's clock, then enter the code it shows now."],
    [text(428, "Enter a code from your phone first."), "Nothing changed. That needs a code from your phone."],
    [text(409, "Start again: show the new key first."), "Start again with Move to a new phone."],
  ]) {
    confirmAnswer = answer;
    page.$("phone-code").value = "123456";
    await page.submit("phone-form");
    assert.equal(page.$("status").textContent, says);
    assert.equal(page.$("phone-step").hidden, false);
  }
  assert.deepEqual(page.redirects, []);
  confirmAnswer = text(401, "Signed out after five wrong codes.");
  page.$("phone-code").value = "123456";
  await page.submit("phone-form");
  assert.deepEqual(page.redirects, ["/login"]);
}
// A session that is gone leads to the sign-in page from every change, whether
// or not the change went through; a wrong current password does not.
for (const [answer, leaves] of [
  [() => text(401, "The codes are replaced. Sign in again."), "/login#done=codes"],
  [() => text(401, "The phone is replaced. Sign in again."), "/login#done=phone"],
  [() => text(401, "The passkey is added. Sign in again."), "/login#done=passkey-added"],
  [() => text(401, "The passkey is removed. Sign in again."), "/login#done=passkey-removed"],
  [() => text(409, "The account changed. Sign in again."), "/login"],
  [() => text(401, "sign in first"), "/login"],
  [() => text(401, "The current password does not match."), ""],
  [() => text(503, "accounts unavailable"), ""],
]) {
  for (const [id, event] of [["codes-new", "click"], ["phone-start", "click"], ["password-form", "submit"]]) {
    const page = load("account", (url) => url === "/api/session" ? json(200, { stage: "ready", name: "ada", recovery_left: 4 }) :
      url === "/api/passkeys" ? json(200, { passkeys: [] }) : answer());
    await page.settle();
    page.$("password").value = "an account password for testing";
    page.$("next").value = page.$("confirm").value = "a different long test password";
    if (event === "click") await page.$(id).fire("click"); else await page.submit(id);
    assert.deepEqual(page.redirects, leaves ? [leaves] : [], id);
  }
}
{
  // A cancelled code changes nothing and says so.
  const page = load("account", (url) => url === "/api/session" ? json(200, { stage: "ready", name: "ada", recovery_left: 10 }) : text(428, "code"),
    { fresh: async () => false });
  await page.settle();
  await page.$("codes-new").fire("click");
  assert.match(page.$("status").textContent, /Nothing changed/);
  assert.equal(page.$("codes-step").hidden, true);
}
// ── Account: how you sign in, from what the page reads ─────────────────────
{
  // Before any answer the rows and the pill stay hidden: nothing is guessed.
  const page = load("account", () => new Promise(() => {}));
  await page.settle();
  for (const id of ["safety-codes", "safety-passkeys", "safety-pill"]) assert.equal(page.$(id).hidden, true, id + " waits for an answer");
}
{
  // The passkeys answer alone draws its row; the badge waits for the codes.
  const page = load("account", (url) => url === "/api/passkeys" ? json(200, { passkeys: [] }) : new Promise(() => {}));
  for (let i = 0; i < 3; i++) await page.settle();
  assert.deepEqual([page.$("safety-passkeys").hidden, page.$("safety-codes").hidden, page.$("safety-pill").hidden], [false, true, true]);
}
{
  // A session answer without the passkeys answer draws the codes row alone.
  const page = load("account", (url) => url === "/api/session" ? json(200, { stage: "ready", name: "ada", recovery_left: 7 }) : text(503, "accounts unavailable"));
  for (let i = 0; i < 3; i++) await page.settle();
  assert.deepEqual([page.$("safety-codes").hidden, page.$("safety-passkeys").hidden], [false, true]);
  assert.equal(page.$("safety-phone").textContent, "", "without the passkeys answer the page's own words stay");
}
for (const [left, kind, title, detail, pill] of [
  [10, "good", "10 recovery codes left", "Each signs you in once without the phone.", "All set"],
  [3, "good", "3 recovery codes left", "Each signs you in once without the phone.", "All set"],
  [2, "soon", "2 recovery codes left", "Make new ones before they run out.", "Needs a look"],
  [1, "soon", "1 recovery code left", "Make new ones before they run out.", "Needs a look"],
  [0, "bad", "No recovery code left", "Without the phone you could not sign in.", "Needs you now"],
]) {
  const page = load("account", (url) => url === "/api/session" ? json(200, { stage: "ready", name: "ada", recovery_left: left }) :
    url === "/api/passkeys" ? json(200, { passkeys: [] }) : text(428, "code"));
  for (let i = 0; i < 3; i++) await page.settle();
  assert.equal(page.$("safety-codes").hidden, false);
  assert.equal(page.$("safety-codes-mark").className, "stat-mark " + kind);
  assert.equal(page.$("safety-codes-title").textContent, title);
  assert.equal(page.$("safety-codes-detail").textContent, detail);
  assert.equal(page.$("safety-codes-go").hidden, kind === "good", "the button shows only when codes run low");
  assert.deepEqual([page.$("safety-pill").hidden, page.$("safety-pill").className, page.$("safety-pill").textContent], [false, "pill pill-" + kind, pill]);
  // No passkey is a choice, not a warning: it never moves the pill.
  assert.deepEqual([page.$("safety-passkeys").hidden, page.$("safety-passkeys-mark").className, page.$("safety-passkeys-title").textContent],
    [false, "stat-mark info", "No passkey yet"]);
  assert.equal(page.$("safety-passkeys-go").hidden, true, "no button where this browser cannot make a passkey");
  if (left === 0) {
    // The row's button leads to the card that makes codes; it sends nothing.
    const before = page.requests.length;
    await page.$("safety-codes-go").fire("click");
    // Objects made inside the page's sandbox compare as JSON.
    assert.equal(JSON.stringify([page.$("codes-new").scrolledTo, page.$("codes-new").focused, page.$("codes-new").focusOptions]),
      JSON.stringify([{ block: "center" }, true, { preventScroll: true }]));
    assert.equal(page.requests.length, before, "leading to a card sends no request");
    assert.equal(page.$("codes-new").clicked, undefined, "nor presses the card's button");
    assert.equal(page.$("codes-step").hidden, true);
  }
}
{
  // New codes turn the row and the pill back to good.
  const page = load("account", (url) => url === "/api/session" ? json(200, { stage: "ready", name: "ada", recovery_left: 0 }) :
    url === "/api/recovery-codes" ? json(200, { recovery_codes: codes }) : json(200, { passkeys: [] }));
  for (let i = 0; i < 3; i++) await page.settle();
  assert.equal(page.$("safety-pill").textContent, "Needs you now");
  await page.$("codes-new").fire("click");
  assert.deepEqual([page.$("safety-codes-title").textContent, page.$("safety-codes-mark").className, page.$("safety-pill").textContent],
    ["10 recovery codes left", "stat-mark good", "All set"]);
  page.pageHandlers.pagehide();
}
for (const [left, says] of [[0, "None is left: make new ones."], [1, "1 is left."]]) {
  const page = load("account", (url) => url === "/api/session" ? json(200, { stage: "ready", name: "ada", recovery_left: left }) : json(200, {}));
  await page.settle();
  await page.settle();
  assert.equal(page.$("codes-left").textContent, says);
}

// ── The fresh-code dialog itself ───────────────────────────────────────────
{
  const created = [];
  let answer = text(401, "That code does not match.");
  const document = {
    body: { append: (...nodes) => created.push(...nodes) },
    createElement: (tag) => new Node(tag),
  };
  const rootwellPage = pageFor();
  const context = {
    rootwellPage,
    document, window: { location: { assign() {} }, addEventListener() {} },
    fetch: async (url, options) => {
      assert.equal(url, "/api/fresh");
      checkHeaders(rootwellPage, options);
      context.last = JSON.parse(options.body);
      return answer;
    },
  };
  context.globalThis = context;
  vm.createContext(context);
  vm.runInContext(scripts.codes, context, { filename: "codes.js" });
  vm.runInContext(scripts.fresh, context, { filename: "fresh.js" });
  const waiting = context.rootwellFresh();
  const [scrim, dialog] = created;
  assert.equal(dialog.hidden, false);
  assert.equal(scrim.hidden, false);
  const form = dialog.children[0];
  const [, holder, toggle] = form.children[1].children[1].children;
  const input = holder.children[0];
  assert.equal(holder.className, "code-boxes");
  assert.equal(input.id, "fresh-code");
  assert.equal(input.autocomplete, "one-time-code");
  assert.equal(input.inputMode, "numeric");
  assert.deepEqual(holder.children.slice(1).map((s) => [s.tag, s.attributes["aria-hidden"]]), Array(6).fill(["span", "true"]), "six boxes, hidden from screen readers");
  assert.equal(toggle.textContent, "Use a recovery code");
  assert.equal(input.focused, true);
  // Short of six digits, nothing is sent: it would only spend a try.
  await typeIn(input, "12345");
  await form.fire("submit");
  assert.equal(context.last, undefined, "five digits are not sent");
  assert.equal(form.children[1].children[3].textContent, "Enter the six digits your phone shows.");
  input.value = "";
  await form.fire("submit");
  assert.equal(context.last, undefined, "nothing is not sent");
  assert.equal(form.children[1].children[3].textContent, "Enter the code your phone shows.");
  await typeIn(input, "1");
  assert.equal(form.children[1].children[3].textContent, "", "typing again clears the last message");
  input.value = "";
  // The sixth digit sends the code by itself, once, even if more arrives
  // while it is out.
  let pendingAnswer;
  const late = new Promise((resolve) => { pendingAnswer = resolve; });
  const realFetch = context.fetch;
  let calls = 0;
  context.fetch = async (url, options) => { calls++; await late; return realFetch(url, options); };
  const submitting = [];
  input.form = { requestSubmit: () => { submitting.push(form.fire("submit")); } };
  await typeIn(input, "123 456", "insertFromPaste");
  assert.equal(submitting.length, 1, "the sixth digit sends the form");
  assert.equal(holder.dataset.filled, "6");
  await typeIn(input, "123456", "insertText");
  await form.fire("submit");
  assert.equal(calls, 1, "one code at a time");
  pendingAnswer();
  await Promise.all(submitting);
  context.fetch = realFetch;
  delete input.form;
  assert.deepEqual(context.last, { code: "123456" });
  assert.equal(input.value, "", "a wrong code is emptied");
  assert.equal(dialog.hidden, false);
  answer = empty(204);
  input.value = "654321";
  await form.fire("submit");
  assert.equal(await waiting, true);
  assert.equal(dialog.hidden, true);
  const cancelled = context.rootwellFresh();
  // Escape is for this dialog alone: a page with one of its own open behind it keeps that.
  const heard = [];
  for (const key of ["a", "Escape"]) await dialog.fire("keydown", { key, stopPropagation() { heard.push(key); } });
  assert.deepEqual(heard, ["Escape"]);
  assert.equal(await cancelled, false);

  // A recovery code: the dialog says how many are left, and Continue goes on
  // without sending anything more.
  const [title, hint, field, left] = [form.children[0].children[0], ...form.children[1].children];
  const [cancel, passkey] = form.children[2].children;
  let settled = false;
  const recovered = context.rootwellFresh().then((v) => { settled = true; return v; });
  answer = json(200, { recovery_left: 2 });
  await typeIn(input, "abcd-efgh-ijkl-mnop");
  await form.fire("submit");
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(settled, false, "the dialog waits for Continue");
  assert.equal(dialog.hidden, false);
  assert.equal(title.textContent, "You used a recovery code");
  assert.equal(left.hidden, false);
  assert.equal(left.textContent, "2 recovery codes are left. Make new ones on the Account page before they run out.");
  assert.equal(left.className, "notice weak");
  assert.equal(hint.hidden && field.hidden && cancel.hidden && passkey.hidden, true, "only Continue is left");
  const sent = context.last;
  await form.fire("submit");
  assert.equal(await recovered, true);
  assert.equal(context.last, sent, "Continue sends nothing");
  assert.equal(dialog.hidden, true);
  // The next dialog starts over, and Escape after a spent code still goes on.
  const again = context.rootwellFresh();
  assert.equal(title.textContent, "Enter a code from your phone");
  assert.deepEqual([left.hidden, hint.hidden, field.hidden, cancel.hidden], [true, false, false, false]);
  answer = json(200, { recovery_left: 0 });
  await typeIn(input, "abcd-efgh-ijkl-mnop");
  await form.fire("submit");
  assert.equal(left.textContent, "That was the last one. Make new codes on the Account page now.");
  assert.equal(left.className, "notice bad");
  await dialog.fire("keydown", { key: "Escape" });
  assert.equal(await again, true);
  for (const odd of [json(200, { recovery_left: 11 }), json(200, { recovery_left: "1" }), text(200, "1")]) {
    // Another shape: the code was accepted, so the dialog closes and goes on.
    const next = context.rootwellFresh();
    answer = odd;
    await typeIn(input, "abcd-efgh-ijkl-mnop");
    await form.fire("submit");
    assert.equal(await next, true);
    assert.equal(left.hidden, true);
  }
}

// ── Passkeys: in place of the code at sign-in, and added on Account ────────
const buffer = (...b) => new Uint8Array(b).buffer;
{
  const asked = [];
  const credentials = {
    get: async ({ publicKey }) => {
      asked.push(publicKey);
      return { rawId: buffer(1, 2, 3), response: { clientDataJSON: buffer(4), authenticatorData: buffer(5, 6), signature: buffer(255, 254) } };
    },
  };
  let passkeyAnswer = text(401, "That passkey was not accepted.");
  const page = load("login", (url, method) => {
    if (url === "/api/session" && method === "GET") return json(200, { stage: "code", passkeys: true });
    if (url === "/api/passkey/options") return json(200, { challenge: "AQID", rp_id: "localhost", allow: ["AQID"], timeout: 120000 });
    if (url === "/api/passkey") return passkeyAnswer;
    throw new Error("unexpected " + url);
  }, { credentials });
  for (let i = 0; i < 4; i++) await page.settle();
  assert.equal(page.$("passkey-sign-in").hidden, false, "the passkey is offered at the code step");
  await page.$("passkey-sign-in").fire("click");
  assert.deepEqual(page.requests.find((r) => r.url === "/api/passkey").body,
    { id: "AQID", client_data: "BA", authenticator_data: "BQY", signature: "__4" });
  const request = asked[0];
  assert.equal(request.rpId, "localhost");
  assert.equal(request.userVerification, "required");
  assert.deepEqual([...new Uint8Array(request.challenge)], [1, 2, 3]);
  assert.deepEqual([...new Uint8Array(request.allowCredentials[0].id)], [1, 2, 3]);
  assert.equal(page.$("status").textContent, "That passkey was not accepted.");
  passkeyAnswer = empty(204);
  await page.$("passkey-sign-in").fire("click");
  assert.deepEqual(page.redirects, ["/certificates"]);
}
{
  // An account without a passkey is offered none.
  const page = load("login", (url) => url === "/api/session" ? json(200, { stage: "code", passkeys: false }) : empty(500),
    { credentials: { get: async () => null } });
  for (let i = 0; i < 4; i++) await page.settle();
  assert.equal(page.$("passkey-sign-in").hidden, true);
}
{
  const made = [];
  const credentials = {
    create: async ({ publicKey }) => {
      made.push(publicKey);
      return { response: { clientDataJSON: buffer(7), attestationObject: buffer(8, 9) } };
    },
  };
  let asked = 0, gone = false;
  const page = load("account", (url, method, body) => {
    if (url === "/api/session") return json(200, { stage: "ready", name: "ada", recovery_left: 10 });
    if (url === "/api/passkeys" && method === "GET") return json(200, { passkeys: [] });
    if (url === "/api/passkeys/options") {
      return asked++ === 0 ? text(428, "Enter a code from your phone first.") :
        json(200, { challenge: "AQID", rp_id: "localhost", user_id: "BAU", user_name: "ada", exclude: ["Bgc"], timeout: 120000 });
    }
    if (url === "/api/passkeys" && method === "POST") return gone ? text(401, "The passkey is added. Sign in again.") : json(201, { passkeys: [{ id: "AQID", name: body.name, added: "2026-11-24T12:00:00Z", last_used: "" }] });
    if (url === "/api/passkeys/remove") return json(200, { passkeys: [] });
    throw new Error("unexpected " + url);
  }, { credentials });
  for (let i = 0; i < 3; i++) await page.settle();
  assert.equal(page.$("passkeys").children[0].textContent, "No passkey yet.");
  assert.equal(page.$("passkey-add").hidden, false);
  assert.deepEqual([page.$("safety-passkeys-title").textContent, page.$("safety-passkeys-go").hidden], ["No passkey yet", false]);
  await page.$("safety-passkeys-go").fire("click");
  assert.equal(JSON.stringify([page.$("passkey-name").focused, page.$("passkey-name").scrolledTo]), JSON.stringify([true, { block: "center" }]));
  assert.equal(page.requests.some((r) => r.url.startsWith("/api/passkeys/")), false, "leading to a card sends no request");
  page.$("passkey-name").value = " Work laptop ";
  await page.$("passkey-add").fire("click");
  assert.equal(asked, 2, "the page asked for a fresh code, then asked again");
  const options = made[0];
  assert.equal(options.rp.id, "localhost");
  assert.equal(options.attestation, "none");
  assert.equal(options.authenticatorSelection.userVerification, "required");
  assert.deepEqual([...options.pubKeyCredParams].map((p) => p.alg), [-7, -8, -257]);
  assert.deepEqual([...new Uint8Array(options.user.id)], [4, 5]);
  assert.deepEqual([...new Uint8Array(options.excludeCredentials[0].id)], [6, 7]);
  assert.deepEqual(page.requests.find((r) => r.url === "/api/passkeys" && r.method === "POST").body,
    { client_data: "Bw", attestation: "CAk", name: "Work laptop" });
  assert.match(page.$("passkeys").children[0].children[0].textContent, /^Work laptop · added 2026-11-24/);
  assert.deepEqual([page.$("safety-passkeys-title").textContent, page.$("safety-passkeys-mark").className, page.$("safety-passkeys-go").hidden,
    page.$("safety-passkeys-detail").textContent, page.$("safety-phone").textContent],
  ["1 passkey", "stat-mark good", true, "Signs you in with a fingerprint, face or PIN.", "Asked at sign-in, unless a passkey stands in."]);
  assert.equal(page.$("safety-pill").textContent, "All set", "a passkey does not change the pill");
  await page.$("passkeys").children[0].children[1].fire("click");
  assert.deepEqual(page.requests.at(-1).body, { id: "AQID" });
  assert.equal(page.$("passkeys").children[0].textContent, "No passkey yet.");
  assert.deepEqual([page.$("safety-passkeys-title").textContent, page.$("safety-phone").textContent], ["No passkey yet", "Asked at every sign-in."]);
  // Added, but the session ended meanwhile: the sign-in page says so.
  gone = true;
  await page.$("passkey-add").fire("click");
  assert.deepEqual(page.redirects, ["/login#done=passkey-added"]);
}

{
  // The fresh-code dialog: a passkey in place of the typed code, offered only
  // when the account has one.
  for (const has of [false, true]) {
    const created = [];
    const sent = [];
    const rootwellPage = pageFor();
    const context = {
      rootwellPage,
      document: { body: { append: (...nodes) => created.push(...nodes) }, createElement: (tag) => new Node(tag) },
      window: { location: { assign() {} }, addEventListener() {} },
      rootwellPasskey: { supported: () => true, sign: async (options) => ({ id: "AQID", client_data: "BA", authenticator_data: "BQY", signature: options.challenge }) },
      fetch: async (url, options) => {
        checkHeaders(rootwellPage, options);
        sent.push({ url, body: options.body ? JSON.parse(options.body) : undefined });
        if (url === "/api/session") return json(200, { stage: "ready", passkeys: has });
        if (url === "/api/passkey/options") return json(200, { challenge: "Cg", rp_id: "localhost", allow: ["AQID"], timeout: 1 });
        if (url === "/api/passkey") return empty(204);
        throw new Error("unexpected " + url);
      },
    };
    context.globalThis = context;
    vm.createContext(context);
    vm.runInContext(scripts.fresh, context, { filename: "fresh.js" });
    const waiting = context.rootwellFresh();
    for (let i = 0; i < 4; i++) await new Promise((r) => setTimeout(r, 0));
    const dialog = created[1];
    const passkeyButton = dialog.children[0].children[2].children[1];
    assert.equal(passkeyButton.hidden, !has, has ? "offered with a passkey" : "hidden without one");
    if (!has) continue;
    await passkeyButton.fire("click");
    assert.equal(await waiting, true);
    assert.deepEqual(sent.at(-1), { url: "/api/passkey", body: { id: "AQID", client_data: "BA", authenticator_data: "BQY", signature: "Cg" } });
  }
}

{
  // Installation: the facts, and a backup after a fresh code, as a download.
  let backups = 0;
  let asked = 0;
  const page = load("installation", (url) => {
    if (url === "/api/installation") return json(200, { names: ["localhost", "127.0.0.1", "::1"], fingerprint: "AB:CD", serving_until: "2027-02-22T11:36:48Z", certificates: 4 });
    if (url === "/api/backup") {
      return backups++ === 0 ? text(428, "Enter a code from your phone first.") :
        new Response(new Uint8Array([1, 2, 3]), { status: 200, headers: { "content-type": "application/octet-stream", "content-disposition": 'attachment; filename="rootwell-backup-20261124T120000Z.db"' } });
    }
    throw new Error("unexpected " + url);
  }, { fresh: async () => { asked++; return true; } });
  for (let i = 0; i < 3; i++) await page.settle();
  assert.equal(page.$("names").textContent, "localhost, 127.0.0.1, ::1");
  assert.equal(page.$("fingerprint").textContent, "AB:CD");
  assert.match(page.$("serving").textContent, /until 2027-02-22\./);
  assert.equal(page.$("contents").textContent, "4 certificates are saved.");
  await page.$("backup-download").fire("click");
  assert.equal(asked, 1, "the backup asked for a fresh code once");
  assert.equal(backups, 2);
  assert.match(page.$("status").textContent, /^Downloaded rootwell-backup-20261124T120000Z\.db\./);
  const link = page.context.document.body.children.at(-1);
  assert.equal(link.download, "rootwell-backup-20261124T120000Z.db");
  assert.equal(link.clicked, true);
}

// ── A certificate of the operator's own, on the Installation page ───────────
{
  const facts = { names: ["localhost"], fingerprint: "AB:CD", serving_until: "2027-02-22T11:36:48Z", certificates: 3, listening: [] };
  const choices = [
    { fingerprint: "AA:01", names: ["*.example.com", "example.com"], issuer: "Example CA", not_after: "2027-06-01T00:00:00Z" },
    { fingerprint: "BB:02", names: ["*.lab.example", "keys.example.net"], issuer: "Lab", not_after: "2027-05-01T00:00:00Z" },
    { fingerprint: "CC:03", names: ["one.example.org"], issuer: "Lab", not_after: "2027-04-01T00:00:00Z" },
  ];
  const used = { name: "rootwell.example.com", state: "used", fingerprint: "AA:01", issuer: "Example CA", not_after: "2027-06-01T00:00:00Z" };
  const shown = (page) => ["own-used", "own-form", "own-none"].filter((id) => !page.$(id).hidden).join();
  const open = async (first, answer = () => { throw new Error("unexpected change"); }) => {
    const page = load("installation", (url, options) => {
      if (url === "/api/installation") return json(200, { ...facts, ...first });
      return answer(url, page.requests.at(-1).body);
    }, { fresh: async () => { page.asked = (page.asked || 0) + 1; return page.code !== false; } });
    for (let i = 0; i < 3; i++) await page.settle();
    return page;
  };
  const refused = (status, word) => new Response("no", { status, headers: { "content-type": "text/plain", "X-Rootwell-Refusal": word } });

  // Nothing fits: the page says what it takes, and where to get one.
  const none = await open({ own: null, own_choices: [] });
  assert.equal(shown(none), "own-none");
  assert.equal(none.$("own-pill").hidden, true);

  // Choosing: the names are offered, never one with a star in it.
  let answers = [text(428, "Enter a code from your phone first."), json(200, { ...facts, own: used, own_choices: choices })];
  const page = await open({ own: null, own_choices: choices }, () => answers.shift());
  assert.equal(shown(page), "own-form");
  assert.deepEqual(page.$("own-certificate").children.map((o) => [o.value, o.textContent]), [
    ["AA:01", "*.example.com and 1 more · Example CA · ends 2027-06-01"], ["BB:02", "*.lab.example and 1 more · Lab · ends 2027-05-01"], ["CC:03", "one.example.org · Lab · ends 2027-04-01"]]);
  assert.deepEqual([page.$("own-certificate").value, page.$("own-name").value, page.$("own-cancel").hidden], ["AA:01", "rootwell.example.com", true], "a name below the wildcard, not the website's own");
  for (const [fingerprint, name] of [["BB:02", "keys.example.net"], ["CC:03", "one.example.org"]]) {
    page.$("own-certificate").value = fingerprint;
    await page.$("own-certificate").fire("change");
    assert.equal(page.$("own-name").value, name);
  }
  page.$("own-certificate").value = "AA:01";
  page.$("own-name").value = " rootwell.example.com ";
  await page.submit("own-form");
  const sent = page.requests.filter((r) => r.url === "/api/installation/certificate");
  assert.equal(page.asked, 1, "a fresh code is asked for once");
  assert.deepEqual(sent.map((r) => r.body), Array(2).fill({ name: "rootwell.example.com", fingerprint: "AA:01" }));
  assert.equal(shown(page), "own-used");
  assert.deepEqual([page.$("own-link").href, page.$("own-link").textContent, page.$("own-issuer").textContent, page.$("own-ends").textContent],
    ["https://rootwell.example.com:4180/", "https://rootwell.example.com:4180", "Example CA", "2027-06-01"]);
  assert.deepEqual([page.$("own-pill").textContent, page.$("own-notice").hidden, page.$("own-listening").hidden], ["In use", true, false], "it says that only this server is listened on");
  assert.match(page.$("status").textContent, /at rootwell\.example\.com\. You sign in there anew\.$/);

  // Changing begins with what is in use, and can be left.
  await page.$("own-change").fire("click");
  assert.deepEqual([shown(page), page.$("own-certificate").value, page.$("own-name").value, page.$("own-cancel").hidden], ["own-form", "AA:01", "rootwell.example.com", false]);
  await page.$("own-cancel").fire("click");
  assert.equal(shown(page), "own-used");

  const last = await open({ own: { ...used, name: "one.example.org", fingerprint: "CC:03" }, own_choices: choices });
  await last.$("own-change").fire("click");
  assert.deepEqual([last.$("own-certificate").value, last.$("own-name").value], ["CC:03", "one.example.org"], "not the first of the list");

  // Every refusal is told in the card, and nothing is drawn as changed.
  for (const [answer, says] of [
    [refused(400, "own-name"), "Enter a DNS name, such as rootwell.example.com."],
    [refused(409, "own-not-covered"), "This certificate is not for that name."],
    [refused(409, "own-covered"), "At this name Rootwell shows its own certificate already. Choose another name, or run serving-names on the server again without this one."],
    [refused(409, "own-not-usable"), "Browsers would not take this certificate from a website. Choose another."],
    [refused(409, "own-here"), "You are at this name now. Open Rootwell at https://localhost:4180 to change it."],
    [text(404, "gone"), "That certificate is not kept here any more. Reload this page."],
    [text(503, "<b>disk</b>"), "That did not go through. Try again."],
  ]) {
    const no = await open({ own: null, own_choices: choices }, () => answer);
    await no.submit("own-form");
    assert.deepEqual([no.$("own-status").textContent, shown(no), no.$("own-pill").hidden], [says, "own-form", true]);
    no.$("own-name").value = "x";
    await no.$("own-name").fire("input");
    assert.equal(no.$("own-status").textContent, "", "typing again clears it");
  }
  const unasked = await open({ own: null, own_choices: choices }, () => text(428, "Enter a code from your phone first."));
  unasked.code = false;
  await unasked.submit("own-form");
  assert.equal(unasked.$("own-status").textContent, "Nothing changed. That needs a code from your phone.");

  // One that ended, or is gone, is said so, and can be changed.
  for (const [own, pill, notice] of [
    [{ ...used, state: "ended" }, "Ended", /has ended, so browsers refuse this name/],
    [{ name: "rootwell.example.com", state: "gone" }, "Not found", /not among the certificates kept here any more/],
  ]) {
    const bad = await open({ own, own_choices: [] });
    assert.deepEqual([shown(bad), bad.$("own-pill").textContent, bad.$("own-pill").className, bad.$("own-notice").hidden, bad.$("own-next").hidden, bad.$("own-listening").hidden],
      ["own-used", pill, "pill pill-bad", false, true, true]);
    assert.match(bad.$("own-notice").textContent, notice);
    await bad.$("own-change").fire("click");
    assert.equal(shown(bad), "own-used,own-none", "with nothing else to choose, Stop using it stays");
  }

  // Where a newer one took its place and does not fit, the page says why, and no
  // longer that such a one is shown by itself. Every word the server has for it
  // is known here, and no other says anything.
  const words = [...read("../cmd/rootwelld/own_certificate.go").match(/\/\/ shown: ([^]*?)\.\n/)[1].matchAll(/"([a-z]+)"/g)].map((m) => m[1]);
  assert.deepEqual(words, ["key", "name", "kind", "dates", "issuers", "unreadable"]);
  for (const newer of [...words, undefined, "", "constructor", "other"]) {
    const page = await open({ own: { ...used, newer }, own_choices: choices });
    const known = words.includes(newer);
    assert.deepEqual([page.$("own-newer").hidden, page.$("own-next").hidden, page.$("own-alone").hidden], [!known, known, true], String(newer));
    if (known) assert.match(page.$("own-newer").textContent, /^The newer certificate that took its place in Certificates is not shown here: \S.+\.$/);
    else assert.equal(page.$("own-newer").textContent, "");
  }
  assert.equal((await open({ own: { ...used, alone: true }, own_choices: choices })).$("own-alone").hidden, false, "one without its issuers says so");
  assert.equal((await open({ own: { ...used, state: "ended", alone: true }, own_choices: choices })).$("own-alone").hidden, true);

  // Listening beyond this server, there is nothing to say about it.
  answers = [refused(409, "own-here"), json(200, { ...facts, own: null, own_choices: choices })];
  const lan = await open({ listening: ["192.0.2.10"], own: used, own_choices: choices }, (url, body) => {
    assert.deepEqual([url, body], ["/api/installation/certificate/remove", {}]);
    return answers.shift();
  });
  assert.equal(lan.$("own-listening").hidden, true);
  await lan.$("own-remove").fire("click");
  assert.deepEqual([shown(lan), lan.$("own-status").textContent], ["own-used", "You are at this name now. Open Rootwell at https://localhost:4180 to change it."]);
  await lan.$("own-remove").fire("click");
  assert.deepEqual([shown(lan), lan.$("own-pill").hidden, lan.$("own-status").textContent], ["own-form", true, ""]);
  assert.match(lan.$("status").textContent, /Yours stays in Certificates\.$/);
}

// ── The session ended while the dialog was open ────────────────────────────
// The page may hold a new key that is nowhere else, so the dialog closes as
// cancelled and the page says that the session ended. It is not left. Any other
// refusal stays in the dialog.
for (const [status, words, passkey, ended] of [
  [401, "sign in again", false, true], [401, "You were signed out. Sign in again.", false, true], [409, "signed out", false, true],
  [401, "sign in again", true, true], [409, "sign in first", true, true], [401, "Sign in again.", "asked", true],
  [401, "that code does not match", false, false], [429, "wait", false, false], [401, "not accepted", true, false],
]) {
  const created = [], visits = [];
  let told = 0;
  const context = {
    rootwellPage: pageFor(),
    document: { body: { append: (...nodes) => created.push(...nodes) }, createElement: (tag) => new Node(tag) },
    window: { location: { assign: (url) => visits.push(url), replace: (url) => visits.push(url) }, addEventListener() {} },
    rootwellSession: { ended() { assert.equal(created[1].hidden, true, "the dialog is closed first"); told++; } },
    rootwellPasskey: { supported: () => true, sign: async () => ({}) },
    fetch: async (url) => url === "/api/session" ? json(200, { stage: "ready", passkeys: true }) :
      url === "/api/passkey/options" && passkey !== "asked" ? json(200, { challenge: "Cg" }) : text(status, words),
  };
  context.globalThis = context;
  vm.createContext(context);
  vm.runInContext(scripts.fresh, context, { filename: "fresh.js" });
  let answered = null;
  const waiting = context.rootwellFresh().then((value) => { answered = value; });
  for (let i = 0; i < 4; i++) await new Promise((r) => setTimeout(r, 0));
  const form = created[1].children[0];
  if (passkey) await form.children[2].children[1].fire("click");
  else {
    form.children[1].children[1].children[1].children[0].value = "123456";
    await form.fire("submit");
  }
  for (let i = 0; i < 4; i++) await new Promise((r) => setTimeout(r, 0));
  const what = `${status} ${words}, passkey ${passkey}`;
  assert.deepEqual([visits, told, answered, created[1].hidden], [[], ended ? 1 : 0, ended ? false : null, ended], what);
  if (ended) await waiting;
}

// ── Without codes.js the dialog's field still takes any code ───────────────
{
  const created = [];
  const context = {
    rootwellPage: pageFor(),
    document: { body: { append: (...nodes) => created.push(...nodes) }, createElement: (tag) => new Node(tag) },
    window: { location: { assign() {} }, addEventListener() {} },
    fetch: async (url, options) => { context.last = JSON.parse(options.body); return empty(204); },
  };
  context.globalThis = context;
  vm.createContext(context);
  vm.runInContext(scripts.fresh, context, { filename: "fresh.js" });
  const waiting = context.rootwellFresh();
  const form = created[1].children[0];
  const [, holder, toggle] = form.children[1].children[1].children;
  assert.equal(toggle.hidden, true, "no switch without the boxes' script");
  holder.children[0].value = "abcd-efgh-ijkl-mnop";
  await form.fire("submit");
  assert.deepEqual(context.last, { code: "abcd-efgh-ijkl-mnop" });
  assert.equal(await waiting, true);
}

// ── Each recovery code stays whole on its line, and widens no page ─────────
{
  const css = read("../web/workbench/rootwell.css");
  assert.match(css, /\.code-list > li \{ white-space: nowrap;/, "a recovery code is not broken at its dashes");
  assert.match(css, /\.code-list \{ display: grid; grid-template-columns: repeat\(auto-fit, minmax\(min\(13rem, 100%\), 1fr\)\);/, "a second column comes only where two codes fit");
  for (const holder of ["signin", "account-grid"]) {
    assert.match(css, new RegExp("\\n\\." + holder + " \\{ display: grid; grid-template-columns: minmax\\(0, 1fr\\);"), holder + ": as wide as the screen, not as what is in it");
  }
}

// ── The pages: six boxes over one field, codes.js loaded first ─────────────
{
  const page = (path) => read(path);
  const fields = [
    ["../cmd/rootwelld/auth/login.html", "code", "code-boxes", true],
    ["../cmd/rootwelld/auth/setup.html", "phone-code", "phone-boxes", false],
    ["../cmd/rootwelld/auth/account.html", "phone-code", "phone-boxes", false],
  ];
  for (const [path, id, holder, recovery] of fields) {
    const html = page(path);
    const boxes = html.match(new RegExp(`<div class="code-boxes" id="${holder}">(<input [^>]*>)((?:<span aria-hidden="true"></span>){6})</div>`));
    assert.ok(boxes, path + ": one field and six hidden boxes");
    assert.equal((html.match(/class="code-boxes"/g) || []).length, 1, path);
    const input = boxes[1];
    for (const attr of [`class="code-input"`, `id="${id}"`, `type="text"`, `inputmode="numeric"`, `autocomplete="one-time-code"`, `spellcheck="false"`, `maxlength="64"`, `required`]) {
      assert.ok(input.includes(attr), `${path}: the code field has ${attr}`);
    }
    assert.ok(html.includes(`<label for="${id}">`), path + ": the field keeps its label");
    assert.equal(html.includes(`<button class="code-switch" id="code-switch" type="button">Use a recovery code</button>`), recovery, path + ": the switch only where a recovery code is taken");
  }
  const pages = ["login", "setup", "account", "installation", "watched", "website-check", "renewals"].map((p) => `../cmd/rootwelld/auth/${p}.html`)
    .concat(["alerts", "certificates", "inspect", "convert", "request"].map((p) => `../web/workbench/${p}.html`));
  for (const path of pages) {
    const html = page(path);
    const at = (src) => html.indexOf(`<script src="${src}" defer></script>`);
    for (const user of ["/fresh.js", "/auth.js"]) {
      if (at(user) < 0) continue;
      assert.ok(at("/codes.js") >= 0 && at("/codes.js") < at(user), `${path} loads codes.js before ${user}`);
    }
  }
  // Clipped, never scrolled: a scroll container would move the digits out of
  // their boxes to show the caret. Motion stops where people ask for less.
  const css = read("../web/workbench/rootwell.css");
  const rule = (selector) => {
    const start = css.indexOf("\n" + selector + " {");
    assert.ok(start >= 0, selector + " is styled");
    return css.slice(start, css.indexOf("}", start));
  };
  assert.match(rule(".code-boxes"), /overflow: clip;/);
  assert.match(rule(".code-boxes"), /container-type: inline-size;/);
  assert.doesNotMatch(css, /\.code-boxes[^{]*\{[^}]*overflow: (hidden|auto|scroll)/);
  assert.match(rule(".code-input"), /letter-spacing: calc\(var\(--cell\) \+ var\(--gap\) - 1ch\);/);
  assert.match(rule(".code-boxes"), /--box-h: clamp\(2.75rem, calc\(var\(--cell\) \* 1.15\), 3.25rem\);/, "the boxes keep their shape on a narrow phone");
  assert.match(css, /\.code-boxes\[data-mode="recovery"\] > \.code-input \{[^}]*\n  height: var\(--control\);/, "a recovery field is as tall as any other field");
  assert.match(css, /@media \(prefers-reduced-motion: reduce\) \{\n  \*, \*::before, \*::after \{ transition: none !important; animation: none !important; \}/);
}

console.log("sign-in, setup, account and fresh-code pages behave as expected");
