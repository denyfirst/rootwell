import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { checkHeaders, pageFor } from "./page-key-fixture.mjs";

const rootwellPage = globalThis.rootwellPage = pageFor();

// Alerts, driven against a stand-in for /api/alerts: Telegram and e-mail are
// saved, a saved token or password is never shown and stays when its field is
// left empty, saving and turning off ask for a phone code when Rootwell says
// so, tests say how they went, and the log shows what was sent.
const read = (name) => fs.readFileSync(new URL("../web/workbench/" + name, import.meta.url), "utf8");
const uiSource = read("ui.js");
const source = read("alerts.js");
const html = read("alerts.html");
assert.match(html, /<input type="radio" name="email-trust" value="public" checked>/, "a public authority is the default");
for (const forbidden of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "localStorage", "sessionStorage",
  "indexedDB", ".files", "arrayBuffer", "FileReader", "Worker(", "https://", "http://"]) {
  assert.ok(!source.includes(forbidden), `alerts.js must not use ${forbidden}`);
}
assert.deepEqual([...new Set([...source.matchAll(/call\("([^"]+)"/g)].map((m) => m[1]))].sort(),
  ["/api/alerts", "/api/alerts/email", "/api/alerts/remove", "/api/alerts/telegram", "/api/alerts/test"]);
assert.match(html, /<a class="nav-item" href="\/alerts" aria-current="page">/);
for (const script of ["/session.js", "/codes.js", "/fresh.js", "/ui.js", "/alerts.js"]) assert.ok(html.includes(`<script src="${script}" defer></script>`), `alerts.html loads ${script}`);
assert.doesNotMatch(html, /style="|demo|<input class="input[^>]*value=/i, "no inline style, no demo material, no field filled in");

// ── A stand-in for /api/alerts ───────────────────────────────────────────
const token = "123456789:AAH-synthetic_token_for_tests_only_000";
const api = { email: null, telegram: null, log: [], authorities: [], fresh: true, freshAnswer: true, freshAsked: 0, calls: [], token: "", password: "", testFails: "" };
const reply = (status, body) => new Response(typeof body === "string" ? body : JSON.stringify(body), { status, headers: { "Content-Type": typeof body === "string" ? "text/plain" : "application/json" } });
async function fetch(url, options) {
  const body = options.body ? JSON.parse(options.body) : null;
  api.calls.push({ url, body });
  checkHeaders(rootwellPage, options);
  assert.equal(options.credentials, "same-origin");
  if (url === "/api/alerts") return reply(200, { email: api.email, telegram: api.telegram, log: api.log, authorities: api.authorities });
  if (url === "/api/alerts/test") {
    if (api.testFails) return reply(502, { error: api.testFails });
    api.log.unshift({ at: "2026-11-27T10:00:00Z", subject: "Rootwell: a test alert", test: true, results: { [body.channel]: "" } });
    return reply(200, { sent: true });
  }
  if (!api.fresh) return reply(428, "Enter a code from your phone first.");
  switch (url) {
    case "/api/alerts/telegram":
      if (body.keep_token ? !api.token || body.token : !body.token) return reply(400, { error: "Telegram does not accept this bot token. Copy it again from @BotFather." });
      if (!body.keep_token) api.token = body.token;
      api.telegram = { chat_id: body.chat_id };
      return new Response(null, { status: 204 });
    case "/api/alerts/email":
      // As the daemon: an authority only from Certificates, and a kept
      // password only for its server, user and authority.
      if (body.root && !api.authorities.some((a) => a.fingerprint === body.root)) {
        return reply(400, { error: "The authority chosen for the mail server is not in Certificates. Choose another, or a public authority, on Alerts." });
      }
      if (body.keep_password && !(api.email && api.email.host === body.host && api.email.port === body.port &&
        api.email.security === body.security && api.email.username === body.username && (api.email.root || "") === body.root)) {
        return reply(400, { error: "The mail server, the user name or the authority changed, so enter the password again. A saved password only goes to the server it was saved for." });
      }
      if (!body.keep_password) api.password = body.password;
      api.email = { host: body.host, port: body.port, security: body.security, ...(body.root ? { root: body.root } : {}), username: body.username,
        from: body.from, to: body.to, has_password: !!api.password };
      return new Response(null, { status: 204 });
    case "/api/alerts/remove":
      if (body.channel === "telegram") { api.telegram = null; api.token = ""; } else { api.email = null; api.password = ""; }
      return new Response(null, { status: 204 });
  }
  throw new Error("unexpected " + url);
}

// ── A small DOM ──────────────────────────────────────────────────────────
class Node {
  constructor(tag) {
    Object.assign(this, { tag, children: [], textContent: "", className: "", attributes: {}, hidden: false, disabled: false, value: "",
      type: "", checked: false, placeholder: "", listeners: {} });
  }
  appendChild(child) { this.children.push(child); return child; }
  replaceChildren(...children) { this.children = children; }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  all() { return [this, ...this.children.flatMap((c) => c.all())]; }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  querySelectorAll(selector) {
    const inputs = this.all().filter((n) => n !== this && n.tag === "input");
    return selector === "input:checked" ? inputs.filter((n) => n.checked) : inputs;
  }
  text() { return [this.textContent, ...this.children.map((c) => c.text())].join(" ").replace(/\s+/g, " ").trim(); }
}
const ids = {};
// The page's text fields: their IDs end in what they hold.
const $ = (id) => (ids[id] ??= new Node(/-(?:token|chat|host|port|user|password|from|to)$/.test(id) ? "input" : "div"));
for (const value of ["starttls", "tls"]) {
  const radio = new Node("input");
  Object.assign(radio, { type: "radio", value, checked: value === "starttls" });
  $("email-security").appendChild(new Node("label")).appendChild(radio);
}
for (const value of ["public", "saved"]) {
  const radio = new Node("input");
  Object.assign(radio, { type: "radio", value, checked: value === "public" });
  $("email-trust").appendChild(new Node("label")).appendChild(radio);
}
const trustRadio = (value) => $("email-trust").querySelectorAll("input").find((r) => r.value === value);
const chooseTrust = (value) => {
  for (const radio of $("email-trust").querySelectorAll("input")) radio.checked = radio.value === value;
  trustRadio(value).listeners.change();
};
const document = { getElementById: $, createElement: (tag) => new Node(tag), createElementNS: (_, tag) => new Node(tag), body: new Node("body") };
const win = {
  rootwellFresh: async () => { api.freshAsked++; api.fresh = api.freshAnswer; return api.freshAnswer; },
  listeners: {}, addEventListener(name, fn) { this.listeners[name] = fn; },
};
const load = (src, filename) => vm.runInThisContext("(function (globalThis, document, fetch, setTimeout) {" + src + "\n})", { filename })(win, document, fetch, () => 0);
const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
const submit = async (form) => { await $(form).listeners.submit({ preventDefault() {} }); await settle(); };
const last = (url) => api.calls.filter((c) => c.url === url).at(-1);
load(uiSource, "ui.js");
load(source, "alerts.js");
await settle();

// Nothing set up yet.
assert.equal($("telegram-state").text(), "Off");
assert.equal($("email-state").text(), "Off");
assert.equal($("telegram-test").hidden, true);
assert.equal($("email-port").value, "587", "STARTTLS's usual port is filled in");
assert.equal($("log").text(), "Nothing sent yet.");

// Telegram: a token and a chat; saving asks for a phone code first.
await submit("telegram-form");
assert.match($("telegram-status").text(), /Enter the bot token and the chat ID/);
$("telegram-token").value = token;
$("telegram-chat").value = " -1001234567890 ";
api.fresh = false;
await submit("telegram-form");
assert.equal(api.freshAsked, 1, "the page asks for a phone code");
assert.deepEqual(last("/api/alerts/telegram").body, { token, keep_token: false, chat_id: "-1001234567890" });
assert.match($("telegram-status").text(), /Saved\. Send a test/);
assert.equal($("telegram-state").text(), "On");
assert.equal($("telegram-token").value, "", "the token leaves the field once saved");
assert.equal($("telegram-token").placeholder, "Saved. Leave empty to keep it.");
assert.equal($("telegram-test").hidden, false);
// A new chat keeps the saved token: the page never has it to send back.
$("telegram-chat").value = "42";
await submit("telegram-form");
assert.deepEqual(last("/api/alerts/telegram").body, { token: "", keep_token: true, chat_id: "42" });
assert.equal(api.token, token);
// A test says it arrived, or why not, in Rootwell's words.
await $("telegram-test").listeners.click();
await settle();
assert.match($("telegram-status").text(), /Sent\. It should be in the chat now\./);
assert.match($("log").text(), /^Rootwell: a test alert .+ Telegram$/);
api.testFails = "The bot cannot write to this chat. Send the bot a message first, or add it to the group, then check the chat ID.";
await $("telegram-test").listeners.click();
await settle();
assert.equal($("telegram-status").text(), api.testFails);
api.testFails = "";

// E-mail: TLS picks its port; the password is never shown, and stays when
// the field is left empty.
for (const radio of $("email-security").querySelectorAll("input")) radio.checked = radio.value === "tls";
$("email-security").querySelectorAll("input")[1].listeners.change();
assert.equal($("email-port").value, "465");
$("email-host").value = "Mail.Example.Test";
$("email-user").value = "alerts";
$("email-password").value = "a mail password";
$("email-from").value = "rootwell@example.test";
$("email-to").value = "ops@example.test, web@example.test";
await submit("email-form");
assert.deepEqual(last("/api/alerts/email").body, { host: "mail.example.test", port: 465, security: "tls", root: "", username: "alerts", password: "a mail password",
  keep_password: false, from: "rootwell@example.test", to: ["ops@example.test", "web@example.test"] });
assert.equal($("email-state").text(), "On");
assert.equal($("email-password").value, "");
assert.equal($("email-password").placeholder, "Saved. Leave empty to keep it.");
assert.equal($("email-to").value, "ops@example.test, web@example.test");
$("email-to").value = "night@example.test";
await submit("email-form");
assert.equal(last("/api/alerts/email").body.keep_password, true);
assert.equal(last("/api/alerts/email").body.password, "");
assert.equal(api.password, "a mail password");
$("email-to").value = Array.from({ length: 11 }, (_, i) => "a" + i + "@example.test").join(",");
const saves = api.calls.filter((c) => c.url === "/api/alerts/email").length;
await submit("email-form");
assert.match($("email-status").text(), /up to 10 recipients/);
assert.equal(api.calls.filter((c) => c.url === "/api/alerts/email").length, saves);

// The saved password stays only with its server and user: each change asks
// for it again before anything is sent, and the field says so.
$("email-to").value = "night@example.test";
for (const [field, value] of [["email-host", "mail.other.test"], ["email-port", "2465"], ["email-user", "someone-else"]]) {
  const before = $(field).value;
  $(field).value = value;
  $(field).listeners.input();
  assert.equal($("email-password").placeholder, "Enter it again for this server.");
  await submit("email-form");
  assert.match($("email-status").text(), /The mail server, the user name or the authority changed, so enter the password again\./);
  assert.equal(api.calls.filter((c) => c.url === "/api/alerts/email").length, saves, field + " sent a kept password elsewhere");
  $(field).value = before;
  $(field).listeners.input();
  assert.equal($("email-password").placeholder, "Saved. Leave empty to keep it.");
}
for (const radio of $("email-security").querySelectorAll("input")) radio.checked = radio.value === "starttls";
$("email-security").querySelectorAll("input")[0].listeners.change();
$("email-port").value = "465";
$("email-port").listeners.input();
assert.equal($("email-password").placeholder, "Enter it again for this server.");
await submit("email-form");
assert.equal(api.calls.filter((c) => c.url === "/api/alerts/email").length, saves, "another security sent a kept password");
// Typed again, the new server is saved with it.
$("email-password").value = "the other password";
await submit("email-form");
assert.deepEqual(last("/api/alerts/email").body, { host: "mail.example.test", port: 465, security: "starttls", root: "", username: "alerts", password: "the other password",
  keep_password: false, from: "rootwell@example.test", to: ["night@example.test"] });
assert.equal(api.password, "the other password");
assert.equal($("email-password").placeholder, "Saved. Leave empty to keep it.");

// The mail server's authority: a public one, unless one saved in
// Certificates is chosen, and then only that one. With none saved, there is
// nothing to choose.
const sends = () => api.calls.filter((c) => c.url === "/api/alerts/email").length;
const company = "AA:" + "01:".repeat(30) + "01", lab = "BB:" + "02:".repeat(30) + "02";
assert.equal(trustRadio("public").checked, true);
assert.equal(trustRadio("saved").disabled, true, "with none saved, a saved authority cannot be chosen");
assert.equal($("email-trust-note").text(), "None is saved in Certificates yet");
assert.equal($("email-authority-field").hidden, true);
api.authorities = [{ fingerprint: company, name: "Company Root", not_after: "2036-01-01T00:00:00Z" }, { fingerprint: lab, name: "Lab Root", not_after: "2030-06-01T00:00:00Z" }];
await $("email-test").listeners.click();
await settle();
assert.equal(trustRadio("saved").disabled, false);
assert.equal($("email-trust-note").text(), "Only the one you choose");
assert.deepEqual($("email-authority").children.map((o) => o.value), ["", company, lab]);
assert.match($("email-authority").children[1].textContent, /^Company Root · ends .+2036/);
chooseTrust("saved");
assert.equal($("email-authority-field").hidden, false);
let before = sends();
await submit("email-form");
assert.match($("email-status").text(), /Choose the authority that vouches for the mail server\./);
assert.equal(sends(), before, "saved without an authority");
$("email-authority").value = lab;
$("email-authority").listeners.change();
assert.equal($("email-authority-print").text(), "SHA-256 " + lab, "the page shows which authority, by its fingerprint");
assert.equal($("email-password").placeholder, "Enter it again for this server.");
await submit("email-form");
assert.match($("email-status").text(), /the authority changed, so enter the password again\./);
assert.equal(sends(), before, "another authority sent a kept password");
$("email-password").value = "the lab password";
await submit("email-form");
assert.deepEqual(last("/api/alerts/email").body, { host: "mail.example.test", port: 465, security: "starttls", root: lab, username: "alerts", password: "the lab password",
  keep_password: false, from: "rootwell@example.test", to: ["night@example.test"] });
assert.equal(api.email.root, lab);
assert.equal(trustRadio("saved").checked, true);
assert.equal($("email-authority").value, lab);
assert.equal($("email-authority-field").hidden, false);
assert.equal($("email-password").placeholder, "Saved. Leave empty to keep it.");
$("email-to").value = "day@example.test";
await submit("email-form");
assert.deepEqual([last("/api/alerts/email").body.root, last("/api/alerts/email").body.keep_password], [lab, true], "the same authority keeps the password");
// A public authority, with the saved one still in the list, is another trust.
chooseTrust("public");
assert.equal($("email-authority-field").hidden, true);
assert.equal($("email-authority-print").text(), "");
assert.equal($("email-password").placeholder, "Enter it again for this server.");
chooseTrust("saved");
assert.equal($("email-password").placeholder, "Saved. Leave empty to keep it.");
// Removed from Certificates, it is no longer offered, and the page says so.
api.authorities = api.authorities.slice(0, 1);
await $("email-test").listeners.click();
await settle();
assert.match($("email-status").text(), /The authority chosen for this server is no longer in Certificates\./);
assert.deepEqual($("email-authority").children.map((o) => o.value), ["", company]);
assert.equal($("email-authority").value, "");
before = sends();
await submit("email-form");
assert.match($("email-status").text(), /Choose the authority that vouches for the mail server\./);
assert.equal(sends(), before);
// Back to a public authority: another trust, so the password again.
chooseTrust("public");
assert.equal($("email-authority-field").hidden, true);
assert.equal($("email-password").placeholder, "Enter it again for this server.");
$("email-password").value = "the public password";
await submit("email-form");
assert.equal(last("/api/alerts/email").body.root, "");
assert.equal(api.email.root, undefined);
assert.equal($("email-password").placeholder, "Saved. Leave empty to keep it.");

// Turning off forgets the secret, and needs the phone code too.
api.fresh = false;
api.freshAnswer = false;
await $("telegram-off").listeners.click();
await settle();
assert.match($("telegram-status").text(), /Nothing changed\. That needs a code from your phone\./);
assert.equal($("telegram-state").text(), "On");
api.freshAnswer = true;
await $("telegram-off").listeners.click();
await settle();
assert.match($("telegram-status").text(), /Telegram alerts are off, and the token is forgotten\./);
assert.equal($("telegram-state").text(), "Off");
assert.equal(api.token, "");

// The log: what failed says why.
api.log.unshift({ at: "2026-11-27T11:00:00Z", subject: "Rootwell: shop.test ends in 14 days", results: { email: "The mail server did not accept the user name and password.", telegram: "" } });
await $("email-test").listeners.click();
await settle();
assert.match($("log").text(), /Rootwell: shop\.test ends in 14 days .+ E-mail: The mail server did not accept the user name and password\. E-mail Telegram/);

// The latest twenty are listed, and the older ones behind a button.
for (let i = 1; i <= 21; i++) api.log.unshift({ at: "2026-11-27T12:00:00Z", subject: `Rootwell: site${i}.test has a problem`, results: { telegram: "Telegram could not be reached." } });
const kept = api.log.length + 1;
await $("email-test").listeners.click();
await settle();
assert.equal($("log").children.length, 21);
assert.equal($("log").children[0].text().includes("a test alert"), true);
assert.equal($("log").children[20].text(), `Show ${kept - 20} older`);
$("log").children[20].listeners.click();
assert.equal($("log").children.length, kept);
assert.match($("log").text(), /site1\.test has a problem .+ends in 14 days/);
assert.doesNotMatch($("log").text(), /Show \d+ older/);

// Leaving the page forgets what was typed into the secret fields.
$("email-password").value = "typed";
$("telegram-token").value = "typed";
win.listeners.pagehide();
assert.equal($("email-password").value, "");
assert.equal($("telegram-token").value, "");

console.log("Alerts saves Telegram and e-mail, trusts only the mail authority chosen, keeps secrets unseen, asks for a phone code to change them, and shows what was sent.");
