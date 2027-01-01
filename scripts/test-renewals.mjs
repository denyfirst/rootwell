// Drives the Renewals page: its own HTML, read into a small stand-in for a
// document, with the real ui.js and renewals.js, against a stand-in for
// Rootwell. It checks what the page asks for, what it sends, and what it shows.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { checkHeaders, pageFor } from "./page-key-fixture.mjs";

const rootwellPage = pageFor();
const read = (path) => fs.readFileSync(new URL("../" + path, import.meta.url), "utf8");
const source = read("cmd/rootwelld/auth/renewals.js");
const html = read("cmd/rootwelld/auth/renewals.html");

// ── What the page may do at all ──────────────────────────────────────────
assert.doesNotMatch(source, /innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage|console\.|eval\(|new Function/);
assert.deepEqual([...new Set([...source.matchAll(/"(\/api\/[^"]+)"/g)].map((m) => m[1]))].sort(), [
  "/api/deliveries/attach", "/api/deliveries/detach", "/api/deliveries/now", "/api/deliveries/places", "/api/inventory", "/api/renewals",
  "/api/renewals/account-key", "/api/renewals/agree", "/api/renewals/get", "/api/renewals/go-on", "/api/renewals/installed", "/api/renewals/key",
  "/api/renewals/key/remove", "/api/renewals/now", "/api/renewals/off", "/api/renewals/on", "/api/renewals/paths", "/api/renewals/revoke", "/api/renewals/stolen", "/api/renewals/terms"]);
// The one address the script itself knows, besides those Let's Encrypt gives for its terms.
assert.deepEqual([...source.matchAll(/https:\/\/[^"\s]*/g)].map((m) => m[0]), ["https://desec.io/tokens/"]);
assert.match(html, /<a class="nav-item" href="\/renewals" aria-current="page">/);
assert.ok(!html.toLowerCase().includes(" style="), "no inline style");
for (const tag of html.toLowerCase().split("<script").slice(1)) assert.ok(tag.startsWith(' src="/'), "every script is a file: " + tag.slice(0, 40));
assert.ok(html.includes('<script src="/fresh.js" defer></script>'), "a change asks for a phone code");
// A field for a secret shows nothing and is not remembered.
for (const id of ["line-route53", "line-azure", "desec-secret", "proofs-secret", "own-secret"]) {
  const field = new RegExp(`<input[^>]* id="${id}"[^>]*>`).exec(html)[0];
  assert.ok(field.includes('type="password"') && field.includes('autocomplete="off"') && field.includes("maxlength="), field);
}

// ── A small document ─────────────────────────────────────────────────────
const voids = new Set(["br", "hr", "img", "input", "link", "meta"]);
const words = (s) => s.replace(/\s+/g, " ").trim();
class Node {
  constructor(tag) {
    this.tag = tag; this.children = []; this.parent = null; this.attributes = {}; this.listeners = {}; this.own = "";
    this.value = ""; this.checked = false; this.disabled = false; this.focused = 0;
    const attributes = this.attributes;
    this.dataset = new Proxy({}, {
      get: (_, name) => attributes["data-" + name], set: (_, name, value) => { attributes["data-" + name] = String(value); return true; } });
  }
  get id() { return this.attributes.id || ""; }
  set id(v) { this.attributes.id = v; }
  get className() { return this.attributes.class || ""; }
  set className(v) { this.attributes.class = String(v); }
  get hidden() { return "hidden" in this.attributes; }
  set hidden(v) { if (v) this.attributes.hidden = ""; else delete this.attributes.hidden; }
  get href() { return this.attributes.href || ""; }
  set href(v) { this.attributes.href = String(v); }
  get type() { return this.attributes.type || ""; }
  set type(v) { this.attributes.type = v; }
  get textContent() { return this.tag === "#text" ? this.own : this.children.map((c) => c.textContent).join(""); }
  set textContent(v) { this.replaceChildren(...(String(v) ? [text(String(v))] : [])); }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  getAttribute(name) { return this.attributes[name] ?? null; }
  removeAttribute(name) { delete this.attributes[name]; }
  appendChild(child) { child.parent = this; this.children.push(child); return child; }
  append(...children) { for (const c of children) this.appendChild(c); }
  replaceChildren(...children) { this.children = []; this.append(...children); }
  addEventListener(name, fn) { (this.listeners[name] ||= []).push(fn); }
  send(name, more = {}) { const event = { preventDefault() {}, currentTarget: this, target: this, ...more }; for (const fn of this.listeners[name] || []) fn(event); }
  focus() { this.focused++; }
  scrollIntoView() {}
  all() { return this.children.flatMap((c) => c.tag === "#text" ? [] : [c, ...c.all()]); }
  // tag, .class, [attribute], [attribute=value] and one :not([attribute=value]).
  is(selector) {
    const [, tag, rest] = /^([a-z0-9]*)(.*)$/.exec(selector);
    if (tag && tag !== this.tag) return false;
    return [...rest.matchAll(/:not\(\[([\w-]+)=([\w-]+)\]\)|\[([\w-]+)(?:=([\w-]+))?\]|\.([\w-]+)|(.)/g)].every(([, no, noValue, name, value, klass, other]) => {
      assert.equal(other, undefined, "a selector this document does not know: " + selector);
      if (no) return this.attributes[no] !== noValue;
      if (klass) return this.className.split(/\s+/).includes(klass);
      return name in this.attributes && (value === undefined || this.attributes[name] === value);
    });
  }
  querySelectorAll(selector) { return this.all().filter((n) => n.is(selector)); }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  // What a person sees: nothing that is hidden, or inside something hidden.
  seen() { for (let n = this; n; n = n.parent) if (n.hidden) return false; return true; }
  shown() { return this.hidden ? "" : this.tag === "#text" ? this.own : this.children.map((c) => c.shown()).join(" "); }
}
function text(value) { const node = new Node("#text"); node.own = value; return node; }
function parse(source) {
  const root = new Node("html");
  let at = root;
  for (const m of source.matchAll(/<!--[\s\S]*?-->|<!doctype[^>]*>|<(\/?)([a-zA-Z][\w-]*)((?:\s+[\w-]+(?:="[^"]*")?)*)\s*(\/?)>|([^<]+)/gi)) {
    const [, closing, tag, attributes, selfClosing, plain] = m;
    if (plain !== undefined) { if (plain.trim()) at.appendChild(text(words(plain))); continue; }
    if (!tag) continue;
    if (closing) { assert.equal(at.tag, tag.toLowerCase(), "the page's elements close in order"); at = at.parent; continue; }
    const node = new Node(tag.toLowerCase());
    for (const [, name, value] of attributes.matchAll(/([\w-]+)(?:="([^"]*)")?/g)) node.attributes[name] = value ?? "";
    node.value = node.attributes.value || "";
    node.disabled = "disabled" in node.attributes;
    at.appendChild(node);
    if (!selfClosing && !voids.has(node.tag)) at = node;
  }
  assert.equal(at, root, "every element is closed");
  return root;
}
{
  const ids = parse(html).all().map((n) => n.id).filter(Boolean);
  assert.equal(new Set(ids).size, ids.length, "every id is there once");
  for (const [, id] of source.matchAll(/\$\("([\w-]+)"\)/g)) assert.ok(ids.includes(id), "the page has #" + id);
  for (const [, id] of html.matchAll(/(?:data-copy|for|aria-labelledby)="([^"]+)"/g)) assert.ok(ids.includes(id), "the page has #" + id);
}

// ── A stand-in for Rootwell ──────────────────────────────────────────────
const settle = async () => { for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };
const fp = (c) => Array(32).fill(c).join(":");
const plain = (c) => c.toLowerCase().repeat(32);
const day = (n) => new Date(Date.now() + n * 864e5).toISOString();
const cert = (c, names, end, more) => ({ fingerprint: fp(c), subject: "CN=" + names[0], issuer: "CN=E7", not_before: day(end - 90), not_after: day(end), dns_names: names, ip_addresses: [], ...more });
const account = { terms: "https://letsencrypt.org/documents/LE-SA-v1.8.pdf", agreed: day(-3), address: "https://acme-v02.api.letsencrypt.org/acme/acct/123" };
const nothing = () => ({ held: false, account: null, places: [], renewals: [], waiting: [], deliveries: [], revocations: [] });
const lines = { route53: "aws lines", azure: "az lines", bind: "bind lines", knot: "knot lines" };
const secret = "S3cret-value-nobody-shows";

// at: what the page's address ends with. world.state is what /api/renewals answers;
// world.answers holds one answer for a path, or a function of what was sent.
async function open(world, at = "") {
  world.sent = []; world.timers = []; world.copied = []; world.state ||= nothing(); world.records ||= []; world.answers ||= {}; world.asked = 0;
  const root = parse(html);
  const byId = new Map(root.all().filter((n) => n.id).map((n) => [n.id, n]));
  const page = new Node("#document");
  page.appendChild(root);
  const windows = new Node("#window");
  const document = {
    hidden: false, body: root.querySelector("body"), getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => new Node(tag), createElementNS: (_, tag) => new Node(tag),
    querySelector: (s) => root.querySelector(s), querySelectorAll: (s) => root.querySelectorAll(s), addEventListener: (name, fn) => page.addEventListener(name, fn),
  };
  const location = { hash: at, pathname: "/renewals" };
  const fetch = async (url, options) => {
    checkHeaders(rootwellPage, options);
    assert.equal(options.credentials, "same-origin");
    assert.equal(options.redirect, "error");
    assert.equal(options.cache, "no-store");
    const body = options.body === undefined ? null : JSON.parse(options.body);
    assert.equal(options.method, body ? "POST" : "GET");
    world.sent.push([url, body]);
    let answer = world.answers[url];
    if (typeof answer === "function") answer = await answer(body);
    if (answer === undefined) answer = url === "/api/renewals" ? world.state : url === "/api/inventory" ? { generation: 1, records: world.records, requests: [] } : {};
    const [status, value] = Array.isArray(answer) ? answer : [200, answer];
    return { ok: status < 300, status, text: async () => typeof value === "string" ? value : JSON.stringify(value) };
  };
  const context = { document, location, fetch, rootwellPage, URL, Date, JSON, Intl, console, encodeURIComponent, decodeURIComponent, TextDecoder, TextEncoder, Uint8Array,
    history: { replaceState: (_, __, to) => { location.hash = ""; world.address = to; } },
    navigator: { clipboard: { writeText: async (value) => { if (world.noClipboard) throw new Error("no"); world.copied.push(value); } } },
    setTimeout: (fn, after) => world.timers.push({ fn, after }), clearTimeout: (id) => { if (id) world.timers[id - 1].fn = null; },
    addEventListener: (name, fn) => windows.addEventListener(name, fn), rootwellFresh: async () => { world.asked++; return world.fresh !== false; } };
  vm.createContext(context);
  vm.runInContext(read("web/workbench/ui.js"), context, { filename: "ui.js" });
  vm.runInContext(source, context, { filename: "renewals.js" });
  await settle();
  const $ = (id) => { assert.ok(byId.has(id), "#" + id); return byId.get(id); };
  const press = async (node) => {
    assert.ok(node, "there is such a button");
    assert.ok(node.seen(), "nobody can press what is hidden: " + words(node.textContent));
    assert.ok(!node.disabled, "a button that takes a press: " + words(node.textContent));
    let form = node;
    while (form && form.tag !== "form") form = form.parent;
    if (node.type === "submit") form.send("submit"); else node.send("click");
    await settle();
  };
  const out = { $, world, document, windows, page, location, press,
    button: (within, label) => $(within).querySelectorAll("button").find((b) => words(b.textContent) === label && b.seen()),
    says: (id) => words($(id).shown()),
    tick: async () => { const t = world.timers.filter((t) => t.fn && t.after === 5000).at(-1); assert.ok(t, "the page asks again by itself"); const { fn } = t; t.fn = null; fn(); await settle(); },
    waits: () => world.timers.some((t) => t.fn && t.after === 5000),
    // The step that is open, by its number, and how the four stand.
    step: () => ["way-names", "way-terms", "way-dns", "way-on"].findIndex((id) => $(id).dataset.state === "now") + 1,
    how: () => ["cname", "route53", "azure", "desec", "proofs", "own"].filter((h) => $("how-" + h).seen()),
    choose: async (value) => { $("hosts").send("change", { target: { value } }); await settle(); },
    rows: (id) => $(id).children.map((n) => words(n.shown())),
    posts: () => world.sent.filter(([, body]) => body).map(([url, body]) => [url.replace("/api/", ""), body]) };
  return out;
}
const path = (name, more) => ({ record: "_acme-challenge." + name, names: [name], zone: "example.org", host: "", servers: ["ns1.registrar.example"], ...more });
const need = (more) => ({ zone: "example.org", host: "", records: ["_acme-challenge.shop.example.org"], lines, ...more });

// ── The first one, from nothing to the end ───────────────────────────────
{
  const world = { answers: { "/api/renewals/terms": { terms: account.terms } } };
  const p = await open(world);
  assert.match(p.says("renewals"), /No certificate renews by itself yet/);
  assert.equal(p.$("start").hidden, true, "one button to begin with, not two");
  for (const id of ["way", "waiting", "here", "known", "keys", "authority", "held", "ask", "put", "scrim"]) assert.equal(p.$(id).hidden, true, id);
  assert.equal(p.waits(), false, "nothing runs, so nothing is asked again");

  await p.press(p.$("start-empty"));
  assert.equal(p.step(), 1);
  assert.equal(p.$("renewals").seen(), false, "the page is about the new renewal alone");
  assert.equal(p.$("own-certificates").hidden, true, "there is none to offer");
  await p.press(p.$("names-next"));
  assert.match(p.says("way-status"), /Type a name first/);
  p.$("name").value = "192.0.2.1";
  await p.press(p.$("names-next"));
  assert.match(p.says("way-status"), /no address/);
  assert.equal(p.step(), 1);
  p.$("name").value = "https://Shop.Example.org/x www.shop.example.org";
  await p.press(p.$("names-next"));
  assert.equal(p.says("way-names-done"), "shop.example.org, www.shop.example.org");

  // The terms are read first, at an address of Let's Encrypt.
  assert.equal(p.step(), 2);
  assert.equal(p.$("terms").href, account.terms);
  assert.equal(p.$("way-terms").querySelector("h4").focused, 1, "the keyboard goes on where the page does");
  assert.equal(p.$("way-terms").getAttribute("aria-current"), "step");
  // Every change asks for a code from the phone, once, and is then sent again.
  let asked = 0;
  world.answers["/api/renewals/agree"] = () => { if (!asked++) return [428, "Enter a code from your phone first."]; world.state = { ...nothing(), account }; return {}; };
  world.answers["/api/renewals/paths"] = { paths: [path("shop.example.org"), path("www.shop.example.org")], needs: [need()] };
  await p.press(p.$("agree"));
  assert.equal(world.asked, 1);
  assert.deepEqual(p.posts().slice(-3), [["renewals/agree", { terms: account.terms }], ["renewals/agree", { terms: account.terms }],
    ["renewals/paths", { names: ["shop.example.org", "www.shop.example.org"], id: "" }]]);

  // The DNS is at a company that has no key for proofs alone.
  assert.equal(p.step(), 3);
  assert.deepEqual(p.how(), ["proofs"]);
  assert.equal(p.says("need-at"), "The DNS of example.org is at ns1.registrar.example.");
  assert.equal(p.$("dns-names").hidden, true, "both names lack the same");
  assert.equal(p.$("again-row").hidden, true, "a new key is brought back, not looked for");
  await p.press(p.button("how-proofs", "Save the key"));
  assert.match(p.says("way-status"), /still empty/);
  assert.equal(world.sent.filter(([url]) => url === "/api/renewals/key").length, 0);
  p.$("proofs-page").value = "https://desec.io/tokens/1ab70ce0-de5e-4c00-8000-00000000000b/policies";
  p.$("proofs-secret").value = secret;
  world.answers["/api/renewals/key"] = [409, { error: "The key can write more than proofs." }];
  await p.press(p.button("how-proofs", "Save the key"));
  assert.equal(p.says("way-status"), "The key can write more than proofs.");
  assert.equal(p.$("proofs-secret").value, secret, "a refusal leaves what was typed");
  world.answers["/api/renewals/key"] = {};
  world.answers["/api/renewals/paths"] = { proofs: "acme-proofs.dedyn.io", paths: [path("shop.example.org"), path("www.shop.example.org", { leads: "old.example.net" })], needs: [need()] };
  await p.press(p.button("how-proofs", "Save the key"));
  assert.deepEqual(p.posts().at(-2), ["renewals/key", { id: "", key: { token: "https://desec.io/tokens/1ab70ce0-de5e-4c00-8000-00000000000b/policies", secret } }]);
  assert.equal(p.$("proofs-secret").value, "", "and one that was kept is gone from the page");

  // Then each record sends its proof there.
  assert.deepEqual(p.how(), ["cname"]);
  assert.match(p.says("cname-why"), /add these 2 records\. They send the proofs to acme-proofs\.dedyn\.io/);
  const records = p.$("cname-records").children.map((c) => words(c.shown()));
  assert.equal(records[0], "Type CNAME Name _acme-challenge.shop.example.org Copy Some companies want only the first part: _acme-challenge.shop Leads to shop.example.org.acme-proofs.dedyn.io Copy");
  assert.equal(records[1], "Type CNAME Name _acme-challenge.www.shop.example.org Copy Leads to www.shop.example.org.acme-proofs.dedyn.io Copy Now it leads to old.example.net.");
  await p.press(p.$("cname-records").querySelectorAll("button")[1]);
  assert.deepEqual(world.copied, ["shop.example.org.acme-proofs.dedyn.io"]);
  assert.equal(p.$("again-row").hidden, false);
  // One of two is there.
  world.answers["/api/renewals/paths"] = { proofs: "acme-proofs.dedyn.io", paths: [path("shop.example.org", { place: "p1" }), path("www.shop.example.org")], needs: [need()] };
  await p.press(p.$("again"));
  assert.equal(p.step(), 3);
  assert.equal(p.$("cname-records").children.length, 1, "only what is missing");
  assert.deepEqual(p.rows("dns-names"), ["shop.example.org Ready", "www.shop.example.org Missing"]);
  assert.equal(p.$("dns-names").hidden, false, "now each says how it stands");
  world.answers["/api/renewals/paths"] = { proofs: "acme-proofs.dedyn.io", paths: [path("shop.example.org", { place: "p1" }), path("www.shop.example.org", { place: "p1" })] };
  await p.press(p.$("again"));
  assert.equal(p.step(), 4);
  assert.match(p.says("on-text"), /gets the certificate now/);
  world.answers["/api/renewals/get"] = () => { world.state = { ...world.state, renewals: [{ id: "r1", names: ["shop.example.org", "www.shop.example.org"], works: true, step: "placing" }] }; return {}; };
  await p.press(p.$("turn-on"));
  assert.deepEqual(p.posts().at(-1), ["renewals/get", { names: ["shop.example.org", "www.shop.example.org"] }]);
  assert.equal(p.$("way").hidden, true);
  assert.equal(p.$("start").hidden, false);
  assert.match(p.says("status"), /renews by itself from now on/);
  assert.deepEqual(p.rows("renewals-list"), ["shop.example.org and www.shop.example.org Asking Let's Encrypt The first one is on its way Turn off"]);

  // It is followed by itself, without the list of certificates, which would keep the
  // session open; that one is asked for when a certificate came that is not known.
  const from = world.sent.length;
  world.state.renewals[0].step = "showing";
  await p.tick();
  assert.deepEqual(world.sent.slice(from), [["/api/renewals", null]]);
  assert.match(p.rows("renewals-list")[0], /Waiting until every server of your DNS shows the proof/);
  p.document.hidden = true;
  await p.tick();
  assert.equal(world.sent.length, from + 1, "a page nobody looks at asks for nothing");
  assert.equal(p.waits(), false);
  world.state.renewals = [{ id: "r1", names: ["shop.example.org"], certificate: fp("AA"), works: false, at: day(60), proven: day(0) }];
  world.records = [cert("AA", ["shop.example.org"], 90)];
  p.document.hidden = false;
  p.page.send("visibilitychange");
  await settle();
  assert.deepEqual(world.sent.slice(from + 1), [["/api/renewals", null], ["/api/inventory", null]]);
  assert.match(p.rows("renewals-list")[0], /^shop\.example\.org The next one: about .+ The names were proven last on .+ The one in use ends on .+ Renews by itself Renew now Turn off$/);
  assert.equal(p.waits(), false, "and it ends when nothing runs");
}

// ── Terms that are not Let's Encrypt's, and new ones ─────────────────────
for (const terms of ["https://letsencrypt.org.evil.test/x", "http://letsencrypt.org/x", "javascript:alert(1)", "https://evilletsencrypt.org/", ""]) {
  const p = await open({ answers: { "/api/renewals/terms": { terms } } });
  await p.press(p.$("start-empty"));
  p.$("name").value = "a.example.org";
  await p.press(p.$("names-next"));
  assert.equal(p.step(), 2);
  assert.equal(p.$("agree").disabled, true, terms);
  assert.equal(p.$("terms").hidden, true, terms);
  assert.equal(p.$("terms").href, "", terms);
  assert.match(p.says("way-status"), /cannot use/);
}
{
  const world = { answers: { "/api/renewals/terms": { terms: account.terms }, "/api/renewals/agree": [409, { error: "These are not the terms any more." }] } };
  const p = await open(world);
  await p.press(p.$("start-empty"));
  p.$("name").value = "a.example.org";
  await p.press(p.$("names-next"));
  world.answers["/api/renewals/terms"] = { terms: "https://letsencrypt.org/documents/new.pdf" };
  await p.press(p.$("agree"));
  assert.equal(p.says("way-status"), "These are not the terms any more.");
  assert.equal(p.$("terms").href, "https://letsencrypt.org/documents/new.pdf", "the new ones are there to read");
  assert.equal(p.step(), 2);
}

// ── A certificate that is here ───────────────────────────────────────────
{
  const mine = [cert("AA", ["shop.example.org"], 24), cert("BB", ["old.example.org"], 10, { replaced_by: fp("AA") }), cert("CC", ["done.example.org"], 30),
    cert("DD", ["soon.example.org"], 5), cert("EE", ["ip.example.org"], 5, { ip_addresses: ["192.0.2.1"] }), cert("FF", ["localhost"], 5), cert("11", [], 5)];
  const world = { records: mine, state: { ...nothing(), account, renewals: [{ id: "r", names: ["done.example.org"], certificate: fp("CC"), works: false }] },
    answers: { "/api/renewals/paths": { paths: [path("shop.example.org", { place: "p1" })], needs: [] } } };
  let p = await open(world);
  await p.press(p.$("start"));
  assert.deepEqual(p.$("own-row").children.map((b) => words(b.shown()).split(",")[0]), ["soon.example.org", "shop.example.org"], "those that can, the soonest first");
  await p.press(p.$("own-row").children[1]);
  assert.equal(p.step(), 4, "the terms are agreed to and the DNS is ready");
  assert.match(p.says("on-text"), /proves the names once now/);
  await p.press(p.$("turn-on"));
  assert.deepEqual(p.posts().at(-1), ["renewals/on", { fingerprint: fp("AA") }]);

  // The links from Certificates lead here.
  p = await open(world, "#" + plain("AA"));
  assert.equal(p.step(), 4);
  assert.equal(p.says("way-names-done"), "shop.example.org");
  await p.press(p.$("way-close"));
  assert.equal(p.location.hash, "", "a page loaded again does not open it once more");
  p = await open(world, "#" + plain("CC"));
  assert.equal(p.$("way").hidden, true, "that one renews already");
  p = await open(world, "#" + plain("99"));
  assert.equal(p.$("way").hidden, true, "that one is not here");
  p = await open(world, "#new");
  assert.equal(p.step(), 1);
}

// ── Where the DNS is ─────────────────────────────────────────────────────
const at = async (paths, places = []) => open({ records: [cert("AA", ["shop.example.org"], 24)], state: { ...nothing(), account, places }, answers: { "/api/renewals/paths": paths } }, "#" + plain("AA"));
for (const [host, field, says] of [["route53", "line-route53", "at Amazon Route 53"], ["azure", "line-azure", "at Azure DNS"]]) {
  const p = await at({ paths: [path("shop.example.org", { host })], needs: [need({ host })] });
  assert.deepEqual(p.how(), [host]);
  assert.equal(p.says("need-at"), `The DNS of example.org is ${says}.`);
  assert.equal(p.says("lines-" + host), lines[host]);
  await p.press(p.$("how-" + host).querySelector("[data-copy]"));
  assert.deepEqual(p.world.copied, [lines[host]], "what is copied is what is shown");
  p.$(field).value = host + " A B C";
  await p.press(p.button("how-" + host, "Save the key"));
  assert.deepEqual(p.posts().find(([url]) => url === "renewals/key")[1], { id: "", key: { line: host + " A B C" } });
}
{
  const p = await at({ paths: [path("shop.example.org", { host: "desec" })], needs: [need({ host: "desec" })] });
  assert.deepEqual(p.how(), ["desec"]);
  assert.match(p.says("desec-records"), /^Domain example\.org Copy Subname _acme-challenge\.shop Copy Record Set Type TXT$/);
  assert.equal(p.$("how-desec").querySelectorAll("li").filter((li) => li.seen()).length, 5);
  // It is somewhere else after all.
  assert.equal(p.$("hosts").hidden, true);
  await p.press(p.$("need-other"));
  assert.equal(p.$("hosts").querySelectorAll("input").find((i) => i.checked).value, "desec");
  await p.choose("own");
  assert.deepEqual(p.how(), ["own"]);
  assert.equal(p.says("lines-bind"), lines.bind);
  p.$("own-server").value = "ns1.example.org";
  p.$("own-algorithm").value = "hmac-sha512";
  p.$("own-secret").value = secret;
  await p.press(p.button("how-own", "Save the key"));
  assert.deepEqual(p.posts().find(([url]) => url === "renewals/key")[1], { id: "", key: { server: "ns1.example.org", zone: "example.org", algorithm: "hmac-sha512", secret } });
  await p.choose("other");
  assert.deepEqual(p.how(), ["proofs"]);
}
{
  // The key there is good, and only has to learn one more record.
  const desec = { id: "p1", kind: "desec", added: day(-9), key: "1ab7/../x", grants: [{ zone: "example.org", record: "_acme-challenge.www.example.org" }] };
  let p = await at({ paths: [path("shop.example.org", { host: "desec" })], needs: [need({ host: "desec", place: "p1", widen: true })] }, [desec]);
  assert.equal(p.$("desec-policies").href, "https://desec.io/tokens/1ab7%2F..%2Fx/policies");
  assert.equal(p.$("desec-policies").seen(), true);
  assert.equal(p.$("desec-secret").seen(), false, "no new key is asked for");
  assert.equal(p.$("again-row").hidden, false);
  // It is not good any more: a fresh one takes its place, but only at the same service.
  p = await at({ paths: [path("shop.example.org", { host: "desec" })], needs: [need({ host: "desec", place: "p1" })] }, [desec]);
  assert.equal(p.$("desec-secret").seen(), true);
  p.$("desec-page").value = "x"; p.$("desec-secret").value = secret;
  await p.press(p.button("how-desec", "Save the key"));
  assert.equal(p.posts().find(([url]) => url === "renewals/key")[1].id, "p1");
  p = await at({ paths: [path("shop.example.org", { host: "desec" })], needs: [need({ host: "desec", place: "p1" })] }, [desec]);
  await p.press(p.$("need-other"));
  await p.choose("route53");
  p.$("line-route53").value = "route53 A B C";
  await p.press(p.button("how-route53", "Save the key"));
  assert.equal(p.posts().find(([url]) => url === "renewals/key")[1].id, "");
}
{
  // Two zones, one after the other; and a name nobody knows.
  const p = await at({ paths: [path("shop.example.org", { host: "route53" }), { record: "_acme-challenge.x", names: ["x.nowhere.test"] }, path("a.example.net", { zone: "example.net", text: "It leads in a circle. <b>" })],
    needs: [need({ host: "route53" }), need({ zone: "example.net" })] });
  assert.deepEqual(p.rows("dns-names"), ["shop.example.org Missing", "x.nowhere.test The public DNS does not know this name. Is it written right, and is its domain registered? Missing", "a.example.net It leads in a circle. <b> Missing"]);
  assert.equal(p.says("need-more"), "After this one: example.net");
}
{
  // Rootwell could not look: it says so, and looking again is there.
  const p = await at([503, { error: "The DNS did not answer." }]);
  assert.equal(p.step(), 3);
  assert.equal(p.says("way-status"), "The DNS did not answer.");
  assert.equal(p.$("again").seen(), true);
  assert.equal(p.$("again").disabled, false);
  assert.equal(p.$("need").hidden, true);
}
{
  // An answer for a way that was closed meanwhile opens nothing.
  let release;
  const world = { records: [cert("AA", ["shop.example.org"], 24)], state: { ...nothing(), account }, answers: { "/api/renewals/paths": () => new Promise((done) => { release = () => done({ paths: [path("shop.example.org", { place: "p" })] }); }) } };
  const p = await open(world, "#" + plain("AA"));
  assert.match(p.says("way-status"), /Looking into the DNS/);
  await p.press(p.$("way-close"));
  await p.press(p.$("start-empty"));
  await p.press(p.$("names-next"));
  release();
  await settle();
  assert.equal(p.step(), 1);
  assert.match(p.says("way-status"), /Type a name first/, "nor takes away what was said since");
  // Leaving the page forgets what was pasted.
  p.$("own-secret").value = secret;
  p.windows.send("pagehide");
  assert.equal(p.$("own-secret").value, "");
}

// ── What there is, and what can be done with it ──────────────────────────
const full = () => ({ held: false, account, places: [
  { id: "p1", kind: "desec", added: day(-3), key: "1ab70ce0", grants: [{ zone: "acme-proofs.dedyn.io" }] },
  { id: "p2", kind: "own", server: "ns1.example.net", added: day(-1), key: "rootwell", grants: [1, 2, 3, 4, 5].map((n) => ({ zone: "example.net", record: `_acme-challenge.m${n}.example.net` })) }],
renewals: [
  { id: "r1", names: ["one.example.org"], certificate: fp("AA"), works: false, at: day(20) },
  { id: "r2", names: ["two.example.org"], certificate: fp("BB"), works: true, step: "checking", trial: true },
  { id: "r3", names: ["a.example.net", "b.example.net", "c.example.net"], certificate: fp("CC"), works: false, trouble: { reason: "dns-key", text: "The DNS key was not accepted. <img src=x>", person: true } },
  { id: "r4", names: ["four.example.org"], works: false, next: day(1), trouble: { reason: "answer", text: "Let's Encrypt did not answer.", person: false } },
  { id: "r5", names: ["five.example.org"], works: false, trouble: { reason: "terms", text: "The terms changed.", person: true } },
  { id: "r6", names: ["six.example.org"], works: false, trouble: { reason: "caa", text: "A CAA record forbids it.", person: true } }],
waiting: [{ certificate: fp("CC"), before: fp("DD"), since: day(-2) }, { certificate: fp("BB"), since: day(-1) }],
deliveries: [{ place: "web", program: "nginx", certificate: fp("AA"), done: fp("AA"), at: day(-2), seen: true, waits: false },
  { place: "files", program: "", certificate: fp("AA"), done: fp("AA"), at: day(-2), waits: false },
  { place: "mail", program: "postfix", certificate: fp("CC"), waits: true, trouble: { reason: "silent", text: "postfix did not start.", person: true } },
  { place: "chat", program: "x", certificate: fp("BB"), waits: true }], revocations: [] });
const kept = [cert("AA", ["one.example.org"], 50), cert("BB", ["two.example.org"], 40), cert("CC", ["a.example.net", "b.example.net", "c.example.net"], 30)];
{
  const world = { records: kept, state: full() };
  const p = await open(world);
  const date = String.raw`[A-Z][a-z]{2} \d{1,2}, \d{4}`;
  const like = (id, wanted) => {
    const rows = p.rows(id);
    assert.equal(rows.length, wanted.length, id);
    rows.forEach((row, i) => assert.match(row, new RegExp("^" + wanted[i].replace(/[.*+?()[\]{}|\\^$]/g, "\\$&").replaceAll("DATE", date) + "$")));
  };
  assert.equal(p.says("renewals-count"), "6 certificates");
  like("renewals-list", [
    "one.example.org The next one: about DATE The one in use ends on DATE Renews by itself Renew now Turn off",
    "two.example.org Let's Encrypt looks at the proof It proves the names once now, so that you know today whether it works. The one in use ends on DATE At work Turn off",
    "a.example.net and 2 more The DNS key was not accepted. <img src=x> The one in use ends on DATE Needs you Mend it Try now Turn off",
    "four.example.org Let's Encrypt did not answer. The next try: DATE Tries again Try now Turn off",
    "five.example.org The terms changed. Needs you Mend it Try now Turn off",
    "six.example.org A CAA record forbids it. Needs you Try now Turn off"]);
  assert.equal(p.$("renewals-list").children[1].querySelectorAll("i").map((i) => i.className).join(), "on,on,on,on", "a trial has four parts, and the fourth is under way");
  like("waiting-list", ["a.example.net and 2 more Rootwell got it on DATE. Every other server that uses the one before it needs this one now. Put it on this server Download It is installed",
    "two.example.org Rootwell got it on DATE. Put it where it is to be used. Put it on this server Download It is installed"]);
  assert.equal(p.$("waiting-list").querySelector("a").href, "/certificates#" + plain("CC"));
  like("here-list", ["web one.example.org nginx shows it since DATE In use Put it there again Stop", "files one.example.org Its files are in place since DATE In place Put it there again Stop",
    "mail a.example.net and 2 more postfix did not start. Needs you Try now Stop", "chat two.example.org Rootwell puts it there in a moment On its way Put it there again Stop"]);
  like("keys-list", ["deSEC It may write every proof in acme-proofs.dedyn.io Its number there: 1ab70ce0 · here since DATE Replace Remove",
    "Your DNS server, ns1.example.net It may write _acme-challenge.m1.example.net, _acme-challenge.m2.example.net, _acme-challenge.m3.example.net and 2 more Its number there: rootwell · here since DATE Replace Remove"]);
  assert.equal(p.$("agreed-terms").href, account.terms);
  assert.equal(p.says("caa"), `0 issue "letsencrypt.org; validationmethods=dns-01; accounturi=${account.address}"`);
  assert.equal(p.waits(), true);

  // What cannot be taken back is asked first, and "Leave it" leaves it.
  const nth = (id, i, label) => p.$(id).children[i].querySelectorAll("button").find((b) => words(b.textContent) === label);
  for (const [id, i, label, url, body] of [
    ["renewals-list", 0, "Renew now", "renewals/now", { id: "r1" }], ["renewals-list", 0, "Turn off", "renewals/off", { id: "r1" }],
    ["here-list", 0, "Stop", "deliveries/detach", { place: "web" }], ["keys-list", 0, "Remove", "renewals/key/remove", { id: "p1" }]]) {
    const before = p.posts().length;
    await p.press(nth(id, i, label));
    assert.equal(p.$("ask").hidden, false, label);
    assert.ok(p.$("ask-no").focused, "the safe answer is the one at hand");
    await p.press(p.$("ask-no"));
    assert.equal(p.$("ask").hidden, true);
    assert.equal(p.posts().length, before, label);
    await p.press(nth(id, i, label));
    p.page.send("keydown", { key: "Escape" });
    await settle();
    assert.equal(p.$("ask").hidden, true, "Escape is no");
    assert.equal(p.posts().length, before, label);
    await p.press(nth(id, i, label));
    await p.press(p.$("ask-yes"));
    assert.deepEqual(p.posts().slice(before), [[url, body]]);
  }
  for (const [id, i, label, url, body] of [
    ["renewals-list", 3, "Try now", "renewals/now", { id: "r4" }], ["here-list", 2, "Try now", "deliveries/now", { place: "mail" }],
    ["here-list", 0, "Put it there again", "deliveries/now", { place: "web" }], ["waiting-list", 0, "It is installed", "renewals/installed", { fingerprint: fp("CC") }]]) {
    await p.press(nth(id, i, label));
    assert.deepEqual(p.posts().at(-1), [url, body]);
  }
  await p.press(p.$("account-key"));
  assert.deepEqual(p.posts().at(-1), ["renewals/account-key", {}]);

  // A refusal is said; without a code nothing changes; a session that ended says so.
  world.answers["/api/renewals/now"] = [409, { error: "It is at work already." }];
  await p.press(nth("renewals-list", 3, "Try now"));
  assert.equal(p.says("status"), "It is at work already.");
  world.answers["/api/renewals/now"] = [428, "Enter a code from your phone first."];
  world.fresh = false;
  await p.press(nth("renewals-list", 3, "Try now"));
  assert.match(p.says("status"), /^Nothing changed\. /);
  world.answers["/api/renewals/now"] = [401, "sign in first"];
  await p.press(nth("renewals-list", 3, "Try now"));
  assert.equal(p.says("status"), "Your session has ended. Sign in again.");
  world.answers["/api/renewals/now"] = [500, "<html>"];
  await p.press(nth("renewals-list", 3, "Try now"));
  assert.equal(p.says("status"), "That did not work. Try again.");
  assert.equal(nth("renewals-list", 3, "Try now").disabled, false);
  let go;
  world.answers["/api/renewals/now"] = () => new Promise((done) => { go = () => done({}); });
  const slow = nth("renewals-list", 3, "Try now");
  await p.press(slow);
  assert.equal(slow.disabled, true, "a second press while the first is under way sends nothing");
  go();
  await settle();

  // What a person mends is mended on the same way of steps.
  world.answers = { "/api/renewals/paths": { paths: [path("a.example.net", { place: "p2" })] }, "/api/renewals/terms": { terms: account.terms } };
  await p.press(nth("renewals-list", 2, "Mend it"));
  assert.equal(p.says("way-title"), "Mend the renewal of a.example.net and 2 more");
  assert.equal(p.step(), 4);
  await p.press(p.$("turn-on"));
  assert.deepEqual(p.posts().at(-1), ["renewals/now", { id: "r3" }]);
  await p.press(nth("renewals-list", 4, "Mend it"));
  assert.equal(p.step(), 2, "new terms are agreed to again");
  await p.press(p.$("agree"));
  assert.equal(p.step(), 4);
  await p.press(p.$("way-close"));

  // A new key in the place of one: the DNS step alone.
  world.answers["/api/renewals/paths"] = { paths: [path("a.example.net", { zone: "example.net" })], needs: [need({ zone: "example.net" })] };
  await p.press(nth("keys-list", 1, "Replace"));
  assert.equal(p.says("way-title"), "A new DNS key");
  assert.deepEqual(p.posts().at(-1), ["renewals/paths", { names: ["a.example.net", "b.example.net", "c.example.net"], id: "p2" }]);
  for (const id of ["way-names", "way-terms", "way-on"]) assert.equal(p.$(id).hidden, true, id);
  assert.deepEqual(p.how(), ["own"]);
  p.$("own-server").value = "ns1.example.net"; p.$("own-algorithm").value = "hmac-sha256"; p.$("own-secret").value = secret;
  await p.press(p.button("how-own", "Save the key"));
  assert.equal(p.posts().at(-1)[1].id, "p2");
  assert.equal(p.$("way").hidden, true);
  assert.equal(p.says("status"), "Rootwell has the new key. Delete the old one where it was made.");
}

// ── A key somebody else may have ─────────────────────────────────────────
{
  const known = (c, more) => ({ certificate: fp(c), names: ["one.example.org"], ends: day(40), ...more });
  const world = { records: [...kept, cert("DD", ["old.example.org"], 9, { replaced_by: fp("CC") }), cert("EE", ["older.example.org"], 9, { replaced_by: fp("CC") })],
    state: { ...nothing(), account, renewals: [{ id: "r1", names: ["one.example.org"], certificate: fp("AA"), ours: true, works: false, at: day(20) }, { id: "r2", names: ["two.example.org"], certificate: fp("BB"), works: false, at: day(20) }],
      waiting: [{ certificate: fp("CC"), before: fp("DD"), since: day(0) }],
      revocations: [known("AA"), known("DD", { names: ["old.example.org"] }), known("EE"), known("99", { text: "Not yet. <b>", next: day(1), now: true }), known("88", { done: day(-1) })] } };
  let p = await open(world);
  const nth = (id, i, label) => p.$(id).children[i].querySelectorAll("button").find((b) => words(b.textContent) === label);
  const date = String.raw`[A-Z][a-z]{2} \d{1,2}, \d{4}`;
  const rows = p.rows("known-list");
  for (const [i, wanted] of ["one.example.org The new one is still to come. This one is revoked once it is in its place. It ends on DATE Waits Revoke now",
    "old.example.org It is revoked once the new one is in its place. Say so above when you installed it. It ends on DATE Waits Revoke now",
    "one.example.org It is revoked as soon as nothing is seen to use it. It ends on DATE Waits Revoke now",
    "one.example.org Not yet. <b> The next try: DATE It ends on DATE Tries again Revoke now",
    "one.example.org Let's Encrypt revoked it on DATE It ends on DATE Revoked"].entries()) assert.match(rows[i], new RegExp("^" + wanted.replaceAll(".", "\\.").replaceAll("DATE", date) + "$"));
  assert.equal(rows.length, 5);
  // The page follows one that nothing holds back any more, and those alone.
  assert.equal(p.waits(), true);
  world.state.revocations[2] = known("EE", { done: day(0) });
  await p.tick();
  assert.equal(p.waits(), false, "the others wait for a person, or for an hour");

  // To revoke what is in use shuts visitors out, so it is asked first.
  await p.press(nth("known-list", 1, "Revoke now"));
  assert.match(p.says("ask"), /refuse every website that still shows it\. It cannot be taken back/);
  assert.equal(p.$("ask-more").hidden, true, "no further choice here");
  await p.press(p.$("ask-no"));
  assert.deepEqual(p.posts(), []);
  world.answers["/api/renewals/revoke"] = () => { world.state.revocations[1].now = true; return {}; };
  await p.press(nth("known-list", 1, "Revoke now"));
  await p.press(p.$("ask-yes"));
  assert.deepEqual(p.posts(), [["renewals/revoke", { fingerprint: fp("DD") }]]);
  assert.match(p.rows("known-list")[1], /Asking Let's Encrypt to revoke it .* At work$/);
  assert.equal(p.waits(), true, "the page follows it");
  const from = world.sent.length;
  world.state.revocations[1] = known("DD", { done: day(0) });
  await p.tick();
  assert.deepEqual(world.sent.slice(from), [["/api/renewals", null]], "one that was deleted from the list is not looked for there");
  assert.equal(p.waits(), false);

  // "Renew now" asks whether the key is known, and only where Rootwell can have it revoked.
  await p.press(nth("renewals-list", 0, "Renew now"));
  assert.match(p.says("ask-more"), /^Somebody else may have the key\. Have the old certificate revoked/);
  p.$("ask-also").checked = true;
  await p.press(p.$("ask-no"));
  await p.press(nth("renewals-list", 0, "Renew now"));
  assert.equal(p.$("ask-also").checked, false, "a choice of before is not taken again");
  p.$("ask-also").checked = true;
  await p.press(p.$("ask-yes"));
  assert.deepEqual(p.posts().slice(1), [["renewals/stolen", { id: "r1" }]]);
  await p.press(nth("renewals-list", 1, "Renew now"));
  assert.equal(p.$("ask-more").hidden, true);
  assert.match(p.says("ask"), /ask whoever issued that certificate to revoke it/);
  await p.press(p.$("ask-yes"));
  assert.deepEqual(p.posts().at(-1), ["renewals/now", { id: "r2" }]);

  // Everything at once.
  await p.press(p.$("stolen"));
  await p.press(p.$("ask-no"));
  assert.deepEqual(p.posts().at(-1), ["renewals/now", { id: "r2" }]);
  await p.press(p.$("stolen"));
  assert.equal(p.$("ask-more").hidden, true);
  await p.press(p.$("ask-yes"));
  assert.deepEqual(p.posts().at(-1), ["renewals/stolen", { id: "" }]);
  assert.equal(p.says("status"), "New certificates are on their way.");
  await p.press(p.$("start"));
  assert.equal(p.$("known").hidden, true, "a new renewal has the page for itself");

  world.state = { ...world.state, held: true, revocations: [known("DD"), known("EE", { now: true })] };
  p = await open(world);
  assert.match(p.rows("known-list")[0], /Everything waits since the restore .* Waits$/);
  assert.match(p.rows("known-list")[1], /Everything waits since the restore .* Waits$/);
  assert.equal(p.waits(), false);
  await p.press(p.$("stolen"));
  await p.press(p.$("ask-yes"));
  assert.equal(p.says("status"), "New certificates come once renewals go on.");
}

// Only what is on its way is followed.
for (const [more, wanted] of [[{ deliveries: full().deliveries.slice(0, 3) }, false], [{ deliveries: full().deliveries.slice(3) }, true], [{ renewals: full().renewals.slice(2) }, false], [{ renewals: full().renewals.slice(1, 2) }, true]]) {
  const p = await open({ records: kept, state: { ...nothing(), account, ...more } });
  assert.equal(p.waits(), wanted);
}

// ── After a restore everything waits ─────────────────────────────────────
{
  const world = { records: kept, state: { ...full(), held: true } };
  const p = await open(world);
  assert.match(p.says("held"), /restored from a backup/);
  assert.equal(p.waits(), false);
  for (const id of ["renewals-list", "here-list"]) {
    for (const label of ["Renew now", "Try now", "Put it there again"]) assert.equal(p.button(id, label), undefined, label);
  }
  assert.match(p.rows("renewals-list")[0], /Everything waits since the restore .*Waits Turn off$/);
  assert.match(p.rows("here-list")[3], /Everything waits since the restore Waits Stop$/);
  await p.press(p.$("go-on"));
  assert.deepEqual(p.posts(), [["renewals/go-on", {}]]);
}

// ── Where on this server ─────────────────────────────────────────────────
{
  const places = [{ name: "mail", names: ["a.example.net"], files: ["/etc/ssl/mail.pem", "/etc/ssl/mail.key"], program: "postfix", fits: true }, { name: "web", names: ["one.example.org"], files: ["/etc/ssl/web.pem"], program: "nginx", fits: false },
    { name: "chat", names: ["a.example.net"], files: ["/etc/ssl/chat.pem"], program: "", fits: true, tied: fp("AA") }, { name: "imap", names: ["a.example.net"], files: ["/etc/ssl/imap.pem"], program: "dovecot", fits: true, tied: fp("CC") }];
  const world = { records: kept, state: full(), answers: { "/api/deliveries/places": { ready: true, places } } };
  let p = await open(world, "#put-" + plain("CC"));
  assert.equal(p.$("put").hidden, false);
  assert.deepEqual(p.posts(), [["deliveries/places", { fingerprint: fp("CC") }]]);
  assert.deepEqual(p.rows("put-places"), ["mail postfix: /etc/ssl/mail.pem, /etc/ssl/mail.key Put it here", "web nginx: /etc/ssl/web.pem It is for one.example.org, which this certificate is not.",
    "chat /etc/ssl/chat.pem Another certificate goes there: one.example.org. Stop that one first.", "imap dovecot: /etc/ssl/imap.pem It goes there"]);
  assert.equal(p.$("put-places").children[3].querySelector("button").disabled, true);
  assert.equal(p.$("put-setup").hidden, true);
  await p.press(p.button("put-places", "Put it here"));
  assert.deepEqual(p.posts().at(-1), ["deliveries/attach", { place: "mail", fingerprint: fp("CC") }]);
  assert.equal(p.$("put").hidden, true);
  assert.match(p.says("status"), /Rootwell puts it at mail now/);

  // Nothing on the server listens yet, or nothing there fits: the one line to run.
  for (const answer of [{ ready: false, places: [] }, { ready: true, places: places.slice(1, 2) }]) {
    world.answers["/api/deliveries/places"] = answer;
    p = await open(world);
    await p.press(p.button("waiting-list", "Put it on this server"));
    assert.equal(p.$("put-setup").hidden, false);
    assert.equal(p.says("put-command"), "sudo rootwell-deliver add");
  }
  world.answers["/api/deliveries/places"] = { ready: true, places };
  await p.press(p.$("put-again"));
  assert.equal(p.$("put-setup").hidden, true);
  world.answers["/api/deliveries/attach"] = [409, { error: "Something else goes there now." }];
  await p.press(p.button("put-places", "Put it here"));
  assert.equal(p.says("put-status"), "Something else goes there now.");
  assert.equal(p.$("put").hidden, false);
  p.page.send("keydown", { key: "Escape" });
  assert.equal(p.$("put").hidden, true);
}

console.log("Renewals leads through its four steps, sends each key once, asks before what cannot be taken back, and shows what Rootwell does by itself.");
