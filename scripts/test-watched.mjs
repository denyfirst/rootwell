// Drives the Watched sites page's real script (watched.js) against a stand-in
// DOM and a stand-in /api/watch, and checks what it sends and shows.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { checkHeaders, pageFor } from "./page-key-fixture.mjs";

const rootwellPage = pageFor();
const source = fs.readFileSync(new URL("../cmd/rootwelld/auth/watched.js", import.meta.url), "utf8");
const html = fs.readFileSync(new URL("../cmd/rootwelld/auth/watched.html", import.meta.url), "utf8");

assert.doesNotMatch(source, /innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage|console\.|eval\(|new Function/);
// The page asks only for the watched sites, to watch one, and to stop one,
// and reads the kept certificates for names to suggest.
assert.deepEqual([...new Set([...source.matchAll(/"(\/api\/[^"]+)"/g)].map((m) => m[1]))].sort(), ["/api/inventory", "/api/watch", "/api/watch/add", "/api/watch/remove"]);
assert.match(html, /<a class="nav-item" href="\/watched" aria-current="page">/);
assert.match(html, /<script src="\/fresh\.js" defer><\/script>/, "stopping may ask for a phone code");
assert.match(html, /nothing is kept here/, "the page says how it differs from Certificates");
assert.match(html, /<a href="\/certificates">Certificates<\/a>/);
// No inline style, and every script is a file from this server: read without
// regard to case, from each opening of a script element.
const lower = html.toLowerCase();
assert.ok(!lower.includes(" style="), "no inline style");
const scripts = lower.split("<script").slice(1);
assert.equal(scripts.length, 7);
for (const tag of scripts) assert.ok(tag.startsWith(" src=\"/") && tag.slice(0, tag.indexOf(">")).includes(".js\""), "every script is a file: " + tag.slice(0, 40));

class Node {
  constructor(tag) { this.tag = tag; this.children = []; this.textContent = ""; this.className = ""; this.hidden = false; this.disabled = false; this.value = ""; this.listeners = {}; this.type = ""; this.href = ""; this.attributes = {}; }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  appendChild(child) { this.children.push(child); return child; }
  replaceChildren(...children) { this.children = children; }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  text() { return [this.textContent, ...this.children.map((c) => c.text())].join(" ").replace(/\s+/g, " ").trim(); }
}

const answer = (status, body) => ({ ok: status >= 200 && status < 300, status, text: async () => (typeof body === "string" ? body : JSON.stringify(body)) });
const settle = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };

function page(watch) {
  const ids = {};
  const byId = (id) => ids[id] ??= new Node("div");
  const fetch = async (url, options) => {
    const body = options.body ? JSON.parse(options.body) : null;
    checkHeaders(rootwellPage, options);
    assert.equal(options.credentials, "same-origin");
    watch.calls.push({ url, method: options.method, body });
    if (url === "/api/watch") return watch.listing ? watch.listing() : answer(200, { sites: watch.sites });
    if (url === "/api/inventory") {
      assert.equal(options.method, "GET");
      return watch.inventory ? watch.inventory() : answer(200, { generation: 1, records: watch.records || [] });
    }
    if (url === "/api/watch/add") {
      if (watch.holdAdd) await watch.holdAdd;
      if (watch.sites.some((s) => s.target === body.target)) return answer(409, { error: "This website is watched already." });
      watch.sites.push({ target: body.target, added_at: "2026-11-30T10:00:00Z" });
      return answer(201, watch.sites.at(-1));
    }
    if (url === "/api/watch/remove") {
      if (!watch.fresh) return answer(428, "Enter a code from your phone first.");
      watch.sites = watch.sites.filter((s) => s.target !== body.target);
      return answer(204, "");
    }
    throw new Error("unexpected " + url);
  };
  vm.runInNewContext(source, {
    rootwellPage,
    document: { getElementById: byId, createElement: (t) => new Node(t), createElementNS: (_, t) => new Node(t) },
    fetch, URL, JSON, Number, Date, encodeURIComponent,
    rootwellFresh: async () => { watch.freshAsked++; watch.fresh = watch.freshAnswer; return watch.freshAnswer; },
  });
  const submit = async (value) => { ids["watch-site"].value = value; await ids["watch-form"].listeners.submit({ preventDefault() {} }); await settle(); };
  return { ids, submit };
}

// Nothing watched yet: the page says how to start.
{
  const watch = { sites: [], calls: [], fresh: true, freshAnswer: true, freshAsked: 0 };
  const p = page(watch);
  await settle();
  assert.equal(p.ids["watched-empty"].hidden, false);
  assert.equal(p.ids["watched-count"].textContent, "0 websites");
  assert.equal(p.ids["watched-list"].children.length, 0);
  assert.equal(p.ids["watched-list"].hidden, true, "no empty box above the empty state");
  assert.equal(p.ids.suggest.hidden, true, "no kept names, no suggestions");

  // An empty or spaced name is refused on the page; nothing is sent.
  for (const bad of ["", "   ", "two words.example", "https://bücher.example/path"]) {
    await p.submit(bad);
    assert.match(p.ids["watch-status"].textContent, /Enter a website/, JSON.stringify(bad));
    assert.equal(p.ids["watch-status"].className, "error-text");
  }
  assert.equal(watch.calls.filter((c) => c.url === "/api/watch/add").length, 0);

  // Adding one lists it at once, waiting for its first check.
  await p.submit("  shop.example.com ");
  assert.deepEqual(watch.calls.filter((c) => c.url === "/api/watch/add").map((c) => c.body), [{ target: "shop.example.com" }]);
  assert.equal(p.ids["watch-site"].value, "", "the field empties");
  assert.match(p.ids["watch-status"].textContent, /^Rootwell watches shop\.example\.com now\. Its first check comes within the hour\.$/);
  assert.equal(p.ids["watched-empty"].hidden, true);
  assert.equal(p.ids["watched-list"].hidden, false);
  assert.equal(p.ids["watched-count"].textContent, "1 website");
  assert.match(p.ids["watched-list"].text(), /^shop\.example\.com First check within the hour Not checked yet Stop watching$/);

  // An international name is sent in its ASCII form, as Website check sends it.
  await p.submit("bücher.example");
  assert.deepEqual(watch.calls.filter((c) => c.url === "/api/watch/add").at(-1).body, { target: "xn--bcher-kva.example" });

  // The server's refusal is shown as it says it.
  await p.submit("shop.example.com");
  assert.equal(p.ids["watch-status"].textContent, "This website is watched already.");
  assert.equal(p.ids["watch-status"].className, "error-text");
  assert.equal(p.ids["watch-add"].disabled, false);
}

// Watched sites show their state; each name opens Website check filled in;
// stopping asks for a phone code first, and a refused code changes nothing.
{
  const days = (n) => new Date(Date.now() + n * 86400000).toISOString();
  const watch = { sites: [
    { target: "intranet.lab:8443", checked_at: "2026-11-30T08:00:00Z", state: "failed", problem: "The chain is incomplete", not_after: days(40) },
    { target: "shop.example.com", checked_at: "2026-11-30T08:00:00Z", state: "verified", not_after: days(80) },
    { target: "old.lab", checked_at: "2026-11-30T08:00:00Z", state: "unreachable", problem: "10.0.0.5 refused it." },
  ], calls: [], fresh: false, freshAnswer: false, freshAsked: 0 };
  const p = page(watch);
  await settle();
  assert.equal(p.ids["watched-count"].textContent, "3 websites");
  const [first, second, third] = p.ids["watched-list"].children;
  assert.match(first.text(), /^intranet\.lab:8443 Checked .+ · its certificate lasts until .+ The chain is incomplete Problem Stop watching$/);
  assert.match(second.text(), /^shop\.example\.com Checked .+ Good Stop watching$/);
  // A server that answered and refused did not give "no answer".
  assert.match(third.text(), /^old\.lab Checked .+ 10\.0\.0\.5 refused it\. Check failed Stop watching$/);
  const link = first.children[0].children[0];
  assert.equal(link.tag, "a");
  assert.equal(link.href, "/website-check#intranet.lab%3A8443", "the name opens Website check, filled in");

  // No phone code: nothing changes, and the page says why.
  await first.children.at(-1).listeners.click();
  await settle();
  assert.equal(watch.freshAsked, 1);
  assert.equal(p.ids["watch-status"].textContent, "Nothing changed. That needs a code from your phone.");
  assert.equal(watch.sites.length, 3);

  // With the code, the site leaves the list.
  watch.freshAnswer = true;
  await p.ids["watched-list"].children[0].children.at(-1).listeners.click();
  await settle();
  assert.deepEqual(watch.calls.filter((c) => c.url === "/api/watch/remove").map((c) => c.body).at(-1), { target: "intranet.lab:8443" });
  assert.equal(p.ids["watch-status"].textContent, "Rootwell no longer watches intranet.lab:8443.");
  assert.equal(p.ids["watched-count"].textContent, "2 websites");
}

// A list that cannot be read says so, and shows nothing stale.
{
  const watch = { sites: [], calls: [], fresh: true, freshAnswer: true, freshAsked: 0, listing: () => answer(401, "") };
  const p = page(watch);
  await settle();
  assert.equal(p.ids["watch-status"].textContent, "Your session has ended. Sign in again.");
  assert.equal(p.ids["watched-list"].children.length, 0);
}

// From your certificates: kept names not watched yet, the soonest to end
// first, without wildcards, replaced ones or names it could not watch; a
// press watches one, one at a time.
{
  const days = (n) => new Date(Date.now() + n * 86400000).toISOString();
  const rec = (names, end, extra = {}) => ({ fingerprint: "AB", dns_names: names, ip_addresses: [], not_after: days(end), ...extra });
  const watch = { sites: [{ target: "shop.example.com", added_at: "2026-11-30T10:00:00Z" }], calls: [], fresh: true, freshAnswer: true, freshAsked: 0,
    records: [rec(["shop.example.com", "www.shop.example.com"], 80), rec(["mail.example.com"], 12), rec(["*.lab.test"], 5), rec(["old.example.com"], 2, { replaced_by: "CD" }),
      rec([], 200, { ip_addresses: ["10.0.0.5"] }), rec(["b\u00fccher.example", "two words.example", "mail.example.com"], 30), { fingerprint: "EF", dns_names: ["nodate.example"], ip_addresses: [], not_after: "x" }] };
  const p = page(watch);
  await settle();
  const picks = () => p.ids["suggest-row"].children;
  assert.equal(p.ids.suggest.hidden, false);
  assert.deepEqual(picks().map((b) => [b.tag, b.type, b.attributes["aria-label"], b.children[1].textContent]), [
    ["button", "button", "Watch mail.example.com", "mail.example.com"],
    ["button", "button", "Watch www.shop.example.com", "www.shop.example.com"],
    ["button", "button", "Watch 10.0.0.5", "10.0.0.5"]]);
  assert.equal(picks()[0].children[0].children[0].attributes.d, "M12 5v14M5 12h14");
  assert.equal(watch.calls.filter((c) => c.url === "/api/inventory").length, 1, "the kept list is read once");

  // A press watches it; the other names and the field wait for it.
  let release;
  watch.holdAdd = new Promise((resolve) => { release = resolve; });
  picks()[0].listeners.click();
  await settle();
  assert.ok(picks().every((b) => b.disabled), "the other names wait");
  assert.equal(p.ids["watch-add"].disabled, true);
  picks()[1].listeners.click();
  p.ids["watch-site"].value = "other.example";
  const typed = p.ids["watch-form"].listeners.submit({ preventDefault() {} });
  await settle();
  release();
  watch.holdAdd = null;
  await typed;
  await settle();
  assert.deepEqual(watch.calls.filter((c) => c.url === "/api/watch/add").map((c) => c.body), [{ target: "mail.example.com" }], "one watch at a time");
  assert.equal(p.ids["watch-status"].textContent, "Rootwell watches mail.example.com now. Its first check comes within the hour.");
  assert.equal(p.ids["watch-site"].value, "other.example", "a name typed meanwhile stays to send again");
  assert.deepEqual(picks().map((b) => b.children[1].textContent), ["www.shop.example.com", "10.0.0.5"]);
  assert.ok(picks().every((b) => !b.disabled));
  assert.equal(p.ids["watch-add"].disabled, false);
  // A refusal is said as the server says it, and the name stays offered.
  watch.sites.push({ target: "www.shop.example.com", added_at: "2026-11-30T10:00:00Z" });
  picks()[0].listeners.click();
  await settle();
  assert.equal(p.ids["watch-status"].textContent, "This website is watched already.");
  // Once every name is watched, the card goes.
  watch.sites = watch.sites.filter((s) => s.target !== "www.shop.example.com");
  for (let i = 0; i < 2; i++) { picks()[0].listeners.click(); await settle(); }
  assert.equal(p.ids.suggest.hidden, true);
  assert.equal(watch.calls.filter((c) => c.url === "/api/inventory").length, 1, "watching one does not read the kept list again");
}
// Eight at most; a kept list that cannot be read, or is no list, suggests
// nothing and says nothing.
{
  const days = (n) => new Date(Date.now() + n * 86400000).toISOString();
  const many = page({ sites: [], calls: [], fresh: true, freshAnswer: true, freshAsked: 0,
    records: [{ fingerprint: "AB", dns_names: Array.from({ length: 12 }, (_, i) => "n" + i + ".example.com"), ip_addresses: [], not_after: days(40) }] });
  await settle();
  assert.equal(many.ids["suggest-row"].children.length, 8);
  for (const inventory of [() => answer(401, "sign in first"), () => answer(200, { records: "none" }), () => answer(503, "busy")]) {
    const q = page({ sites: [], calls: [], fresh: true, freshAnswer: true, freshAsked: 0, inventory });
    await settle();
    assert.equal(q.ids.suggest.hidden, true);
    assert.equal(q.ids["watch-status"].textContent, "");
  }
}
assert.match(html, /<div class="empty arrive" id="watched-empty" hidden>\s*<span class="cert-mark"><svg class="icon icon-xl" viewBox="0 0 24 24" aria-hidden="true" focusable="false">/);
assert.match(html, /<strong>No website is watched yet<\/strong>/);
assert.match(html, /<section class="card arrive" id="suggest" aria-labelledby="suggest-title" hidden>/);
assert.match(html, /<div class="pick-row" id="suggest-row" role="group" aria-labelledby="suggest-title"><\/div>/);

console.log("Watched sites lists, adds and stops watching websites, asking for a phone code to stop, and suggests the names you keep.");
