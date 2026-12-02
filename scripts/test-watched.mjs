// Drives the Watched sites page's real script (watched.js) against a stand-in
// DOM and a stand-in /api/watch, and checks what it sends and shows.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const source = fs.readFileSync(new URL("../cmd/rootwelld/auth/watched.js", import.meta.url), "utf8");
const html = fs.readFileSync(new URL("../cmd/rootwelld/auth/watched.html", import.meta.url), "utf8");

assert.doesNotMatch(source, /innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage|console\.|eval\(|new Function/);
// The page asks only for the watched sites, to watch one, and to stop one.
assert.deepEqual([...new Set([...source.matchAll(/"(\/api\/[^"]+)"/g)].map((m) => m[1]))].sort(), ["/api/watch", "/api/watch/add", "/api/watch/remove"]);
assert.match(html, /<a class="nav-item" href="\/watched" aria-current="page">/);
assert.match(html, /<script src="\/fresh\.js" defer><\/script>/, "stopping may ask for a phone code");
assert.match(html, /nothing is kept here/, "the page says how it differs from Certificates");
assert.match(html, /<a href="\/certificates">Certificates<\/a>/);
// No inline style, and every script is a file from this server: read without
// regard to case, from each opening of a script element.
const lower = html.toLowerCase();
assert.ok(!lower.includes(" style="), "no inline style");
const scripts = lower.split("<script").slice(1);
assert.equal(scripts.length, 5);
for (const tag of scripts) assert.ok(tag.startsWith(" src=\"/") && tag.slice(0, tag.indexOf(">")).includes(".js\""), "every script is a file: " + tag.slice(0, 40));

class Node {
  constructor(tag) { this.tag = tag; this.children = []; this.textContent = ""; this.className = ""; this.hidden = false; this.disabled = false; this.value = ""; this.listeners = {}; this.type = ""; this.href = ""; }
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
    assert.equal(options.headers["X-Rootwell-Request"], "1");
    assert.equal(options.credentials, "same-origin");
    watch.calls.push({ url, method: options.method, body });
    if (url === "/api/watch") return watch.listing ? watch.listing() : answer(200, { sites: watch.sites });
    if (url === "/api/watch/add") {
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
    document: { getElementById: byId, createElement: (t) => new Node(t) },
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
  ], calls: [], fresh: false, freshAnswer: false, freshAsked: 0 };
  const p = page(watch);
  await settle();
  assert.equal(p.ids["watched-count"].textContent, "2 websites");
  const [first, second] = p.ids["watched-list"].children;
  assert.match(first.text(), /^intranet\.lab:8443 Checked .+ · its certificate lasts until .+ The chain is incomplete Problem Stop watching$/);
  assert.match(second.text(), /^shop\.example\.com Checked .+ Good Stop watching$/);
  const link = first.children[0].children[0];
  assert.equal(link.tag, "a");
  assert.equal(link.href, "/website-check#intranet.lab%3A8443", "the name opens Website check, filled in");

  // No phone code: nothing changes, and the page says why.
  await first.children.at(-1).listeners.click();
  await settle();
  assert.equal(watch.freshAsked, 1);
  assert.equal(p.ids["watch-status"].textContent, "Nothing changed. That needs a code from your phone.");
  assert.equal(watch.sites.length, 2);

  // With the code, the site leaves the list.
  watch.freshAnswer = true;
  await p.ids["watched-list"].children[0].children.at(-1).listeners.click();
  await settle();
  assert.deepEqual(watch.calls.filter((c) => c.url === "/api/watch/remove").map((c) => c.body).at(-1), { target: "intranet.lab:8443" });
  assert.equal(p.ids["watch-status"].textContent, "Rootwell no longer watches intranet.lab:8443.");
  assert.equal(p.ids["watched-count"].textContent, "1 website");
}

// A list that cannot be read says so, and shows nothing stale.
{
  const watch = { sites: [], calls: [], fresh: true, freshAnswer: true, freshAsked: 0, listing: () => answer(401, "") };
  const p = page(watch);
  await settle();
  assert.equal(p.ids["watch-status"].textContent, "Your session has ended. Sign in again.");
  assert.equal(p.ids["watched-list"].children.length, 0);
}

console.log("Watched sites lists, adds and stops watching websites, asking for a phone code to stop.");
