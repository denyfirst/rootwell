// Motion stays calm, short and safe on every page: each animation names a
// keyframe that exists, lasts at most 0.6 s, moves only opacity and position,
// ends where the page already is, and waits hidden only with a backwards fill.
// Nothing loops but the ring beside work under way. A fixed layer (scrim,
// sheet, dialog) never sits inside a moving box, which would carry it along.
// Whoever asks for less motion gets none.
import assert from "node:assert/strict";
import fs from "node:fs";

const read = (path) => fs.readFileSync(new URL("../" + path, import.meta.url), "utf8");
const raw = read("web/workbench/rootwell.css");
const css = raw.replace(/\/\*[\s\S]*?\*\//g, "");

// ── Keyframes ────────────────────────────────────────────────────────────
const keyframes = new Map();
for (const m of css.matchAll(/@keyframes ([\w-]+) \{((?:[^{}]*\{[^{}]*\})*)[^{}]*\}/g)) keyframes.set(m[1], m[2]);
assert.deepEqual([...keyframes.keys()].sort(), ["code-pop", "dialog-in", "enter", "fade", "fill-in", "sheet-in", "spin"]);
const moved = new Set(["opacity", "translate", "transform", "scale", "rotate", "clip-path"]);
for (const [name, body] of keyframes) {
  const frames = [...body.matchAll(/(from|to|\d+%) \{([^{}]*)\}/g)];
  assert.ok(frames.length > 0, name + " has frames");
  for (const [, , decls] of frames) {
    for (const decl of decls.split(";").map((d) => d.trim()).filter(Boolean)) {
      assert.ok(moved.has(decl.split(":")[0].trim()), `${name} moves only opacity and position, not ${decl}`);
    }
  }
  // It ends where the page already is: no "to" frame, or one that is fully shown.
  const to = frames.find((f) => f[1] === "to" || f[1] === "100%");
  if (to && /opacity/.test(to[2])) assert.match(to[2], /opacity: 1;/, name + " ends fully shown");
}
// A dialog keeps its centring while it grows; the bar's clip ends open.
const dialogRule = /\n\.dialog \{([^}]*)\}/.exec(css)[1];
assert.match(dialogRule, /transform: translate\(-50%, -50%\);/);
assert.match(keyframes.get("dialog-in"), /from \{ opacity: 0; transform: translate\(-50%, -50%\) scale\(0\.96\); \} to \{ opacity: 1; transform: translate\(-50%, -50%\) scale\(1\); \}/);
assert.match(keyframes.get("fill-in"), /to \{ clip-path: inset\(0 0 0 0\); \}/);

// ── Animations ───────────────────────────────────────────────────────────
const rules = [...css.matchAll(/([^{}@]+)\{([^{}]*)\}/g)].map((m) => ({ selector: m[1].trim().replace(/\s+/g, " "), body: m[2] }));
const animated = [];
const seconds = (text) => [...text.matchAll(/(\d*\.?\d+)(m?s)\b/g)].map((m) => Number(m[1]) / (m[2] === "ms" ? 1000 : 1));
for (const { selector, body } of rules) {
  for (const decl of body.split(";").map((d) => d.trim())) {
    const shorthand = /^animation: (.+)$/.exec(decl);
    const delay = /^animation-delay: (.+)$/.exec(decl);
    if (delay) {
      assert.ok(seconds(delay[1])[0] <= 0.6, selector + " waits at most 0.6 s");
      continue;
    }
    if (!shorthand || shorthand[1] === "none" || shorthand[1] === "none !important") continue;
    const value = shorthand[1];
    const name = value.split(/\s+/).find((word) => keyframes.has(word));
    assert.ok(name, `${selector} names a keyframe that exists: ${value}`);
    const [duration, wait = 0] = seconds(value);
    assert.ok(duration > 0 && duration <= 0.8, `${selector} is short: ${value}`);
    if (!/infinite/.test(value)) assert.ok(duration <= 0.6, `${selector} lasts at most 0.6 s: ${value}`);
    assert.ok(wait <= 0.6, `${selector} waits at most 0.6 s: ${value}`);
    if (wait > 0) assert.match(value, /\b(backwards|both)\b/, `${selector} waits in its first frame, not shown and then hidden`);
    animated.push({ selector, name, value });
  }
}
// The delays that stagger the tiles belong to a rule that waits in its first frame.
for (const { selector } of rules.filter((r) => /animation-delay/.test(r.body))) {
  const base = animated.find((a) => selector.startsWith(a.selector.split(",")[0].trim()));
  assert.ok(base && /backwards/.test(base.value), selector + " staggers an animation that waits in its first frame");
}
// Only the ring beside work under way loops, and only while its words show.
assert.deepEqual(animated.filter((a) => /infinite/.test(a.value)).map((a) => a.selector), [".busy:not(:empty)::before"]);
assert.match(css, /\n\.busy:not\(:empty\)::before \{[^}]*border-right-color: transparent;[^}]*animation: spin 0\.8s linear infinite;/);
// Every shape of motion the pages use is there, each in its place.
const uses = (selector, name) => assert.ok(animated.some((a) => a.selector.split(",").map((s) => s.trim()).includes(selector) && a.name === name), `${selector} uses ${name}`);
uses(".page-head", "enter");
uses(".signin-box", "enter");
uses(".page-inner > .stack", "enter");
uses(".arrive", "enter");
uses(".result-enter", "enter");
uses(".intro-tile", "enter");
uses(".scrim", "fade");
uses(".sheet", "sheet-in");
uses(".dialog", "dialog-in");
uses(".lifetime-fill", "fill-in");
uses(".lifetime-today", "fade");
assert.match(css, /\n\.settled \.lifetime-fill, \.settled \.lifetime-today \{ animation: none; \}/);
// A press and a hover answer through position, never through layout.
assert.match(css, /\n\.btn:active:not\(:disabled\), \.pick:active:not\(:disabled\) \{ translate: 0 1px; \}/);
assert.match(/\n\.btn \{([^}]*)\}/.exec(css)[1], /transition: background-color 0\.15s, border-color 0\.15s, box-shadow 0\.15s, translate 0\.1s;/);
for (const { selector, body } of rules) {
  const t = /transition: ([^;]+);/.exec(body);
  if (!t || t[1].startsWith("none")) continue;
  for (const part of t[1].split(",")) {
    const [property] = part.trim().split(/\s+/);
    assert.ok(["background-color", "border-color", "box-shadow", "translate", "transform", "color", "opacity"].includes(property), `${selector} moves no layout: ${part}`);
    assert.ok(seconds(part)[0] <= 0.25, `${selector} answers quickly: ${part}`);
  }
}
// The page's own blocks: never every child of .page-inner, which holds the
// scrim, the sheet and the dialogs; only its column.
assert.deepEqual(animated.flatMap((a) => a.selector.split(",").map((s) => s.trim())).filter((s) => s.includes(".page-inner")), [".page-inner > .stack"]);
// Less motion: none at all.
assert.match(css, /@media \(prefers-reduced-motion: reduce\) \{\n  \*, \*::before, \*::after \{ transition: none !important; animation: none !important; \}\n\}/);

// ── Pages: no fixed layer inside a moving box ────────────────────────────
const movingClasses = ["page-head", "signin-box", "arrive", "result-enter", "intro", "intro-tile", "picks", "notice"];
const fixedClasses = ["scrim", "sheet", "dialog"];
const voids = new Set(["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"]);
function elements(html) {
  const out = [];
  const stack = [];
  // A comment is read as one token and passed over, so a tag inside it is
  // never taken for an element.
  for (const m of html.matchAll(/<!--[\s\S]*?-->|<(\/?)([a-zA-Z][\w-]*)([^>]*?)(\/?)>/g)) {
    if (m[0].startsWith("<!--")) continue;
    const [, closing, tag, attrs, selfClosing] = m;
    const name = tag.toLowerCase();
    if (closing) {
      const at = stack.map((e) => e.tag).lastIndexOf(name);
      assert.ok(at >= 0, "a closing tag matches an open one: " + name);
      stack.length = at;
      continue;
    }
    const classes = (/\bclass="([^"]*)"/.exec(attrs)?.[1] || "").split(/\s+/).filter(Boolean);
    const element = { tag: name, classes, id: /\bid="([^"]*)"/.exec(attrs)?.[1] || "", ancestors: stack.slice() };
    out.push(element);
    if (!selfClosing && !voids.has(name)) stack.push(element);
  }
  return out;
}
const moving = (element, parent) => element.classes.some((c) => movingClasses.includes(c)) ||
  (element.classes.includes("stack") && parent && parent.classes.includes("page-inner"));
const pages = [
  ...fs.readdirSync(new URL("../web/workbench/", import.meta.url)).filter((f) => f.endsWith(".html")).map((f) => "web/workbench/" + f),
  ...fs.readdirSync(new URL("../cmd/rootwelld/auth/", import.meta.url)).filter((f) => f.endsWith(".html")).map((f) => "cmd/rootwelld/auth/" + f),
];
assert.ok(pages.length >= 11, "every page is read");
let layers = 0;
for (const page of pages) {
  const all = elements(read(page));
  for (const element of all.filter((e) => e.classes.some((c) => fixedClasses.includes(c)))) {
    layers++;
    element.ancestors.forEach((ancestor, i) => {
      assert.ok(!moving(ancestor, element.ancestors[i - 1]), `${page}: #${element.id} (${element.classes.join(" ")}) sits outside ${ancestor.classes.join(" ") || ancestor.tag}, which moves`);
    });
  }
  // Each page's column rises in, below its heading.
  const inner = all.find((e) => e.classes.includes("page-inner"));
  if (inner) {
    const children = all.filter((e) => e.ancestors.at(-1) === inner);
    assert.ok(children[0].classes.includes("page-head"), page + " starts with its heading");
  }
}
assert.ok(layers >= 10, "the pages' scrims, sheet and dialogs were found");
assert.match(read("web/workbench/fresh.js"), /document\.body\.append\(scrim, dialog\);/, "the phone-code dialog lives on the body, outside every moving box");
// On Certificates and Watched sites, each block that waits for its data rises as it arrives.
const certificates = elements(read("web/workbench/certificates.html"));
for (const id of ["attention", "all-clear", "stats", "search-row", "waiting", "list", "empty"]) {
  assert.ok(certificates.find((e) => e.id === id)?.classes.includes("arrive"), "#" + id + " rises as it arrives");
}
const watched = elements(read("cmd/rootwelld/auth/watched.html"));
for (const id of ["watched-list", "watched-empty", "suggest"]) assert.ok(watched.find((e) => e.id === id)?.classes.includes("arrive"), "#" + id + " rises as it arrives");
const renewals = elements(read("cmd/rootwelld/auth/renewals.html"));
for (const id of ["way", "renewals-list", "renewals-empty", "waiting", "here", "keys", "authority"]) assert.ok(renewals.find((e) => e.id === id)?.classes.includes("arrive"), "#" + id + " rises as it arrives");

// ── Work under way shows its ring ────────────────────────────────────────
for (const file of ["web/workbench/certificates.js", "web/workbench/alerts.js", "web/workbench/convert.js", "web/workbench/request.js"]) {
  const source = read(file);
  assert.match(source, /ui\.el\("span", kind === "bad" \? "error-text" : kind === "busy" \? "meta busy" : "meta", text\)/, file + " shows a ring for work under way");
  // Words that end in "…" say work is under way; they all bring the ring.
  const waits = [...source.matchAll(/say\((?:[\w.]+, )?"(\w+)", ([^;]*?…"[^;]*?)\);/g)];
  assert.ok(waits.length > 0, file + " says when it works");
  for (const [, kind, words] of waits) assert.equal(kind, "busy", `${file}: ${words}`);
}
assert.match(read("web/workbench/inspect.js"), /keyStatus\.replaceChildren\(ui\.el\("span", "meta busy", "Checking…"\)\);/);
const check = read("cmd/rootwelld/auth/website-check.js");
assert.match(check, /status\.textContent = "Checking " \+ site \+ "…";\n    status\.className = "meta busy";/);

console.log("Motion stays calm, short and outside the fixed layers, and stops for whoever asks for less.");
