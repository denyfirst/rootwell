"use strict";

// Renewals: which certificates Rootwell renews by itself, what it needs for that, and
// where on this server they go. A new renewal is a way of four steps on this page, and
// only the one that is missing is open: Rootwell looks into the DNS itself, and shows
// each value ready to copy. Every change needs a code from the phone. The page builds
// each element with textContent; no server text is parsed as HTML. A DNS key goes to
// Rootwell once, and never comes back to a page.
(function () {
  const ui = globalThis.rootwellUI;
  const $ = (id) => document.getElementById(id);
  const el = ui.el;
  const askAgain = 5000;
  const maxNames = 25;
  const maxPicks = 8;
  const prefix = "_acme-challenge.";

  let state = null;
  let records = [];
  let timer = 0;
  let turn = 0;

  // ── Asking Rootwell ────────────────────────────────────────────────────

  async function call(path, body, asked) {
    const response = await fetch(path, {
      method: body ? "POST" : "GET", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: rootwellPage.headers(Boolean(body)),
      body: body ? JSON.stringify(body) : undefined,
    });
    if (response.status === 428 && !asked) {
      if (await rootwellFresh()) return call(path, body, true);
      throw new Error("Nothing changed. That needs a code from your phone.");
    }
    const text = await response.text();
    if (!response.ok) {
      let said = "";
      try { said = JSON.parse(text).error || ""; } catch { said = ""; }
      throw new Error(typeof said === "string" && said && said.length < 400 ? said : response.status === 401 ? "Your session has ended. Sign in again." : "That did not work. Try again.");
    }
    return text ? JSON.parse(text) : null;
  }

  function say(node, kind, text) {
    node.textContent = text || "";
    node.className = node.className.replace(/\b(?:error-text|meta|busy|notice|good)\b/g, "").trim() +
      (!text ? "" : kind === "bad" ? " error-text" : kind === "busy" ? " meta busy" : kind === "good" ? " notice good" : " meta");
  }
  const tell = (kind, text) => say($("status"), kind, text);

  // While button waits for its answer it takes no other press. What went wrong is said
  // in node.
  async function press(button, node, work) {
    button.disabled = true;
    try {
      await work();
    } catch (failure) {
      if (node === status) note("bad", failure.message); else say(node, "bad", failure.message);
    } finally {
      button.disabled = false;
    }
  }

  // ── Words ──────────────────────────────────────────────────────────────

  const show = (name) => ui.unicodeName(name);
  function short(names) {
    const all = (names || []).map(show);
    return all.length < 3 ? all.join(" and ") : all[0] + " and " + (all.length - 1) + " more";
  }
  const recordOf = (fingerprint) => records.find((r) => r.fingerprint === fingerprint);
  function titleOf(fingerprint) {
    const record = recordOf(fingerprint);
    return record ? short([...(record.dns_names || []), ...(record.ip_addresses || [])]) || ui.commonName(record.subject) : "A certificate";
  }
  // Today it is a time, and otherwise a day.
  function when(value) {
    const at = new Date(value);
    return at.toDateString() === new Date().toDateString() ? at.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }) : ui.formatDate(value);
  }
  const hash = (fingerprint) => fingerprint.replaceAll(":", "").toLowerCase();

  function button(text, look, act, node) {
    const b = el("button", "btn btn-sm " + look, text);
    b.type = "button";
    b.addEventListener("click", () => press(b, node || $("status"), act));
    return b;
  }

  // One thing of a list: what it is, what is to be said about it, and what can be done.
  function row(icon, title, lines, pill, buttons) {
    const out = el("div", "file-chip");
    const mark = el("span", "cert-mark");
    mark.appendChild(ui.icon(icon));
    out.appendChild(mark);
    const words = el("div");
    words.appendChild(el("strong", "", title));
    for (const line of lines) if (line) words.appendChild(typeof line === "string" ? el("small", "", line) : line);
    out.appendChild(words);
    if (pill) out.appendChild(el("span", "pill " + pill[0], pill[1]));
    if (buttons.length) {
      const all = el("span", "inline");
      all.append(...buttons);
      out.appendChild(all);
    }
    return out;
  }
  const trouble = (t) => el("small", "error-text", t.text);

  // ── A question before something that cannot be taken back ──────────────

  // also is a choice within it. Whether it was taken stands in #ask-also afterwards.
  let answer = null;
  function ask(title, text, go, also) {
    if (answer) answer(false);
    $("ask-title").textContent = title;
    $("ask-text").textContent = text;
    $("ask-yes").textContent = go;
    $("ask-also").checked = false;
    $("ask-also-text").textContent = also || "";
    $("ask-more").hidden = !also;
    $("ask").hidden = $("scrim").hidden = false;
    $("ask-no").focus();
    return new Promise((done) => {
      answer = (yes) => {
        answer = null;
        $("ask").hidden = $("scrim").hidden = true;
        done(yes);
      };
    });
  }
  $("ask-yes").addEventListener("click", () => answer && answer(true));
  $("ask-no").addEventListener("click", () => answer && answer(false));

  // ── What there is ──────────────────────────────────────────────────────

  // The parts of an order, as Rootwell calls them, and what a person reads.
  const parts = [
    ["placing", "Asking Let's Encrypt"],
    ["proving", "Writing the proof into your DNS"],
    ["showing", "Waiting until every server of your DNS shows the proof"],
    ["checking", "Let's Encrypt looks at the proof"],
    ["finishing", "Getting the certificate"],
  ];
  function progress(r) {
    const out = el("div");
    const at = parts.findIndex((p) => p[0] === r.step);
    // A trial ends once the names are proven.
    const all = r.trial ? parts.slice(0, 4) : parts;
    const track = el("div", "track");
    track.setAttribute("aria-hidden", "true");
    for (let i = 0; i < all.length; i++) track.appendChild(el("i", i <= at ? "on" : ""));
    out.appendChild(track);
    out.appendChild(el("small", "busy", at < 0 ? "Begins in a moment" : parts[at][1]));
    return out;
  }
  // What a person mends on the way of steps.
  const mended = ["account", "terms", "elsewhere", "circle", "dns-key", "dns-key-wide"];

  function drawRenewals() {
    const all = state.renewals;
    $("renewals-empty").hidden = all.length > 0;
    $("renewals").hidden = false;
    $("renewals-list").hidden = !all.length;
    $("renewals-count").hidden = !all.length;
    $("renewals-count").textContent = all.length === 1 ? "1 certificate" : all.length + " certificates";
    $("start").hidden = !all.length || Boolean(way);
    $("renewals-list").replaceChildren(...all.map((r) => {
      const lines = [], buttons = [];
      const record = recordOf(r.certificate);
      const runs = r.works || r.step;
      let pill = ["pill-good", "Renews by itself"];
      if (r.trouble) {
        pill = r.trouble.person ? ["pill-bad", "Needs you"] : ["pill-soon", "Tries again"];
        lines.push(trouble(r.trouble));
        if (!r.trouble.person && r.next) lines.push("The next try: " + when(r.next));
        if (mended.includes(r.trouble.reason)) buttons.push(button("Mend it", "", () => openWay({ kind: "mend", id: r.id, names: r.names, terms: ["account", "terms"].includes(r.trouble.reason) })));
        if (!state.held) buttons.push(button("Try now", "btn-secondary", () => change("/api/renewals/now", { id: r.id }, "")));
      } else if (state.held) {
        pill = ["pill-soon", "Waits"];
        lines.push("Everything waits since the restore");
      } else if (runs) {
        pill = ["pill-plain", r.certificate ? "At work" : "The first one is on its way"];
        lines.push(progress(r));
        if (r.trial) lines.push("It proves the names once now, so that you know today whether it works.");
      } else {
        lines.push(r.at ? "The next one: about " + ui.formatDate(r.at) : "Rootwell asks Let's Encrypt when the next one is due");
        if (r.proven) lines.push("The names were proven last on " + ui.formatDate(r.proven));
        buttons.push(button("Renew now", "btn-secondary", async () => {
          if (await ask("Renew " + short(r.names) + " now?", "Rootwell gets the next certificate, with a new key, before it is due. Every server that uses the old one then needs the new one." +
            (r.ours ? "" : " If somebody else may have the old key, ask whoever issued that certificate to revoke it: Rootwell can do so only with those it got itself."), "Renew now",
          r.ours ? "Somebody else may have the key. Have the old certificate revoked once nothing uses it." : "")) {
            await change($("ask-also").checked ? "/api/renewals/stolen" : "/api/renewals/now", { id: r.id }, "");
          }
        }));
      }
      if (record) lines.push("The one in use ends on " + ui.formatDate(record.not_after));
      buttons.push(button("Turn off", "btn-ghost", async () => {
        if (await ask("Turn off this renewal?", (r.certificate ? "The certificate stays, and ends on its day unless you renew it. Rootwell reminds you, as for every other." : "Rootwell stops getting a certificate for " + short(r.names) + "."), "Turn off")) {
          await change("/api/renewals/off", { id: r.id }, short(r.names) + " no longer renews by itself.");
        }
      }));
      return row("renew", short(r.names), lines, pill, buttons);
    }));
  }

  function drawWaiting() {
    $("waiting").hidden = !state.waiting.length;
    $("waiting-list").replaceChildren(...state.waiting.map((w) => {
      const get = el("a", "btn btn-sm btn-secondary", "Download");
      get.href = "/certificates#" + hash(w.certificate);
      const where = w.before ? "Every other server that uses the one before it needs this one now." : "Put it where it is to be used.";
      return row("certificate", titleOf(w.certificate), ["Rootwell got it on " + ui.formatDate(w.since) + ". " + where], null, [
        button("Put it on this server", "", () => openPut(w.certificate)), get,
        button("It is installed", "btn-ghost", () => change("/api/renewals/installed", { fingerprint: w.certificate }, "Good. Rootwell does not ask about it any more.")),
      ]);
    }));
  }

  function drawHere() {
    $("here").hidden = !state.deliveries.length;
    $("here-list").replaceChildren(...state.deliveries.map((d) => {
      const lines = [titleOf(d.certificate)];
      let pill = ["pill-good", "In use"];
      if (d.trouble) {
        pill = d.trouble.person ? ["pill-bad", "Needs you"] : ["pill-soon", "Tries again"];
        lines.push(trouble(d.trouble));
        if (d.next) lines.push("The next try: " + when(d.next));
      } else if (d.waits) {
        pill = state.held ? ["pill-soon", "Waits"] : ["pill-plain", "On its way"];
        lines.push(state.held ? "Everything waits since the restore" : el("small", "busy", "Rootwell puts it there in a moment"));
      } else {
        lines.push(d.seen ? (d.program || "The program") + " shows it since " + ui.formatDate(d.at) : "Its files are in place since " + ui.formatDate(d.at));
        if (!d.seen) pill = ["pill-good", "In place"];
      }
      return row("lock", d.place, lines, pill, [
        ...(state.held ? [] : [button(d.trouble ? "Try now" : "Put it there again", "btn-secondary", () => change("/api/deliveries/now", { place: d.place }, ""))]),
        button("Stop", "btn-ghost", async () => {
          if (await ask("Stop putting certificates at " + d.place + "?", "What is there stays, and is used until it ends. The next one you put there yourself.", "Stop")) {
            await change("/api/deliveries/detach", { place: d.place }, "Rootwell puts nothing at " + d.place + " any more.");
          }
        }),
      ]);
    }));
  }

  // Certificates whose key somebody else may have: each is revoked once nothing uses it.
  // What keeps one from it, as far as this page knows: the new one is not here, or nobody
  // said that it is installed.
  function kept(k) {
    const record = recordOf(k.certificate);
    return record && !record.replaced_by ? "The new one is still to come. This one is revoked once it is in its place."
      : state.waiting.some((w) => w.before === k.certificate) ? "It is revoked once the new one is in its place. Say so above when you installed it." : "";
  }
  function drawKnown() {
    const all = state.revocations;
    $("known").hidden = !all.length;
    $("known-list").replaceChildren(...all.map((k) => {
      const lines = [];
      let pill = ["pill-soon", "Waits"];
      if (k.done) {
        pill = ["pill-good", "Revoked"];
        lines.push("Let's Encrypt revoked it on " + ui.formatDate(k.done));
      } else if (k.text) {
        pill = ["pill-soon", "Tries again"];
        lines.push(trouble(k));
        if (k.next) lines.push("The next try: " + when(k.next));
      } else if (state.held) {
        lines.push("Everything waits since the restore");
      } else if (k.now) {
        pill = ["pill-plain", "At work"];
        lines.push(el("small", "busy", "Asking Let's Encrypt to revoke it"));
      } else {
        lines.push(kept(k) || "It is revoked as soon as nothing is seen to use it.");
      }
      lines.push("It ends on " + ui.formatDate(k.ends));
      return row("certificate", short(k.names), lines, pill, k.done || state.held || k.now && !k.text ? [] : [
        button("Revoke now", "btn-ghost", async () => {
          if (await ask("Revoke it now?", "Do this when somebody uses the key already, or when nothing uses this certificate any more. Browsers may refuse every website that still shows it. It cannot be taken back.", "Revoke now")) {
            await change("/api/renewals/revoke", { fingerprint: k.certificate }, "");
          }
        })]);
    }));
  }

  const kinds = { desec: "deSEC", route53: "Amazon Route 53", azure: "Azure DNS", own: "Your DNS server" };
  function rights(place) {
    const each = place.grants.map((g) => g.record ? show(g.record) : place.kind === "desec" ? "every proof in " + show(g.zone) : "the proofs of " + show(g.zone));
    return "It may write " + (each.length > 3 ? each.slice(0, 3).join(", ") + " and " + (each.length - 3) + " more" : each.join(", "));
  }
  function drawKeys() {
    $("keys").hidden = !state.places.length;
    $("keys-list").replaceChildren(...state.places.map((p) => row("key", kinds[p.kind] + (p.server ? ", " + p.server : ""), [rights(p), "Its number there: " + p.key + " · here since " + ui.formatDate(p.added)], null, [
      button("Replace", "btn-secondary", () => openWay({ kind: "key", place: p.id, names: namesFor(p), method: p.kind })),
      button("Remove", "btn-ghost", async () => {
        if (await ask("Remove this DNS key?", "Renewals that need it stop until there is another. Then delete it at " + (p.kind === "own" ? "your DNS server" : kinds[p.kind]) + " too: here it is only forgotten.", "Remove")) {
          await change("/api/renewals/key/remove", { id: p.id }, "The key is gone from Rootwell. Delete it where it was made, too.");
        }
      }),
    ])));
  }
  // The names a key is for: those of the renewals, or else its own zone.
  function namesFor(place) {
    const zones = place.grants.map((g) => g.zone);
    const all = [...new Set(state.renewals.flatMap((r) => r.names))];
    const own = all.filter((n) => zones.some((z) => n === z || n.endsWith("." + z)));
    const most = own.length ? own : all.length && place.kind === "desec" ? all : zones;
    return most.slice(0, maxNames);
  }

  function drawAuthority() {
    const a = state.account;
    $("authority").hidden = !a;
    if (!a) return;
    link($("agreed-terms"), a.terms);
    $("agreed-on").textContent = ui.formatDate(a.agreed);
    $("caa").textContent = "0 issue \"letsencrypt.org; validationmethods=dns-01; accounturi=" + a.address + "\"";
  }

  // Only an address of Let's Encrypt becomes a link to its terms.
  function link(node, address) {
    let url = null;
    try { url = new URL(address); } catch { url = null; }
    const good = url && url.protocol === "https:" && /(?:^|\.)letsencrypt\.org$/.test(url.hostname);
    if (good) node.href = url.href; else node.removeAttribute("href");
    return Boolean(good);
  }

  function draw() {
    $("held").hidden = !state.held;
    drawRenewals();
    drawWaiting();
    drawHere();
    drawKnown();
    drawKeys();
    drawAuthority();
    // While a renewal is set up, the page is about that alone.
    if (way) for (const id of ["renewals", "waiting", "here", "known", "keys", "authority"]) $(id).hidden = true;
  }

  // Asks again by itself only while something is on its way, and only in a page that
  // is looked at. Then it asks for the list of certificates only when a new one came:
  // to ask for the renewals does not keep the session open, and the list does.
  let drawn = "";
  const unknown = (next) => [...next.renewals, ...next.waiting, ...next.deliveries].some((x) => x.certificate && !recordOf(x.certificate));
  async function load(quiet) {
    const mine = ++turn;
    clearTimeout(timer);
    let next = null, failure = null;
    try {
      next = await call("/api/renewals");
      if (!quiet || unknown(next)) {
        const list = await call("/api/inventory");
        if (list && Array.isArray(list.records)) records = list.records;
      }
    } catch (error) {
      failure = error;
    }
    if (mine !== turn) return;
    if (failure) {
      if (!quiet) tell("bad", failure.message);
    } else {
      state = next;
      const now = JSON.stringify([next, records.length]);
      if (!quiet || now !== drawn) draw();
      drawn = now;
    }
    const busy = state && !state.held && (state.renewals.some((r) => r.works || r.step) || state.deliveries.some((d) => d.waits && !d.trouble) ||
      state.revocations.some((k) => !k.done && !k.text && (k.now || !kept(k))));
    if (busy) timer = setTimeout(() => { if (document.hidden) again = true; else void load(true); }, askAgain);
  }
  let again = false;
  document.addEventListener("visibilitychange", () => {
    if (document.hidden || !again) return;
    again = false;
    void load(true);
  });

  async function change(path, body, done) {
    await call(path, body);
    tell("good", done);
    await load();
  }

  // ── The way of a renewal ───────────────────────────────────────────────
  // kind: "new" for typed names, "own" for a certificate that is here, "mend" for a
  // renewal that waits for a person, and "key" for a new key in the place of one.

  const steps = ["way-names", "way-terms", "way-dns", "way-on"];
  const marks = steps.map((id) => $(id).querySelector(".way-mark"));
  const status = $("way-status");
  let way = null;
  // What is asked for a way that was closed meanwhile is nobody's.
  const field = ui.nameField($("names"), $("name"), (value, list) => ui.isAddress(value) ? "Let's Encrypt gives certificates for names here, and for no address."
    : list.length >= maxNames ? "Up to " + maxNames + " names go into one certificate." : "", (text) => note("bad", text));

  function note(kind, text) {
    status.hidden = !text;
    say(status, kind, text);
  }

  function openWay(what) {
    if (!state) return;
    way = { names: [], ...what };
    field.set([]);
    for (const input of $("way").querySelectorAll("input:not([type=radio])")) input.value = "";
    note();
    tell();
    $("way-title").textContent = way.kind === "key" ? "A new DNS key" : way.kind === "mend" ? "Mend the renewal of " + short(way.names) : "New renewal";
    $("way-names").hidden = $("way-terms").hidden = $("way-on").hidden = way.kind === "key";
    drawOwn();
    $("way").hidden = false;
    draw();
    drawWay();
    $("way").scrollIntoView({ block: "start" });
  }

  function closeWay() {
    if (!way) return;
    way = null;
    for (const input of $("way").querySelectorAll("input:not([type=radio])")) input.value = "";
    $("way").hidden = true;
    if (location.hash) history.replaceState(null, "", location.pathname);
    if (state) draw();
  }

  // Certificates that could renew by themselves and do not, the soonest to end first.
  function drawOwn() {
    const renewed = new Set(state.renewals.map((r) => r.certificate));
    const all = records.filter((r) => !r.replaced_by && !renewed.has(r.fingerprint) && (r.dns_names || []).length && !(r.ip_addresses || []).length &&
      r.dns_names.every((n) => n.includes("."))).sort((a, b) => Date.parse(a.not_after) - Date.parse(b.not_after)).slice(0, maxPicks);
    $("own-certificates").hidden = !all.length;
    $("own-row").replaceChildren(...all.map((record) => {
      const pick = el("button", "pick");
      pick.type = "button";
      pick.appendChild(ui.icon("certificate"));
      pick.appendChild(el("span", "", short(record.dns_names) + ", until " + ui.formatDate(record.not_after)));
      pick.addEventListener("click", () => choose(record));
      return pick;
    }));
  }
  function choose(record) {
    way.kind = "own";
    way.fingerprint = record.fingerprint;
    way.names = record.dns_names;
    note();
    drawWay();
  }

  function stepNow() {
    if (way.kind !== "key") {
      if (!way.names.length) return 0;
      if (!state.account || way.terms) return 1;
    }
    return !way.paths || way.paths.some((p) => !p.place) ? 2 : 3;
  }

  function drawWay() {
    const now = stepNow();
    steps.forEach((id, i) => {
      const done = i < now;
      $(id).dataset.state = done ? "done" : i === now ? "now" : "next";
      if (i === now) $(id).setAttribute("aria-current", "step"); else $(id).removeAttribute("aria-current");
      if (done) marks[i].replaceChildren(ui.icon("ok")); else marks[i].textContent = String(i + 1);
    });
    $("way-names-done").textContent = way.names.map(show).join(", ");
    $("way-terms-done").textContent = state.account ? "You agreed to its terms on " + ui.formatDate(state.account.agreed) : "";
    $("way-dns-done").textContent = "Rootwell can write every proof it needs.";
    // Whoever uses the keyboard goes on where the page does.
    if (way.step !== undefined && way.step !== now && way.kind !== "key") $(steps[now]).querySelector("h4").focus();
    way.step = now;
    if (now === 1) void readTerms();
    if (now === 2) {
      if (way.paths) drawDNS(); else void look();
    }
    if (now === 3 && way.kind === "key") {
      closeWay();
      tell("good", "Rootwell has the new key. Delete the old one where it was made.");
      return;
    }
    const fresh = way.kind === "new";
    $("on-text").textContent = way.kind === "mend" ? "Nothing is in its way any more. Rootwell goes on with it." : fresh ? "Rootwell makes a key and gets the certificate now, which takes about ten minutes. From then on it renews by itself."
      : "Rootwell proves the names once now, so that you know today whether it works. It gets the next certificate when Let's Encrypt says it is time, about a month before this one ends.";
    $("turn-on").textContent = way.kind === "mend" ? "Try now" : fresh ? "Get the certificate" : "Renew it by itself";
  }

  // Step 2.
  async function readTerms() {
    const mine = way;
    if (mine.link) return;
    mine.link = "asked";
    $("agree").disabled = true;
    $("terms").hidden = true;
    note("busy", "Asking Let's Encrypt for its terms…");
    try {
      const got = await call("/api/renewals/terms", {});
      if (way !== mine) return;
      if (!link($("terms"), got.terms)) throw new Error("Let's Encrypt answered with something Rootwell cannot use. Try again later.");
      mine.link = got.terms;
      $("terms").hidden = false;
      $("agree").disabled = false;
      note();
    } catch (failure) {
      if (way !== mine) return;
      mine.link = "";
      note("bad", failure.message);
    }
  }

  // Step 3: where each proof goes, and whether Rootwell may write there.
  async function look() {
    const mine = way;
    if (mine.looking) return;
    mine.looking = true;
    $("again").disabled = true;
    note("busy", "Looking into the DNS…");
    try {
      const got = await call("/api/renewals/paths", { names: mine.names, id: mine.kind === "key" ? mine.place : "" });
      if (way !== mine) return;
      mine.paths = got.paths;
      mine.needs = got.needs;
      mine.proofs = got.proofs || "";
      note();
    } catch (failure) {
      if (way !== mine) return;
      mine.paths = mine.paths || [];
      note("bad", failure.message);
      if (!mine.paths.length) { mine.paths = null; return drawDNS(); }
    } finally {
      mine.looking = false;
      $("again").disabled = false;
    }
    drawWay();
  }

  const at = { desec: "at deSEC", route53: "at Amazon Route 53", azure: "at Azure DNS" };

  // A value to type is one word; every other can be copied.
  function typeRow(list, title, value) {
    list.appendChild(el("dt", "", title));
    const dd = el("dd");
    dd.appendChild(el("code", "", value));
    list.appendChild(dd);
  }
  function copyRow(list, title, value, hint) {
    list.appendChild(el("dt", "", title));
    const dd = el("dd");
    const box = el("div", "copy");
    box.appendChild(el("code", "", value));
    const b = el("button", "btn btn-secondary btn-sm", "Copy");
    b.type = "button";
    b.addEventListener("click", () => copy(b, value));
    box.appendChild(b);
    dd.appendChild(box);
    if (hint) dd.appendChild(el("span", "meta", hint));
    list.appendChild(dd);
  }

  function drawDNS() {
    const paths = way.paths || [];
    const missing = paths.filter((p) => !p.place);
    $("dns-names").replaceChildren(...paths.map((p) => {
      const lines = [];
      if (!p.place && p.text) lines.push(trouble(p));
      else if (!p.place && !p.zone) lines.push(trouble({ text: "The public DNS does not know this name. Is it written right, and is its domain registered?" }));
      return row("certificate", short(p.names), lines, p.place ? ["pill-good", "Ready"] : ["pill-soon", "Missing"], []);
    }));
    // While every name lacks the same thing, the step for it says enough.
    $("dns-names").hidden = missing.length === paths.length && !missing.some((p) => p.text || !p.zone);
    // One zone at a time, the first that lacks something.
    const need = (way.needs || [])[0];
    $("need").hidden = !need;
    $("again-row").hidden = false;
    if (!need) return;
    const place = state.places.find((p) => p.id === need.place);
    const guess = place ? place.kind : way.proofs && way.kind !== "key" ? "other" : need.host || "other";
    const host = way.host || way.method || guess;
    const how = host !== "other" ? host : way.proofs && way.kind !== "key" ? "cname" : "proofs";
    const widen = Boolean(need.widen && place && place.kind === host);
    // A key takes the place of the one that is there only at the same service.
    way.replaces = way.kind === "key" ? way.place : need.place && place && place.kind === host ? need.place : "";
    const path = missing.find((p) => p.zone === need.zone);
    const servers = path && path.servers || [];
    $("need-at").textContent = "The DNS of " + show(need.zone) + (at[need.host] ? " is " + at[need.host] + "." : servers.length ? " is at " + servers[0] + "." : " needs one step.");
    $("need-other").hidden = !$("hosts").hidden;
    for (const radio of $("hosts").querySelectorAll("input")) radio.checked = radio.value === host;
    for (const each of ["cname", "route53", "azure", "desec", "proofs", "own"]) $("how-" + each).hidden = each !== how;
    for (const node of $("need").querySelectorAll("[data-new]")) node.hidden = widen;
    for (const node of $("need").querySelectorAll("[data-widen]")) node.hidden = !widen;
    for (const each of ["route53", "azure", "bind", "knot"]) $("lines-" + each).textContent = need.lines[each] || "";
    if (how === "cname") drawCNAME(missing.filter((p) => p.zone));
    if (how === "desec") {
      $("desec-records").replaceChildren(...need.records.map((record) => {
        const list = el("dl", "records");
        copyRow(list, "Domain", need.zone);
        copyRow(list, "Subname", record === need.zone ? "" : record.slice(0, -need.zone.length - 1));
        typeRow(list, "Record Set Type", "TXT");
        return list;
      }));
      if (widen) $("desec-policies").href = "https://desec.io/tokens/" + encodeURIComponent(place.key) + "/policies";
    }
    const more = new Set(way.needs.slice(1).map((n) => show(n.zone)));
    $("need-more").textContent = more.size && how !== "cname" ? "After this one: " + [...more].join(", ") : "";
    $("need-more").hidden = !$("need-more").textContent;
    // A new key is brought back here; what was done elsewhere is only looked at again.
    $("again-row").hidden = !widen && how !== "cname";
  }

  // One record at whoever holds the DNS sends every proof to the domain for them, for
  // good.
  function drawCNAME(paths) {
    $("cname-why").textContent = "One small step is left, and it is needed only once: at your DNS company, add " + (paths.length === 1 ? "this record. It sends" : "these " + paths.length + " records. They send") +
      " the proofs to " + way.proofs + ", where Rootwell may write.";
    $("cname-records").replaceChildren(...paths.map((p) => {
      const list = el("dl", "records");
      typeRow(list, "Type", "CNAME");
      // The zone is that of the record itself only while nothing leads away from it.
      const inside = !p.leads && p.record.endsWith("." + p.zone) ? p.record.slice(0, -p.zone.length - 1) : "";
      copyRow(list, "Name", p.record, inside ? "Some companies want only the first part: " + inside : "");
      copyRow(list, "Leads to", p.record.slice(prefix.length) + "." + way.proofs, p.leads ? "Now it leads to " + p.leads + "." : "");
      return list;
    }));
  }

  const given = {
    route53: () => ({ line: $("line-route53").value }),
    azure: () => ({ line: $("line-azure").value }),
    desec: () => ({ token: $("desec-page").value, secret: $("desec-secret").value }),
    proofs: () => ({ token: $("proofs-page").value, secret: $("proofs-secret").value }),
    own: () => ({ server: $("own-server").value, zone: way.needs[0].zone, algorithm: $("own-algorithm").value, secret: $("own-secret").value }),
  };
  async function saveKey(kind) {
    const mine = way;
    const key = given[kind]();
    if (Object.values(key).some((value) => !String(value).trim())) throw new Error("Something is still empty here. Fill it in first.");
    note("busy", "Looking at what the key may do…");
    await call("/api/renewals/key", { id: mine.replaces, key });
    if (way !== mine) return void load();
    for (const input of $("need").querySelectorAll("input:not([type=radio])")) input.value = "";
    if (mine.kind === "key") mine.kept = true;
    mine.paths = null;
    mine.host = mine.method = "";
    $("hosts").hidden = true;
    note();
    await load();
    if (way !== mine) return;
    if (mine.kept) { closeWay(); return tell("good", "Rootwell has the new key. Delete the old one where it was made."); }
    drawWay();
  }

  // Step 4.
  async function turnOn() {
    const mine = way;
    if (mine.kind === "mend") await call("/api/renewals/now", { id: mine.id });
    else if (mine.kind === "own") await call("/api/renewals/on", { fingerprint: mine.fingerprint });
    else await call("/api/renewals/get", { names: mine.names });
    if (way === mine) closeWay();
    tell("good", mine.kind === "mend" ? "Rootwell is at it again." : "Done. " + short(mine.names) + " renews by itself from now on.");
    await load();
  }

  $("start").addEventListener("click", () => openWay({ kind: "new" }));
  $("start-empty").addEventListener("click", () => openWay({ kind: "new" }));
  $("way-close").addEventListener("click", closeWay);
  $("names-next").addEventListener("click", () => {
    note();
    field.take();
    if (!status.hidden) return;
    if (!field.names().length) return note("bad", "Type a name first, such as www.example.com.");
    way.kind = "new";
    way.names = field.names();
    drawWay();
  });
  $("agree").addEventListener("click", (event) => press(event.currentTarget, status, async () => {
    const mine = way;
    note("busy", "Making the account at Let's Encrypt…");
    try {
      await call("/api/renewals/agree", { terms: mine.link });
    } catch (failure) {
      // The terms may be new ones: they are read again before anybody agrees.
      if (way === mine) { mine.link = ""; await readTerms(); }
      throw failure;
    }
    await load();
    if (way !== mine) return;
    mine.terms = false;
    note();
    drawWay();
  }));
  $("again").addEventListener("click", () => void look());
  $("need-other").addEventListener("click", () => { $("hosts").hidden = false; $("need-other").hidden = true; });
  $("hosts").addEventListener("change", (event) => { way.host = event.target.value; note(); drawDNS(); });
  for (const form of $("need").querySelectorAll("form")) {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const b = form.querySelector("button[type=submit]");
      if (!b.disabled) void press(b, status, () => saveKey(form.dataset.save));
    });
  }
  $("turn-on").addEventListener("click", (event) => press(event.currentTarget, status, turnOn));

  $("go-on").addEventListener("click", (event) => press(event.currentTarget, $("status"), () => change("/api/renewals/go-on", {}, "Renewals go on.")));
  $("account-key").addEventListener("click", (event) => press(event.currentTarget, $("status"), () => change("/api/renewals/account-key", {}, "The account has a new key, and the old one opens nothing any more.")));
  $("stolen").addEventListener("click", (event) => press(event.currentTarget, $("status"), async () => {
    if (await ask("Get every certificate anew?", "Rootwell gets a new one, with a new key, for each renewal now. Every server that uses an old one needs the new one; Rootwell's own it does by itself. The old ones are revoked once nothing uses them.", "Replace them all")) {
      await change("/api/renewals/stolen", { id: "" }, state.held ? "New certificates come once renewals go on." : "New certificates are on their way.");
    }
  }));

  // ── Where on this server ───────────────────────────────────────────────

  let putting = "";
  $("put-command").textContent = "sudo rootwell-deliver add";
  function openPut(fingerprint) {
    putting = fingerprint;
    $("put-text").textContent = titleOf(fingerprint) + " and every newer one that takes its place.";
    $("put-places").replaceChildren();
    $("put-setup").hidden = true;
    $("put").hidden = $("scrim").hidden = false;
    void readPlaces();
  }
  function closePut() {
    putting = "";
    $("put").hidden = $("scrim").hidden = true;
  }
  async function readPlaces() {
    const mine = putting;
    const node = $("put-status");
    say(node, "busy", "Looking where certificates are used here…");
    try {
      const got = await call("/api/deliveries/places", { fingerprint: mine });
      if (putting !== mine) return;
      say(node);
      const places = got.places || [];
      $("put-setup").hidden = got.ready && places.some((p) => p.fits);
      $("put-places").replaceChildren(...places.map((p) => {
        const here = p.tied === mine;
        const use = button(here ? "It goes there" : "Put it here", "", async () => {
          await call("/api/deliveries/attach", { place: p.name, fingerprint: mine });
          closePut();
          tell("good", "Rootwell puts it at " + p.name + " now, and every newer one after it.");
          await load();
        }, node);
        const cannot = here || !p.fits || Boolean(p.tied);
        if (cannot) use.disabled = true;
        const why = here ? "" : !p.fits ? "It is for " + short(p.names) + ", which this certificate is not." : p.tied ? "Another certificate goes there: " + titleOf(p.tied) + ". Stop that one first." : "";
        return row("lock", p.name, [(p.program ? p.program + ": " : "") + (p.files || []).join(", "), why], null, cannot && !here ? [] : [use]);
      }));
    } catch (failure) {
      if (putting === mine) say(node, "bad", failure.message);
    }
  }
  $("put-close").addEventListener("click", closePut);
  $("put-again").addEventListener("click", (event) => press(event.currentTarget, $("put-status"), readPlaces));
  $("scrim").addEventListener("click", () => { if (answer) answer(false); else closePut(); });

  // ── Copying ────────────────────────────────────────────────────────────

  async function copy(b, text) {
    try {
      await navigator.clipboard.writeText(text);
      b.textContent = "Copied";
    } catch {
      b.textContent = "Select it";
    }
    setTimeout(() => { b.textContent = "Copy"; }, 2000);
  }
  for (const b of document.querySelectorAll("[data-copy]")) b.addEventListener("click", () => copy(b, $(b.dataset.copy).textContent));

  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    if (answer) answer(false);
    else if (!$("put").hidden) closePut();
  });
  // Leaving the page forgets a key that was pasted.
  globalThis.addEventListener("pagehide", closeWay);

  // A link from Certificates: #new, #<fingerprint> to renew that one, and
  // #put-<fingerprint> to put it on this server.
  function fromHash() {
    const wanted = location.hash.slice(1).toLowerCase();
    if (!wanted || !state) return;
    if (wanted === "new") return openWay({ kind: "new" });
    const put = wanted.startsWith("put-");
    const record = records.find((r) => hash(r.fingerprint) === (put ? wanted.slice(4) : wanted));
    if (!record) return;
    if (put) return openPut(record.fingerprint);
    if (state.renewals.some((r) => r.certificate === record.fingerprint)) return;
    openWay({ kind: "own", fingerprint: record.fingerprint, names: record.dns_names || [] });
  }
  globalThis.addEventListener("hashchange", fromHash);
  void load().then(fromHash);
})();
