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
    let response;
    try {
      response = await fetch(path, {
        method: body ? "POST" : "GET", credentials: "same-origin", cache: "no-store", redirect: "error",
        headers: rootwellPage.headers(Boolean(body)),
        body: body ? JSON.stringify(body) : undefined,
      });
    } catch {
      throw new Error("Rootwell did not answer. Check your connection, and try again.");
    }
    if (response.status === 428 && !asked) {
      if (await rootwellFresh()) return call(path, body, true);
      throw new Error("Nothing changed. That needs a code from your phone.");
    }
    const text = await response.text();
    if (!response.ok) {
      let said = "", terms = false;
      try { ({ error: said, terms } = JSON.parse(text)); } catch { said = ""; }
      const ended = response.status === 401;
      throw Object.assign(new Error(typeof said === "string" && said && said.length < 400 ? said : ended ? "Your session has ended. Sign in again." : "That did not work. Try again."), { ended, terms: terms === true });
    }
    return text ? JSON.parse(text) : null;
  }

  function say(node, kind, text) {
    node.textContent = text || "";
    node.className = node.className.replace(/\b(?:error-text|meta|busy|notice|good)\b/g, "").trim() +
      (!text ? "" : kind === "bad" ? " error-text" : kind === "busy" ? " meta busy" : kind === "good" ? " notice good" : " meta");
  }
  const tell = (kind, text) => say($("status"), kind, text);

  // While button waits for its answer it takes no other press, and after it only when
  // ready says so. What went wrong is said in node.
  async function press(button, node, work, ready) {
    button.disabled = true;
    try {
      await work();
    } catch (failure) {
      if (node === status) note("bad", failure.message); else say(node, "bad", failure.message);
    } finally {
      button.disabled = Boolean(ready) && !ready();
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
    const back = document.activeElement;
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
        if (back && back.focus) back.focus();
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
  const mended = ["account", "terms", "elsewhere", "circle", "dns-key", "dns-key-wide", "dns-address"];
  const atWork = (r) => Boolean(r && (r.works || r.step));
  // The new one that a person has to install while servers still use the one before it.
  const unplaced = (fingerprint) => state.waiting.find((w) => w.certificate === fingerprint && w.before);

  function drawRenewals() {
    const all = state.renewals;
    $("renewals-empty").hidden = all.length > 0;
    $("renewals").hidden = false;
    $("renewals-list").hidden = !all.length;
    $("renewals-count").hidden = !all.length;
    $("renewals-count").textContent = all.length === 1 ? "1 certificate" : all.length + " certificates";
    $("start").hidden = !all.length || Boolean(way);
    $("silent").hidden = !all.length || !state.silent;
    $("renewals-list").replaceChildren(...all.map((r) => {
      const lines = [], buttons = [];
      const before = unplaced(r.certificate);
      const used = recordOf(before ? before.before : r.certificate);
      let pill = ["pill-good", "Renews by itself"];
      if (atWork(r) && !state.held) {
        pill = ["pill-plain", r.certificate ? "At work" : "The first one is on its way"];
        lines.push(progress(r));
        if (r.trouble) lines.push("The last try: " + r.trouble.text);
        else if (r.trial) lines.push("It proves the names once now, so that you know today whether it works.");
      } else if (r.trouble) {
        pill = r.trouble.person ? ["pill-bad", "Needs you"] : ["pill-soon", "Tries again"];
        lines.push(trouble(r.trouble));
        if (!r.trouble.person && r.next) lines.push("The next try: " + when(r.next));
        if (mended.includes(r.trouble.reason)) buttons.push(button("Mend it", "", () => openWay({ kind: "mend", id: r.id, names: r.names, terms: ["account", "terms"].includes(r.trouble.reason) })));
        if (!state.held) buttons.push(button("Try now", "btn-secondary", () => change("/api/renewals/now", { id: r.id }, "")));
      } else if (state.held) {
        pill = ["pill-soon", "Waits"];
        lines.push("Everything waits since the restore");
      } else {
        lines.push(r.at ? "The next one: about " + ui.formatDate(r.at) : "Rootwell asks Let's Encrypt when the next one is due");
        if (r.proven) lines.push("The names were proven last on " + ui.formatDate(r.proven));
        buttons.push(button("Renew now", "btn-secondary", async () => {
          if (await ask("Renew " + short(r.names) + " now?", "Rootwell gets the next certificate, with a new key, before it is due. Every server that uses the old one then needs the new one." +
            (r.ours ? "" : " If somebody else may have the old key, ask whoever issued that certificate to revoke it: Rootwell can do so only with those it got itself."), "Renew now",
          r.ours ? "Somebody else may have the key. Have the old certificate revoked once the new one is in its place." : "")) {
            await change($("ask-also").checked ? "/api/renewals/stolen" : "/api/renewals/now", { id: r.id }, "");
          }
        }));
      }
      if (used) lines.push((before ? "Until you install the new one, the one before it is in use. It ends on " : "The one in use ends on ") + ui.formatDate(used.not_after));
      buttons.push(button("Turn off", "btn-ghost", async () => {
        if (await ask("Turn off this renewal?", (r.certificate ? "The certificate stays, and ends on its day unless you renew it. Rootwell reminds you, as for every other." : "Rootwell stops getting a certificate for " + short(r.names) + "."), "Turn off")) {
          await change("/api/renewals/off", { id: r.id }, short(r.names) + " no longer renews by itself.");
        }
      }));
      return row("renew", short(r.names), lines, pill, buttons);
    }));
  }

  // Whether a certificate took the place of the one at from, also by others in between.
  function follows(from, to) {
    for (let at = recordOf(from), left = records.length; at && left > 0; at = recordOf(at.replaced_by), left--) if (at.replaced_by === to) return true;
    return false;
  }
  // Nobody is reminded of the one before any more once a person says this, and it is
  // revoked when its key may be known: so they are asked first.
  async function installed(w) {
    const old = recordOf(w.before);
    const revoked = state.revocations.some((k) => !k.done && follows(k.certificate, w.certificate));
    if ((old || revoked) && !await ask("Is " + titleOf(w.certificate) + " installed everywhere?",
      (old ? "The one before it ends on " + ui.formatDate(old.not_after) + ". Rootwell reminds you of that one no more" + (revoked ? "." : ", and a server that still uses it then shuts visitors out.") : "") +
      (revoked ? (old ? " It" : "The one before it") + " is also revoked now, because somebody may have its key: browsers may refuse every website that still shows it. That cannot be taken back." : ""), "It is installed")) return;
    await change("/api/renewals/installed", { fingerprint: w.certificate }, "Good. Rootwell does not ask about it any more.");
  }

  function drawWaiting() {
    $("waiting").hidden = !state.waiting.length;
    $("waiting-list").replaceChildren(...state.waiting.map((w) => {
      const get = el("a", "btn btn-sm btn-secondary", "Download");
      get.href = "/certificates#" + hash(w.certificate);
      const old = recordOf(w.before);
      const where = w.before ? "Every other server that uses the one before it needs this one now" + (old ? ": that one ends on " + ui.formatDate(old.not_after) : "") + "." : "Put it where it is to be used.";
      return row("certificate", titleOf(w.certificate), ["Rootwell got it on " + ui.formatDate(w.since) + ". " + where], null, [
        button("Put it on this server", "", () => openPut(w.certificate)), get, button("It is installed", "btn-ghost", () => installed(w)),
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

  // Certificates whose key somebody else may have. Each is revoked on a person's word that
  // the new one is in its place, and Rootwell says what it still waits for.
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
      } else if (k.waits) {
        if (k.asks) pill = ["pill-soon", "Needs you"];
        lines.push(k.waits);
      } else {
        pill = ["pill-plain", "At work"];
        lines.push(el("small", "busy", "Rootwell has it revoked in a moment"));
      }
      lines.push("It ends on " + ui.formatDate(k.ends));
      return row("certificate", short(k.names), lines, pill, k.done || state.held || k.now && !k.text ? [] : [
        button("Revoke now", k.asks ? "btn-secondary" : "btn-ghost", async () => {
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
      button("Replace", "btn-secondary", () => openWay({ kind: "key", place: p.id })),
      button("Remove", "btn-ghost", async () => {
        if (await ask("Remove this DNS key?", "Renewals that need it stop until there is another. Then delete it at " + (p.kind === "own" ? "your DNS server" : kinds[p.kind]) + " too: here it is only forgotten.", "Remove")) {
          await change("/api/renewals/key/remove", { id: p.id }, "The key is gone from Rootwell. Delete it where it was made, too.");
        }
      }),
    ])));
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
    if (way) for (const id of ["silent", "renewals", "waiting", "here", "known", "keys", "authority"]) $(id).hidden = true;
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
      // Whoever looks at what is on its way hears that it is not followed any more.
      if (!quiet || failure.ended) tell("bad", failure.message);
      if (failure.ended) return;
    } else {
      state = next;
      const now = JSON.stringify([next, records.length]);
      if (!quiet || now !== drawn) draw();
      drawn = now;
    }
    const busy = state && !state.held && (state.renewals.some(atWork) || state.deliveries.some((d) => d.waits && !d.trouble) ||
      state.revocations.some((k) => !k.done && !k.text && !k.waits));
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
  // renewal that waits for a person, "key" for a new key in the place of one, and "terms"
  // for another account when Let's Encrypt does not know the one there is.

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
    $("way-title").textContent = way.kind === "key" ? "A new DNS key" : way.kind === "terms" ? "A new account at Let's Encrypt" : way.kind === "mend" ? "Mend the renewal of " + short(way.names) : "New renewal";
    // A new key and a new account are one step each.
    const alone = { key: "way-dns", terms: "way-terms" }[way.kind];
    for (const id of steps) {
      $(id).hidden = Boolean(alone) && id !== alone;
      if (id === alone) $(id).setAttribute("data-alone", ""); else $(id).removeAttribute("data-alone");
    }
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
      r.dns_names.every((n) => n.includes("."))).sort((a, b) => Date.parse(a.not_after) - Date.parse(b.not_after));
    $("own-certificates").hidden = !all.length;
    $("own-more").hidden = all.length <= maxPicks;
    $("own-row").replaceChildren(...all.slice(0, maxPicks).map((record) => {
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
    if (way.kind === "key") return 2;
    if (way.kind === "terms") return 1;
    if (!way.names.length) return 0;
    if (!state.account || way.terms) return 1;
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
    if (way.step !== undefined && way.step !== now && !["key", "terms"].includes(way.kind)) $(steps[now]).querySelector("h4").focus();
    way.step = now;
    if (now === 1) void readTerms();
    if (now === 2) {
      if (way.paths) drawDNS(); else void look();
    }
    const fresh = way.kind === "new";
    $("on-text").textContent = way.kind === "mend" ? "Nothing is in its way any more. Rootwell goes on with it." : fresh ? "Rootwell makes a key and gets the certificate now, which takes about ten minutes. From then on it renews by itself."
      : "Rootwell proves the names once now, so that you know today whether it works. " + nextOne(recordOf(way.fingerprint));
    $("turn-on").textContent = way.kind === "mend" ? "Try now" : fresh ? "Get the certificate" : "Renew it by itself";
  }

  // When the next certificate comes, as the engine reckons it (renewalpolicy): once two
  // thirds of this one's time are over, or half of it when that is less than ten days.
  function nextOne(record) {
    const from = Date.parse(record && record.not_before), all = Date.parse(record && record.not_after) - from;
    const at = from + all * (all < 10 * 864e5 ? 1 / 2 : 2 / 3) - all / 24;
    return at > Date.now() ? "It gets the next certificate about " + ui.formatDate(new Date(at).toISOString()) + ", or when Let's Encrypt asks for it."
      : "Then it gets the next certificate at once: most of this one's time is over.";
  }

  // Step 2. Nobody agrees to terms that could not be read.
  const readable = () => Boolean(way && way.link && way.link !== "asked");
  async function readTerms() {
    const mine = way;
    if (mine.link) return;
    mine.link = "asked";
    $("agree").disabled = true;
    $("terms").hidden = $("terms-again").hidden = true;
    note("busy", "Asking Let's Encrypt for its terms…");
    try {
      const got = await call("/api/renewals/terms", {});
      if (way !== mine) return;
      if (!link($("terms"), got.terms)) throw new Error("Let's Encrypt answered with something Rootwell cannot use. Try again later.");
      mine.link = got.terms;
      $("terms").hidden = false;
      $("agree").disabled = false;
      note("bad", mine.why);
    } catch (failure) {
      if (way !== mine) return;
      mine.link = "";
      $("terms-again").hidden = false;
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
      const got = await call("/api/renewals/paths", mine.kind === "key" ? { id: mine.place } : { names: mine.names });
      if (way !== mine) return;
      mine.paths = got.paths;
      mine.needs = got.needs;
      mine.proofs = got.proofs || "";
      note();
    } catch (failure) {
      if (way !== mine) return;
      note("bad", failure.message);
      // Without an answer to go by there is nothing to fill in, only to look again.
      if (!mine.paths) { mine.needs = []; return drawDNS(); }
    } finally {
      mine.looking = false;
      $("again").disabled = false;
    }
    drawWay();
  }

  const at = { desec: "at deSEC", route53: "at Amazon Route 53", azure: "at Azure DNS" };

  // A value to type is one word; every other can be copied. What is only said is no value.
  function typeRow(list, title, value, said) {
    list.appendChild(el("dt", "", title));
    const dd = el("dd");
    dd.appendChild(el(said ? "span" : "code", "", value));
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
    // What has no lines cannot be made for these records.
    const offered = (kind) => kind === "desec" || kind === "other" || Boolean(need.lines[kind === "own" ? "bind" : kind]);
    const guess = place ? place.kind : way.proofs ? "other" : need.host || "other";
    const host = [way.host, guess].find((kind) => kind && offered(kind)) || "other";
    const how = host !== "other" ? host : way.proofs ? "cname" : "proofs";
    const widen = Boolean(need.widen && place && place.kind === host);
    // A key takes the place of the one that is there only at the same service.
    way.replaces = place && place.kind === host ? need.place : "";
    // One token at deSEC is for every domain there, so it is made for all of them at once.
    const same = how !== "desec" ? [need] : way.needs.filter((n) => n === need || (n.place || "") === (need.place || "") && (n.place || n.host === "desec"));
    const path = missing.find((p) => p.zone === need.zone);
    const servers = path && path.servers || [];
    $("need-at").textContent = way.kind === "key" ? "A new key for " + same.map((n) => show(n.zone)).join(", ")
      : "The DNS of " + show(need.zone) + (at[need.host] ? " is " + at[need.host] + "." : servers.length ? " is at " + servers[0] + "." : " needs one step.");
    $("need-other").hidden = way.kind === "key" || !$("hosts").hidden;
    for (const radio of $("hosts").querySelectorAll("input")) {
      radio.checked = radio.value === host;
      radio.parentElement.hidden = !offered(radio.value);
    }
    for (const each of ["cname", "route53", "azure", "desec", "proofs", "own"]) $("how-" + each).hidden = each !== how;
    for (const [kind, here] of [["new", !widen], ["widen", widen], ["first", !widen && !way.replaces], ["anew", !widen && Boolean(way.replaces)]]) {
      for (const node of $("need").querySelectorAll("[data-" + kind + "]")) node.hidden = !here;
    }
    for (const each of ["route53", "azure", "bind", "knot"]) $("lines-" + each).textContent = need.lines[each] || "";
    if (how === "cname") drawCNAME(missing.filter((p) => p.zone));
    if (how === "desec") {
      $("desec-records").replaceChildren(...same.flatMap((n) => (n.whole ? [n.zone] : n.records).map((record) => {
        const list = el("dl", "records");
        copyRow(list, "Domain", n.zone);
        if (record === n.zone) typeRow(list, "Subname", "leave it empty", true); else copyRow(list, "Subname", record.slice(0, -n.zone.length - 1));
        typeRow(list, "Record Set Type", "TXT");
        return list;
      })));
      if (widen) $("desec-policies").href = "https://desec.io/tokens/" + encodeURIComponent(place.key) + "/policies";
    }
    const more = new Set(way.needs.filter((n) => !same.includes(n)).map((n) => show(n.zone)));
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
    // At a server of one's own the new key stands where the old one did.
    const done = "Rootwell has the new key." + (mine.replaces && kind !== "own" ? " Delete the old one where it was made." : "");
    mine.paths = null;
    mine.needs = [];
    mine.host = "";
    $("hosts").hidden = true;
    note();
    await load();
    if (way !== mine) return;
    if (mine.replaces) tell("good", done);
    if (mine.kind === "key") return closeWay();
    drawWay();
  }

  // Step 4.
  async function turnOn() {
    const mine = way;
    if (mine.kind === "mend") {
      // What was mended may have set it going already, or even to its end.
      await load();
      const r = state.renewals.find((r) => r.id === mine.id);
      if (!r || r.trouble && !atWork(r)) await call("/api/renewals/now", { id: mine.id });
    } else if (mine.kind === "own") await call("/api/renewals/on", { fingerprint: mine.fingerprint });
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
  $("terms-again").addEventListener("click", () => void readTerms());
  $("agree").addEventListener("click", (event) => press(event.currentTarget, status, async () => {
    const mine = way;
    if (!readable()) return;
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
    if (mine.kind === "terms") {
      closeWay();
      tell("good", "Rootwell has a new account at Let's Encrypt. A CAA record that names the one before needs the new line, under “Let nobody else get certificates for your names”.");
      return;
    }
    mine.terms = false;
    note();
    drawWay();
  }, readable));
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
  $("account-key").addEventListener("click", (event) => press(event.currentTarget, $("status"), async () => {
    try {
      await change("/api/renewals/account-key", {}, "The account has a new key, and the old one opens nothing any more.");
    } catch (failure) {
      if (!failure.terms) throw failure;
      openWay({ kind: "terms", why: failure.message });
    }
  }));
  $("stolen").addEventListener("click", (event) => press(event.currentTarget, $("status"), async () => {
    const renewed = new Set(state.renewals.map((r) => r.certificate));
    const others = records.filter((r) => r.has_private_key && !r.replaced_by && !renewed.has(r.fingerprint) && Date.parse(r.not_after) > Date.now());
    if (await ask("Get every certificate anew?", "Rootwell gets a new one, with a new key, for each renewal now. Every server that uses an old one needs the new one; Rootwell's own it does by itself. An old one is revoked once you say that the new one is in its place." +
      (others.length ? " Rootwell does not renew " + (others.length === 1 ? titleOf(others[0].fingerprint) + ". Replace that one yourself." : others.length + " others whose key is here, such as " + titleOf(others[0].fingerprint) + ". Replace those yourself.") : ""), "Replace them all")) {
      await change("/api/renewals/stolen", { id: "" }, state.held ? "New certificates come once renewals go on." : "New certificates are on their way.");
    }
  }));

  // ── Where on this server ───────────────────────────────────────────────

  let putting = "", putFrom = null;
  $("put-command").textContent = "sudo /usr/local/sbin/rootwell-deliver add";
  function openPut(fingerprint) {
    putting = fingerprint;
    putFrom = document.activeElement;
    $("put-text").textContent = titleOf(fingerprint) + " and every newer one that takes its place.";
    $("put-places").replaceChildren();
    $("put-setup").hidden = true;
    $("put").hidden = $("scrim").hidden = false;
    $("put-close").focus();
    void readPlaces();
  }
  function closePut() {
    putting = "";
    $("put").hidden = $("scrim").hidden = true;
    if (putFrom && putFrom.focus) putFrom.focus();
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
