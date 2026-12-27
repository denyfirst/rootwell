"use strict";

// Website check: one connection from this Rootwell to an HTTPS website or
// internal server, drawn as a verdict, the chain, and what to fix. A check
// saves nothing; a site the person chooses to watch is checked every six
// hours, and listed on Watched sites. The page builds every element with
// textContent; no server or certificate text is ever parsed as HTML.
(function () {
  const form = document.getElementById("site-form");
  const input = document.getElementById("site");
  const button = document.getElementById("site-check");
  const status = document.getElementById("site-status");
  const result = document.getElementById("site-result");
  const intro = document.getElementById("site-intro");
  const picks = document.getElementById("site-picks");
  const pickRow = document.getElementById("site-pick-row");
  let active = null;

  const svg = (paths) => {
    const ns = "http://www.w3.org/2000/svg";
    const el = document.createElementNS(ns, "svg");
    el.setAttribute("class", "icon");
    el.setAttribute("viewBox", "0 0 24 24");
    el.setAttribute("aria-hidden", "true");
    for (const [cls, d] of paths) {
      const p = document.createElementNS(ns, d.startsWith("c:") ? "circle" : "path");
      if (d.startsWith("c:")) {
        const [cx, cy, r] = d.slice(2).split(",");
        p.setAttribute("cx", cx); p.setAttribute("cy", cy); p.setAttribute("r", r);
      } else {
        p.setAttribute("d", d);
      }
      if (cls) p.setAttribute("class", cls);
      el.appendChild(p);
    }
    return el;
  };
  const glyph = {
    ok: [["soft-fill", "c:12,12,8.5"], ["", "M8.3 12.4l2.6 2.6 4.8-5"]],
    bad: [["soft-fill", "c:12,12,8.5"], ["", "M9 9l6 6M15 9l-6 6"]],
    alert: [["soft-fill", "c:12,12,8.5"], ["", "M12 7.5v5.5M12 16.3v.2"]],
    certificate: [["soft-fill", "M5 3.5h10l4 4v13H5z"], ["", "M15 3.5v4h4M8.5 11h7M8.5 14.5h4.5"]],
    root: [["soft-fill", "M12 3.5l7 3v5c0 4.4-3 8-7 9.5-4-1.5-7-5.1-7-9.5v-5z"], ["", "M9 12l2.2 2.2L15.5 10"]],
    eye: [["soft-fill", "M2.5 12c2.2-4.3 5.4-6.5 9.5-6.5s7.3 2.2 9.5 6.5c-2.2 4.3-5.4 6.5-9.5 6.5S4.7 16.3 2.5 12z"], ["", "c:12,12,3"]],
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  // Whole days, counted up: a certificate with 73.9 days to go has 74 left,
  // and one that ended an hour ago expired today. One that has not begun
  // says when it starts: browsers refuse it until then.
  function lifetimePill(notBefore, notAfter, now) {
    const start = Date.parse(notBefore), end = Date.parse(notAfter);
    if (!Number.isFinite(start) || !Number.isFinite(end)) return null;
    const day = 86400000;
    if (end <= now) {
      const ago = Math.floor((now - end) / day);
      return el("span", "pill pill-bad", ago === 0 ? "Expired today" : ago === 1 ? "Expired yesterday" : `Expired ${ago} days ago`);
    }
    // The words every page uses: days while they matter, then months and years.
    const span = (days) => days <= 120 ? `${days} days` : days < 730 ? `${Math.floor(days / 30.44)} months` : `${Math.floor(days / 365.25)} years`;
    if (now < start) {
      const until = Math.floor((start - now) / day);
      return el("span", "pill pill-early", until === 0 ? "Starts today" : until === 1 ? "Starts tomorrow" : `Starts in ${span(until)}`);
    }
    const left = Math.ceil((end - now) / day);
    return el("span", left <= 30 ? "pill pill-soon" : "pill pill-good", left === 1 ? "1 day left" : `${span(left)} left`);
  }

  // What a person typed, as the server expects it: a name or address, an
  // optional port and an optional https:// in front. A name in another
  // script (bakı.az) goes in the xn-- form DNS uses. The server checks again.
  function target(value) {
    const text = value.trim();
    if (!text || text.length > 280 || /\s/.test(text)) return null;
    if (!/[^\x00-\x7f]/.test(text)) return text;
    try {
      const url = new URL(text.includes("://") ? text : "https://" + text);
      if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash || url.pathname !== "/") return null;
      return url.host;
    } catch {
      return null;
    }
  }

  function siteName(report) {
    const host = report.hostname.includes(":") ? `[${report.hostname}]` : report.hostname;
    return report.port && report.port !== 443 ? `${host}:${report.port}` : report.hostname;
  }

  // Each finding names the certificates it is about; the worst one marks them.
  function marks(report) {
    const worst = new Map();
    for (const finding of report.findings) {
      if (finding.level !== "failed" && finding.level !== "attention") continue;
      for (const fp of finding.certificates || []) {
        if (worst.get(fp) !== "broken") worst.set(fp, finding.level === "failed" ? "broken" : "warn");
      }
    }
    return worst;
  }

  function roleLabel(certificate, report, last) {
    if (certificate.role === "leaf") return "Website certificate";
    if (certificate.role === "trust-anchor" || certificate.role === "root") {
      if (certificate.role === "trust-anchor" && last && report.trust_source === "saved") return "Your saved root";
      return "Root";
    }
    return "Intermediate";
  }

  function node(certificate, state, facts, now) {
    const link = el("div", "link " + state);
    const mark = el("span", "link-mark");
    mark.appendChild(svg(certificate.role === "root" || certificate.role === "trust-anchor" || certificate.use === "root" ? glyph.root : glyph.certificate));
    link.appendChild(mark);
    const words = el("span");
    words.appendChild(el("strong", "", certificate.subject || certificate.fingerprint));
    words.appendChild(el("small", "", facts.join(" · ")));
    link.appendChild(words);
    const pill = lifetimePill(certificate.not_before, certificate.not_after, now);
    if (pill) link.appendChild(pill);
    return link;
  }

  function chainCard(report, now) {
    const card = el("section", "card");
    const head = el("div", "card-head");
    head.appendChild(el("h3", "", "The chain visitors get"));
    card.appendChild(head);
    const body = el("div", "card-body stack");
    const marked = marks(report);
    const chain = el("div", "chain");
    const path = report.path.length ? report.path : report.presented.slice(0, 1);
    path.forEach((certificate, i) => {
      const last = i === path.length - 1;
      const facts = [roleLabel(certificate, report, last)];
      if (!certificate.sent && certificate.role === "intermediate") facts.push("Not sent by the server");
      if (!certificate.sent && certificate.role === "trust-anchor" && report.trust_source === "public") facts.push("Built into devices");
      const state = !certificate.in_date ? "broken" : marked.get(certificate.fingerprint) || "ok";
      if (state !== "ok") facts.push("Needs a fix");
      chain.appendChild(node(certificate, state, facts, now));
    });
    // The issuer the server should send but does not.
    const missing = report.findings.find((f) => f.code === "missing-issuer");
    if (missing && path.length) {
      const absent = { subject: path[path.length - 1].issuer, role: "intermediate" };
      chain.appendChild(node(absent, "missing", ["Missing", "The server does not send it"], now));
    }
    body.appendChild(chain);
    // Everything else the server sends, and why.
    const extras = report.presented.filter((c) => c.use && c.use !== "path");
    if (extras.length) {
      body.appendChild(el("p", "label", "Also sent by the server"));
      const more = el("div", "chain extras");
      for (const certificate of extras) {
        const facts = certificate.use === "older-path" ? ["Intermediate", "For older devices"] :
          certificate.use === "root" ? ["Root", "Devices already have it"] :
          certificate.use === "unplaced" ? ["Not placed yet", "Checked again once the chain is fixed"] : ["Not part of this chain"];
        let state = certificate.use === "unrelated" ? "warn" : "extra";
        if (!certificate.in_date || marked.get(certificate.fingerprint) === "broken") state = "broken";
        else if (marked.get(certificate.fingerprint) === "warn") state = "warn";
        if (state === "warn" || state === "broken") facts.push("Needs a fix");
        more.appendChild(node(certificate, state, facts, now));
      }
      body.appendChild(more);
    }
    card.appendChild(body);
    return card;
  }

  // The finding the verdict already explains shows only its fix here.
  function findingItem(finding, explained) {
    const item = el("div", "stack");
    item.appendChild(el("strong", "", finding.title));
    if (finding.detail && !explained) item.appendChild(el("p", "soft", finding.detail));
    if (finding.action) item.appendChild(el("p", "", finding.action));
    return item;
  }

  function fixCard(report) {
    const card = el("section", "card");
    const head = el("div", "card-head");
    const problems = report.findings.filter((f) => f.level === "failed" || f.level === "attention");
    const notes = report.findings.filter((f) => f.level === "note");
    head.appendChild(el("h3", "", problems.length ? "How to fix it" : "Nothing to fix"));
    card.appendChild(head);
    const body = el("div", "card-body stack");
    if (!problems.length) {
      body.appendChild(el("p", "soft", "The certificate covers this name, the chain is complete and every date is valid."));
    }
    const lead = problems.find((f) => f.level === "failed") || problems[0];
    for (const finding of problems) body.appendChild(findingItem(finding, finding === lead));
    if (notes.length) {
      body.appendChild(el("p", "label", "Good to know"));
      for (const finding of notes) body.appendChild(findingItem(finding, false));
    }
    const when = new Date(report.observed_at);
    const where = report.address ? (report.address.includes(":") ? `[${report.address}]` : report.address) + ":" + (report.port || 443) : "";
    const meta = [Number.isFinite(when.getTime()) ? "Checked " + when.toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "numeric", minute: "2-digit" }) : "", report.tls_version, where].filter(Boolean);
    body.appendChild(el("p", "meta", meta.join(" · ")));
    body.appendChild(el("p", "meta", "Rootwell does not check whether the certificate authority has revoked a certificate."));
    card.appendChild(body);
    return card;
  }

  function verdict(report) {
    const failed = report.findings.find((f) => f.level === "failed");
    const attention = report.findings.find((f) => f.level === "attention");
    const first = failed || attention || { title: "Worth a look", detail: "" };
    const kind = report.state === "verified" ? "good" : report.state === "failed" ? "bad" : "soon";
    const box = el("div", "verdict " + kind);
    const mark = svg(kind === "good" ? glyph.ok : kind === "bad" ? glyph.bad : glyph.alert);
    mark.setAttribute("class", "icon icon-xl");
    box.appendChild(mark);
    const words = el("div");
    words.appendChild(el("h2", "", kind === "good" ? "Everything is in order" : first.title));
    const good = report.trust_source === "saved" && report.saved_root ?
      `${siteName(report)} sends a complete, valid certificate, trusted through your root “${report.saved_root}”.` :
      `${siteName(report)} sends a complete, valid certificate.`;
    words.appendChild(el("p", "", kind === "good" ? good : first.detail));
    box.appendChild(words);
    return box;
  }


  // ── Watching ───────────────────────────────────────────────────────────
  // A checked site can be watched from here; the Watched sites page lists
  // them, adds them and stops watching them.

  let watchedSites = [];

  async function watchCall(path, body) {
    const response = await fetch(path, {
      method: body ? "POST" : "GET", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: rootwellPage.headers(Boolean(body)),
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await response.text();
    if (!response.ok) {
      let said = "";
      try { said = JSON.parse(text).error || ""; } catch { said = ""; }
      throw new Error(typeof said === "string" && said && said.length < 300 ? said : response.status === 401 ? "Your session has ended. Sign in again." : "That did not work. Try again.");
    }
    return text ? JSON.parse(text) : null;
  }

  async function loadWatched() {
    try {
      const answer = await watchCall("/api/watch");
      watchedSites = answer && Array.isArray(answer.sites) ? answer.sites.filter((s) => s && typeof s.target === "string") : [];
    } catch {
      watchedSites = [];
    }
  }

  // Under a result: watch this site, or say it is watched. The site is named
  // as the server wrote it, as the watched list names it.
  function watchRow(site) {
    const row = el("div", "inline");
    const listed = () => {
      const link = el("a", "", "Watched sites");
      link.href = "/watched";
      return link;
    };
    const draw = () => {
      if (watchedSites.some((s) => s.target === site)) {
        return row.replaceChildren(el("span", "pill pill-plain", "Watched"), el("span", "meta", "Rootwell checks it every six hours. It is listed on"), listed());
      }
      const watch = el("button", "btn btn-secondary", "Watch this site");
      watch.type = "button";
      watch.addEventListener("click", async () => {
        watch.disabled = true;
        try {
          await watchCall("/api/watch/add", { target: site });
          await loadWatched();
          draw();
        } catch (failure) {
          watch.disabled = false;
          status.textContent = failure.message;
          status.className = "error-text";
        }
      });
      row.replaceChildren(watch, el("span", "meta", "Rootwell then checks it every six hours and writes to you when it changes certificate or has a problem."));
    };
    draw();
    return row;
  }

  // ── The certificate you keep ───────────────────────────────────────────
  // After a check, the website certificate the site sent is compared with the
  // ones kept in Certificates, by its whole SHA-256 fingerprint. A name alone
  // never makes a match: it only finds the kept certificate the site should
  // be sending. The list is read with the same request Certificates makes.

  const plainFingerprint = (value) => String(value || "").replace(/:/g, "").toLowerCase();
  const shortDate = (value) => {
    const when = new Date(value);
    return Number.isFinite(when.getTime()) ? when.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "";
  };

  // A kept certificate covers the checked name when it lists it, or a
  // wildcard one label above it, or the address itself.
  function covers(record, hostname) {
    const name = hostname.toLowerCase();
    if ((record.ip_addresses || []).includes(hostname)) return true;
    return (record.dns_names || []).some((entry) => {
      const listed = String(entry).toLowerCase();
      if (listed === name) return true;
      if (!listed.startsWith("*.")) return false;
      const dot = name.indexOf(".");
      return dot > 0 && name.slice(dot + 1) === listed.slice(2);
    });
  }

  function keptLink(record, words) {
    const link = el("a", "", words);
    link.href = "/certificates#" + plainFingerprint(record.fingerprint);
    return link;
  }

  function keptNotice(kind, text, link) {
    const box = el("div", "notice " + kind);
    const mark = svg(kind === "good" ? glyph.ok : glyph.alert);
    box.appendChild(mark);
    const words = el("span", "", text + " ");
    if (link) words.appendChild(link);
    box.appendChild(words);
    return box;
  }

  // Browsers refuse a certificate before it starts and after it ends, so one
  // kept here is never recommended for the server outside its dates.
  function keptRow(report, records, now) {
    const waits = (record) => Date.parse(record.not_before) > now;
    const ended = (record) => Date.parse(record.not_after) <= now;
    const last = (list) => list.sort((a, b) => Date.parse(b.not_after) - Date.parse(a.not_after))[0];
    const leaf = report.presented.find((c) => c.role === "leaf");
    if (!leaf) return null;
    const sent = plainFingerprint(leaf.fingerprint);
    const same = records.find((r) => plainFingerprint(r.fingerprint) === sent);
    if (same && !same.replaced_by) return keptNotice("good", "This is the certificate you keep in Rootwell.", keptLink(same, "See it in Certificates"));
    if (same) {
      // The newest one kept: the one that replaced it may be replaced too.
      let newer = null;
      const passed = new Set([same]);
      for (let next = same; next && next.replaced_by;) {
        const by = plainFingerprint(next.replaced_by);
        next = records.find((r) => plainFingerprint(r.fingerprint) === by && !passed.has(r));
        if (next) { newer = next; passed.add(next); }
      }
      if (newer && waits(newer)) {
        return keptNotice("info", `The site still sends a certificate you have replaced. Browsers accept the newer one from ${shortDate(newer.not_before)}: put it on the server then.`, keptLink(newer, "See the newer one"));
      }
      if (newer && ended(newer)) {
        return keptNotice("weak", "The site still sends a certificate you have replaced, and the newer one has ended too. Renew it, then put it on the server.", keptLink(newer, "See the newer one"));
      }
      return keptNotice("weak", "The site still sends a certificate you have replaced. Put the newer one on the server.", keptLink(newer || same, newer ? "See the newer one" : "See it in Certificates"));
    }
    const named = records.filter((r) => !r.replaced_by && covers(r, report.hostname));
    const later = named.filter((r) => Date.parse(r.not_after) > Date.parse(leaf.not_after));
    const usable = last(later.filter((r) => !waits(r) && !ended(r)));
    const waiting = last(later.filter(waits));
    const kept = usable || waiting || last(named);
    if (!kept) return el("p", "meta", "You keep no certificate for this name in Rootwell.");
    if (kept === waiting) {
      return keptNotice("info", `The site does not send the certificate you keep for this name. Browsers accept yours from ${shortDate(kept.not_before)}: put it on the server then.`, keptLink(kept, "See yours"));
    }
    if (later.includes(kept) && ended(kept)) {
      return keptNotice("weak", "The site sends a different certificate from the one you keep for this name, and both have ended. Renew yours, then put it on the server.", keptLink(kept, "See yours"));
    }
    if (later.includes(kept)) {
      return keptNotice("weak", `The site does not send the certificate you keep for this name. Yours ends ${shortDate(kept.not_after)}, later than the one the site sends: put yours on the server.`, keptLink(kept, "See yours"));
    }
    return keptNotice("info", `The site sends a different certificate from the one you keep for this name, and it ends later than yours (${shortDate(kept.not_after)}). If it is yours, add it in Certificates so Rootwell watches it.`, keptLink(kept, "See the one you keep"));
  }

  // The kept list, or null when it cannot be read; the check stands either way.
  async function loadKept() {
    try {
      const answer = await watchCall("/api/inventory");
      return answer && Array.isArray(answer.records) ? answer.records.filter((r) => r && typeof r.fingerprint === "string") : null;
    } catch {
      return null;
    }
  }

  let shown = 0;
  function show(report) {
    const now = Date.now();
    const turn = ++shown;
    const split = el("div", "split");
    split.appendChild(chainCard(report, now));
    split.appendChild(fixCard(report));
    const kept = el("div");
    kept.hidden = true;
    result.replaceChildren(verdict(report), kept, watchRow(siteName(report)), split);
    result.hidden = false;
    result.classList.add("result-enter");
    void loadKept().then((records) => {
      const row = records && turn === shown ? keptRow(report, records, now) : null;
      if (!row) return;
      kept.replaceChildren(row);
      kept.hidden = false;
    });
  }

  // A fresh code in another tab gives the session a new cookie, which ends a
  // check begun with the old one. The person is still signed in then, and where
  // the server does not say within five seconds, nothing is known of it.
  async function signedOut() {
    try {
      const response = await fetch("/api/session", {
        method: "GET", credentials: "same-origin", cache: "no-store", redirect: "error", headers: rootwellPage.headers(false),
        signal: AbortSignal.timeout(5000),
      });
      return response.status === 401 || (response.ok && JSON.parse(await response.text()).stage !== "ready");
    } catch {
      return false;
    }
  }

  async function check(event) {
    event.preventDefault();
    const site = target(input.value);
    // A new check clears the last result, so an old answer never stands
    // under a new name or a new failure.
    result.replaceChildren();
    result.hidden = true;
    if (!site) {
      status.textContent = "Enter a website, for example example.com or 10.0.0.5:8443.";
      status.className = "error-text";
      return;
    }
    intro.hidden = true;
    active?.abort();
    const controller = new AbortController();
    active = controller;
    // The server answers within a minute. A check may first wait for its turn
    // behind a watched website, and a wait that long gets a word about it.
    const timer = setTimeout(() => controller.abort(), 60000);
    const patience = setTimeout(() => {
      if (controller === active) status.textContent = "Still checking " + site + "… It may be waiting for its turn behind a watched website.";
    }, 6000);
    button.disabled = true;
    status.textContent = "Checking " + site + "…";
    status.className = "meta busy";
    try {
      const response = await fetch("/api/website-check", {
        method: "POST", credentials: "same-origin", cache: "no-store", redirect: "error", signal: controller.signal,
        headers: rootwellPage.headers(true),
        body: JSON.stringify({ target: site, confirm: true }),
      });
      const text = await response.text();
      if (controller !== active) return;
      if (!response.ok) {
        const ended = response.status === 401 && await signedOut();
        if (controller !== active) return;
        status.textContent = ended ? "Your session has ended. Sign in again." :
          response.status === 401 ? "The check was stopped. Try again." :
          text.length > 0 && text.length < 800 ? text.trim() : "The website could not be checked.";
        status.className = "error-text";
        return;
      }
      const report = JSON.parse(text);
      if (!report || !Array.isArray(report.findings) || !Array.isArray(report.presented) || !Array.isArray(report.path)) {
        throw new Error("unexpected answer");
      }
      status.textContent = "";
      status.className = "meta";
      show(report);
    } catch {
      if (controller === active) {
        status.textContent = "The check did not finish. Try again.";
        status.className = "error-text";
      }
    } finally {
      clearTimeout(timer);
      clearTimeout(patience);
      if (controller === active) {
        active = null;
        button.disabled = false;
      }
    }
  }

  // ── Your sites ─────────────────────────────────────────────────────────
  // Above the result, the sites a person is likely to check: the watched
  // ones, then the names in the certificates they keep, the soonest to end
  // first. A press fills the field and checks, as typing and Check would; a
  // wildcard names no site, so it is left out.
  const maxPicks = 12;
  function pickNames(records) {
    const seen = new Set();
    const names = [];
    const add = (name, from) => {
      if (typeof name !== "string" || name.startsWith("*.") || target(name) !== name || seen.has(name)) return;
      seen.add(name);
      names.push({ name, from });
    };
    for (const site of watchedSites) add(site.target, "watched");
    const current = (records || []).filter((r) => !r.replaced_by && Number.isFinite(Date.parse(r.not_after)))
      .sort((a, b) => Date.parse(a.not_after) - Date.parse(b.not_after));
    for (const record of current) {
      for (const name of [...(Array.isArray(record.dns_names) ? record.dns_names : []), ...(Array.isArray(record.ip_addresses) ? record.ip_addresses : [])]) add(name, "kept");
    }
    return names.slice(0, maxPicks);
  }

  function drawPicks(records) {
    const names = pickNames(records);
    picks.hidden = names.length === 0;
    pickRow.replaceChildren(...names.map(({ name, from }) => {
      const pick = el("button", "pick");
      pick.type = "button";
      pick.setAttribute("aria-label", "Check " + name);
      pick.title = from === "watched" ? "Watched · check it now" : "In your certificates · check it now";
      pick.appendChild(svg(from === "watched" ? glyph.eye : glyph.certificate));
      pick.appendChild(el("span", "", name));
      pick.addEventListener("click", () => {
        if (active) return;
        input.value = name;
        form.requestSubmit();
      });
      return pick;
    }));
  }

  form.addEventListener("submit", check);
  void Promise.all([loadWatched(), loadKept()]).then(([, records]) => drawPicks(records));
  // Certificates links here as /website-check#name. A link that is not well
  // formed names nothing.
  let named = "";
  try {
    named = decodeURIComponent(location.hash.slice(1));
  } catch {
    named = "";
  }
  if (target(named)) input.value = named;
  document.addEventListener("visibilitychange", () => { if (document.hidden) active?.abort(); });
})();
