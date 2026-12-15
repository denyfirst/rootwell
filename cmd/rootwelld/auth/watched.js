"use strict";

// Watched sites: the websites Rootwell checks every six hours, with a way to
// add one (typed, or a name from the certificates kept here) and to stop
// watching one. Watching needs a signed-in session;
// stopping silences a watch, so it needs a code from the phone. The page
// builds every element with textContent; no server text is parsed as HTML.
(function () {
  const form = document.getElementById("watch-form");
  const input = document.getElementById("watch-site");
  const button = document.getElementById("watch-add");
  const status = document.getElementById("watch-status");
  const list = document.getElementById("watched-list");
  const count = document.getElementById("watched-count");
  const empty = document.getElementById("watched-empty");
  const suggest = document.getElementById("suggest");
  const suggestRow = document.getElementById("suggest-row");
  let sites = [];
  // The kept certificates, read once; null when they could not be read.
  let records = null;
  let adding = false;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function say(text, bad) {
    status.textContent = text || "";
    status.className = bad ? "error-text" : "meta";
  }

  // The same reading of a typed name as Website check: ASCII as typed, an
  // international name as its ASCII form, and nothing with a path or query.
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

  async function watchCall(path, body, asked) {
    const response = await fetch(path, {
      method: body ? "POST" : "GET", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: body ? { "Content-Type": "application/json", "X-Rootwell-Request": "1" } : { "X-Rootwell-Request": "1" },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (response.status === 428 && !asked) {
      if (await rootwellFresh()) return watchCall(path, body, true);
      throw new Error("Nothing changed. That needs a code from your phone.");
    }
    const text = await response.text();
    if (!response.ok) {
      let said = "";
      try { said = JSON.parse(text).error || ""; } catch { said = ""; }
      throw new Error(typeof said === "string" && said && said.length < 300 ? said : response.status === 401 ? "Your session has ended. Sign in again." : "That did not work. Try again.");
    }
    return text ? JSON.parse(text) : null;
  }

  const watchState = {
    verified: ["pill pill-good", "Good"], attention: ["pill pill-soon", "Needs a look"],
    failed: ["pill pill-bad", "Problem"], unreachable: ["pill pill-bad", "No answer"],
  };

  function dateOf(value) {
    const when = new Date(value);
    return Number.isFinite(when.getTime()) ? when.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "";
  }

  function draw() {
    empty.hidden = sites.length !== 0;
    list.hidden = sites.length === 0;
    count.textContent = sites.length === 1 ? "1 website" : sites.length + " websites";
    list.replaceChildren(...sites.map((site) => {
      const row = el("div", "file-chip");
      const words = el("div");
      // Website check opens with the name filled in; it connects only when
      // the person presses Check.
      const name = el("a", "link-button", site.target);
      name.href = "/website-check#" + encodeURIComponent(site.target);
      words.appendChild(name);
      const facts = [site.checked_at ? "Checked " + dateOf(site.checked_at) : "First check within the hour"];
      if (site.not_after) facts.push("its certificate lasts until " + dateOf(site.not_after));
      words.appendChild(el("small", "", facts.join(" · ")));
      if (site.problem) words.appendChild(el("small", "error-text", site.problem));
      row.appendChild(words);
      const [pillClass, pillText] = watchState[site.state] || ["pill pill-plain", "Not checked yet"];
      row.appendChild(el("span", pillClass, pillText));
      const stop = el("button", "btn btn-ghost btn-sm", "Stop watching");
      stop.type = "button";
      stop.addEventListener("click", async () => {
        stop.disabled = true;
        try {
          await watchCall("/api/watch/remove", { target: site.target });
          say("Rootwell no longer watches " + site.target + ".");
          await load();
        } catch (failure) {
          say(failure.message, true);
        } finally {
          stop.disabled = false;
        }
      });
      row.appendChild(stop);
      return row;
    }));
  }

  async function load() {
    try {
      const answer = await watchCall("/api/watch");
      sites = answer && Array.isArray(answer.sites) ? answer.sites.filter((s) => s && typeof s.target === "string") : [];
    } catch (failure) {
      sites = [];
      say(failure.message, true);
    }
    draw();
    drawSuggestions();
  }

  // ── From your certificates ─────────────────────────────────────────────
  // Names in the certificates kept in Rootwell that are not watched yet, the
  // soonest to end first; a wildcard names no site. A press watches one, as
  // typing it above would.
  const maxSuggestions = 8;
  function suggestions() {
    if (!records) return [];
    const watched = new Set(sites.map((s) => s.target));
    const names = [];
    const current = records.filter((r) => !r.replaced_by && Number.isFinite(Date.parse(r.not_after)))
      .sort((a, b) => Date.parse(a.not_after) - Date.parse(b.not_after));
    for (const record of current) {
      for (const name of [...(Array.isArray(record.dns_names) ? record.dns_names : []), ...(Array.isArray(record.ip_addresses) ? record.ip_addresses : [])]) {
        if (typeof name !== "string" || name.startsWith("*.") || target(name) !== name || watched.has(name) || names.includes(name)) continue;
        names.push(name);
      }
    }
    return names.slice(0, maxSuggestions);
  }

  function drawSuggestions() {
    const names = suggestions();
    suggest.hidden = names.length === 0;
    suggestRow.replaceChildren(...names.map((name) => {
      const pick = el("button", "pick");
      pick.type = "button";
      pick.setAttribute("aria-label", "Watch " + name);
      const plus = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      plus.setAttribute("class", "icon");
      plus.setAttribute("viewBox", "0 0 24 24");
      plus.setAttribute("aria-hidden", "true");
      const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      path.setAttribute("d", "M12 5v14M5 12h14");
      plus.appendChild(path);
      pick.appendChild(plus);
      pick.appendChild(el("span", "", name));
      pick.addEventListener("click", () => watchSite(name));
      return pick;
    }));
  }

  // One watch at a time, from the field or a suggestion.
  async function watchSite(site) {
    if (adding) return false;
    adding = true;
    button.disabled = true;
    for (const pick of suggestRow.children) pick.disabled = true;
    try {
      await watchCall("/api/watch/add", { target: site });
      say("Rootwell watches " + site + " now. Its first check comes within the hour.");
      await load();
      return true;
    } catch (failure) {
      say(failure.message, true);
      return false;
    } finally {
      adding = false;
      button.disabled = false;
      for (const pick of suggestRow.children) pick.disabled = false;
    }
  }

  async function loadRecords() {
    try {
      const answer = await watchCall("/api/inventory");
      records = answer && Array.isArray(answer.records) ? answer.records.filter((r) => r && typeof r === "object") : null;
    } catch {
      records = null;
    }
    drawSuggestions();
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const site = target(input.value);
    if (!site) return say("Enter a website, for example example.com or 10.0.0.5:8443.", true);
    if (await watchSite(site)) input.value = "";
  });
  void load().then(loadRecords);
})();
