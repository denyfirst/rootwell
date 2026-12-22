"use strict";

// Alerts: where Rootwell writes when a certificate comes close to its end.
// Telegram and e-mail, each saved on its own; a saved token or password is
// never shown again, and stays when its field is left empty. Saving and
// turning off need a code from the phone; the page asks once when Rootwell
// says so. Requests go only to this Rootwell's /api/alerts endpoints, and all
// text is written with textContent.
(function () {
  const ui = globalThis.rootwellUI;
  const $ = (id) => document.getElementById(id);
  const pageStatus = $("page-status");
  let current = { email: null, telegram: null, log: [], authorities: [] };

  class Plain extends Error {}
  const messages = {
    401: "Your session has ended. Sign in again.",
    429: "A test was just sent. Try again in a few seconds.",
    503: "Rootwell is busy. Try again in a moment.",
  };

  async function call(path, body, asked) {
    const response = await fetch(path, {
      method: body ? "POST" : "GET", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: body ? { "Content-Type": "application/json", "X-Rootwell-Request": "1" } : { "X-Rootwell-Request": "1" },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (response.status === 428 && !asked) {
      if (await globalThis.rootwellFresh()) return call(path, body, true);
      throw new Plain("Nothing changed. That needs a code from your phone.");
    }
    if (!response.ok) {
      let said = "";
      if ((response.headers.get("Content-Type") || "").startsWith("application/json")) {
        try { said = JSON.parse(await response.text()).error || ""; } catch { said = ""; }
      }
      throw new Plain(typeof said === "string" && said && said.length < 400 ? said : messages[response.status] || "Rootwell could not do that. Try again.");
    }
    return response;
  }

  function say(target, kind, text) {
    if (!text) return target.replaceChildren();
    if (kind === "good") {
      const box = ui.el("div", "notice good");
      box.appendChild(ui.icon("ok"));
      box.appendChild(ui.el("span", "", text));
      return target.replaceChildren(box);
    }
    target.replaceChildren(ui.el("span", kind === "bad" ? "error-text" : kind === "busy" ? "meta busy" : "meta", text));
  }

  const state = (on) => ui.el("span", on ? "pill pill-good" : "pill pill-plain", on ? "On" : "Off");

  // ── Telegram ───────────────────────────────────────────────────────────

  const tg = { form: $("telegram-form"), token: $("telegram-token"), chat: $("telegram-chat"), save: $("telegram-save"),
    test: $("telegram-test"), off: $("telegram-off"), status: $("telegram-status"), state: $("telegram-state") };

  function drawTelegram() {
    const on = !!current.telegram;
    tg.state.replaceChildren(state(on));
    tg.chat.value = on ? current.telegram.chat_id : tg.chat.value;
    tg.token.value = "";
    tg.token.placeholder = on ? "Saved. Leave empty to keep it." : "";
    tg.test.hidden = !on;
    tg.off.hidden = !on;
  }

  async function saveTelegram(event) {
    event.preventDefault();
    const token = tg.token.value.trim();
    const chat = tg.chat.value.trim();
    if (!chat || (!token && !current.telegram)) return say(tg.status, "bad", "Enter the bot token and the chat ID.");
    tg.save.disabled = true;
    say(tg.status, "busy", "Saving…");
    try {
      await call("/api/alerts/telegram", { token, keep_token: !token, chat_id: chat });
      tg.token.value = "";
      await load();
      say(tg.status, "good", "Saved. Send a test to see it arrive.");
    } catch (failure) {
      say(tg.status, "bad", failure instanceof Plain ? failure.message : "Nothing was saved. Try again.");
    } finally {
      tg.save.disabled = false;
    }
  }

  // ── E-mail ─────────────────────────────────────────────────────────────

  const em = { form: $("email-form"), host: $("email-host"), port: $("email-port"), security: $("email-security"), user: $("email-user"),
    password: $("email-password"), from: $("email-from"), to: $("email-to"), save: $("email-save"), test: $("email-test"),
    off: $("email-off"), status: $("email-status"), state: $("email-state"), trust: $("email-trust"), trustNote: $("email-trust-note"),
    authorityField: $("email-authority-field"), authority: $("email-authority"), print: $("email-authority-print") };

  function security() {
    const radio = em.security.querySelector("input:checked");
    return radio ? radio.value : "starttls";
  }

  // The mail server's certificate is checked against the public authorities,
  // or against only the one saved authority chosen here (ADR 0102).
  function trust() {
    const radio = em.trust.querySelector("input:checked");
    return radio ? radio.value : "public";
  }

  function root() {
    return trust() === "saved" ? em.authority.value : "";
  }

  function drawAuthorities() {
    const blank = document.createElement("option");
    blank.value = "";
    blank.textContent = "Choose an authority";
    em.authority.replaceChildren(blank, ...current.authorities.map((a) => {
      const option = document.createElement("option");
      option.value = a.fingerprint;
      option.textContent = a.name + " · ends " + ui.formatDate(a.not_after);
      return option;
    }));
    const none = !current.authorities.length;
    for (const radio of em.trust.querySelectorAll("input")) radio.disabled = radio.value === "saved" && none && trust() !== "saved";
    em.trustNote.textContent = none ? "None is saved in Certificates yet" : "Only the one you choose";
  }

  function showTrust() {
    em.authorityField.hidden = trust() !== "saved";
    em.print.textContent = root() ? "SHA-256 " + root() : "";
  }

  function drawEmail() {
    const e = current.email;
    em.state.replaceChildren(state(!!e));
    let chosen = root();
    if (e) {
      em.host.value = e.host;
      em.port.value = String(e.port);
      for (const radio of em.security.querySelectorAll("input")) radio.checked = radio.value === e.security;
      for (const radio of em.trust.querySelectorAll("input")) radio.checked = radio.value === (e.root ? "saved" : "public");
      chosen = e.root || "";
      em.user.value = e.username || "";
      em.from.value = e.from;
      em.to.value = e.to.join(", ");
    } else if (!em.port.value) {
      em.port.value = "587";
    }
    // The list is drawn again; an authority no longer saved is not offered.
    drawAuthorities();
    const found = !chosen || current.authorities.some((a) => a.fingerprint === chosen);
    em.authority.value = found ? chosen : "";
    if (e && !found) say(em.status, "bad", "The authority chosen for this server is no longer in Certificates. Choose another, or a public authority.");
    em.password.value = "";
    showTrust();
    hintPassword();
    em.test.hidden = !e;
    em.off.hidden = !e;
  }

  // A saved password stays only for the server, user and authority it was
  // saved for (ADR 0101, ADR 0102): another one needs it typed again.
  function sameServer() {
    const e = current.email;
    return !!e && e.host === em.host.value.trim().toLowerCase() && e.port === Number(em.port.value) &&
      e.security === security() && (e.username || "") === em.user.value.trim() && (e.root || "") === root();
  }

  function hintPassword() {
    const saved = !!(current.email && current.email.has_password);
    em.password.placeholder = !saved ? "" : sameServer() ? "Saved. Leave empty to keep it." : "Enter it again for this server.";
  }

  async function saveEmail(event) {
    event.preventDefault();
    const to = em.to.value.split(/[\s,;]+/).filter(Boolean);
    const port = Number(em.port.value);
    const password = em.password.value;
    const saved = !!(current.email && current.email.has_password);
    const keep = !password && saved && !!em.user.value.trim() && sameServer();
    if (!em.host.value.trim() || !Number.isInteger(port) || port < 1 || port > 65535 || !em.from.value.trim() || !to.length) {
      return say(em.status, "bad", "Enter the mail server, its port, the sender and at least one recipient.");
    }
    if (to.length > 10) return say(em.status, "bad", "Use up to 10 recipients.");
    if (trust() === "saved" && !root()) return say(em.status, "bad", "Choose the authority that vouches for the mail server.");
    if (!password && saved && em.user.value.trim() && !keep) {
      return say(em.status, "bad", "The mail server, the user name or the authority changed, so enter the password again.");
    }
    em.save.disabled = true;
    say(em.status, "busy", "Saving…");
    try {
      await call("/api/alerts/email", { host: em.host.value.trim().toLowerCase(), port, security: security(), root: root(), username: em.user.value.trim(),
        password, keep_password: keep, from: em.from.value.trim(), to });
      em.password.value = "";
      await load();
      say(em.status, "good", "Saved. Send a test to see it arrive.");
    } catch (failure) {
      say(em.status, "bad", failure instanceof Plain ? failure.message : "Nothing was saved. Try again.");
    } finally {
      em.save.disabled = false;
    }
  }

  // Picking an encryption fills in its usual port, unless one was typed.
  for (const radio of em.security.querySelectorAll("input")) {
    radio.addEventListener("change", () => {
      if (em.port.value === "587" || em.port.value === "465" || !em.port.value) em.port.value = security() === "tls" ? "465" : "587";
      hintPassword();
    });
  }
  for (const field of [em.host, em.port, em.user]) field.addEventListener("input", hintPassword);
  for (const radio of em.trust.querySelectorAll("input")) radio.addEventListener("change", () => { showTrust(); hintPassword(); });
  em.authority.addEventListener("change", () => { showTrust(); hintPassword(); });

  // ── Both ───────────────────────────────────────────────────────────────

  async function test(channel, parts) {
    parts.test.disabled = true;
    say(parts.status, "busy", "Sending a test…");
    try {
      await call("/api/alerts/test", { channel });
      say(parts.status, "good", channel === "telegram" ? "Sent. It should be in the chat now." : "Sent. It should arrive in a minute.");
    } catch (failure) {
      say(parts.status, "bad", failure instanceof Plain ? failure.message : "The test was not sent.");
    } finally {
      parts.test.disabled = false;
      void load();
    }
  }

  async function turnOff(channel, parts) {
    parts.off.disabled = true;
    try {
      await call("/api/alerts/remove", { channel });
      await load();
      say(parts.status, "good", channel === "telegram" ? "Telegram alerts are off, and the token is forgotten." : "E-mail alerts are off, and the password is forgotten.");
    } catch (failure) {
      say(parts.status, "bad", failure instanceof Plain ? failure.message : "Nothing changed.");
    } finally {
      parts.off.disabled = false;
    }
  }

  // The latest sends; the older ones wait behind a button.
  const latest = 20;
  let older = false;
  function drawLog() {
    const log = $("log");
    if (!current.log.length) return log.replaceChildren(ui.el("p", "meta", "Nothing sent yet."));
    const shown = older ? current.log : current.log.slice(0, latest);
    const rows = shown.map((entry) => {
      const row = ui.el("div", "file-chip");
      const words = ui.el("div");
      words.appendChild(ui.el("strong", "", entry.subject));
      words.appendChild(ui.el("small", "", ui.formatDate(entry.at) + " " + new Date(entry.at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })));
      for (const [channel, result] of Object.entries(entry.results || {})) {
        if (result) words.appendChild(ui.el("small", "error-text", (channel === "email" ? "E-mail: " : "Telegram: ") + result));
      }
      row.appendChild(words);
      for (const [channel, result] of Object.entries(entry.results || {})) {
        row.appendChild(ui.el("span", result ? "pill pill-bad" : "pill pill-good", channel === "email" ? "E-mail" : "Telegram"));
      }
      return row;
    });
    if (shown.length < current.log.length) {
      const more = ui.el("button", "btn btn-ghost btn-sm", `Show ${current.log.length - shown.length} older`);
      more.type = "button";
      more.addEventListener("click", () => { older = true; drawLog(); });
      rows.push(more);
    }
    log.replaceChildren(...rows);
  }

  async function load() {
    try {
      const response = await call("/api/alerts");
      const text = await response.text();
      if (text.length > 1024 * 1024) throw new Error("large");
      const answer = JSON.parse(text);
      current = { email: answer.email || null, telegram: answer.telegram || null, log: Array.isArray(answer.log) ? answer.log : [],
        authorities: Array.isArray(answer.authorities) ? answer.authorities : [] };
      drawTelegram();
      drawEmail();
      drawLog();
      say(pageStatus);
    } catch (failure) {
      say(pageStatus, "bad", failure instanceof Plain ? failure.message : "The alert settings could not be read. Reload the page.");
    }
  }

  tg.form.addEventListener("submit", saveTelegram);
  em.form.addEventListener("submit", saveEmail);
  tg.test.addEventListener("click", () => test("telegram", tg));
  em.test.addEventListener("click", () => test("email", em));
  tg.off.addEventListener("click", () => turnOff("telegram", tg));
  em.off.addEventListener("click", () => turnOff("email", em));
  // Leaving the page forgets what was typed into the secret fields.
  globalThis.addEventListener("pagehide", () => { tg.token.value = ""; em.password.value = ""; });
  void load();
})();
