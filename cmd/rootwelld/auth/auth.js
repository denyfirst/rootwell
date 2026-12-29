"use strict";

// Sign-in, setup and the Account page. Every request is JSON to the same
// origin with the page header; the server's answers are read by status, and
// only the few shapes it sends on success are accepted.
(() => {
  const mode = document.body.dataset.mode;
  const $ = (id) => document.getElementById(id);
  const status = $("status");
  const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

  function say(text) { status.textContent = text || ""; }

  // send posts body and returns the status and, for JSON answers, the value.
  // One deadline covers the whole exchange.
  async function send(path, body, method = "POST", most = 16384) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch(path, {
        method, credentials: "same-origin", cache: "no-store", redirect: "error", signal: controller.signal,
        headers: rootwellPage.headers(body !== undefined),
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      const text = await response.text();
      if (text.length > most) throw new Error("large answer");
      let value = null;
      if (response.ok && (response.headers.get("content-type") || "").split(";")[0].trim() === "application/json") value = JSON.parse(text);
      return { status: response.status, ok: response.ok, text, value, refusal: response.headers.get("X-Rootwell-Refusal") || "" };
    } finally {
      clearTimeout(timer);
    }
  }

  // A change that needs a fresh phone code asks for one once, then repeats.
  async function sendFresh(path, body, most) {
    let answer = await send(path, body, "POST", most);
    if (answer.status === 428 && globalThis.rootwellFresh && await globalThis.rootwellFresh()) answer = await send(path, body, "POST", most);
    if (signedOut(answer)) toSignIn(answer);
    return answer;
  }
  // The session is gone, whether or not the change went through.
  const signedOut = (answer) => (answer.status === 401 || answer.status === 409) && /signed out|sign in (again|first)/i.test(answer.text);
  // Where it did go through, the sign-in page says so. Anyone can make a link
  // to that page, so its address only picks one of these sentences.
  const wentThrough = new Map([
    ["account", ["The account is ready.", "The account is ready, but its recovery codes were not shown. Sign in, then make new ones on the Account page."]],
    ["codes", ["The codes are replaced.", "The recovery codes are replaced, but the new ones were not shown. Sign in, then make new ones on the Account page."]],
    ["phone", ["The phone is replaced.", "The new phone is in use. Sign in with the code it shows."]],
    ["passkey-added", ["The passkey is added.", "The passkey is added. Sign in again."]],
    ["passkey-removed", ["The passkey is removed.", "The passkey is removed. Sign in again."]],
  ]);
  function toSignIn(answer) {
    for (const [change, [said]] of wentThrough) {
      if (answer.text.startsWith(said)) return window.location.assign("/login#done=" + change);
    }
    window.location.assign("/login");
  }

  // The server's line that makes a setup link: for the first account, or, with
  // its name, one that replaces how that account signs in. A name is letters,
  // digits, dots, dashes and underscores only (NAME), so it is safe in a line
  // to paste.
  const setupLine = (account) => "cd /etc/rootwell && sudo docker compose stop rootwell && sudo docker compose run --rm maintenance setup-code /data /key/instance.key" +
    (account ? " " + account : "") + "; sudo docker compose up -d rootwell";

  const tooMany = "Too many tries. Wait a little, then try again.";
  const failed = "That did not go through. Try again.";
  // The phone's code was right; what it was for could not be written.
  const notSaved = "The code was right, but Rootwell could not save it. The server's disk may be full: make room, then enter the code the phone shows now.";
  const noMatch = "That code does not match. Check the phone's clock, then enter the code it shows now.";
  // Signing in needs the browser to keep the session's cookie and its page key
  // for this address (page-key.js). Said before a password is sent.
  const notKept = "This browser keeps no data for this address, so it cannot stay signed in. Allow site data for it, then reload this page.";

  // A code from the phone goes in six boxes (codes.js). Should that script be
  // missing, the field still takes the code as it is typed.
  function codeBoxes(id, holder, options) {
    const input = $(id);
    // A new try starts clean: what was said about the last one goes. This
    // listens first, so a sixth digit that sends at once is answered after.
    input.addEventListener("input", () => say(""));
    if (globalThis.rootwellCodes) return globalThis.rootwellCodes.attach(input, $(holder), options);
    return { clear() { input.value = ""; }, reset() { input.value = ""; }, mode: "plain" };
  }
  // Setting up a phone, here or on the Account page, sends the code as its
  // sixth digit arrives, as signing in does. No recovery code is taken there.
  const phoneCode = mode === "setup" || mode === "account" ? codeBoxes("phone-code", "phone-boxes", { auto: true }) : null;

  function showPhone(value) {
    if (!value || typeof value.key !== "string" || !/^[A-Z2-7]{32}$/.test(value.key) || !globalThis.rootwellQR($("phone-qr"), value.qr)) return false;
    $("phone-key").textContent = globalThis.rootwellGroups(value.key);
    $("phone-step").hidden = false;
    phoneCode.reset();
    $("phone-code").focus();
    return true;
  }

  function showCodes(value, name) {
    const codes = value && value.recovery_codes;
    if (!Array.isArray(codes) || codes.length !== 10 || !codes.every((c) => typeof c === "string" && /^[a-z2-7]{4}(-[a-z2-7]{4}){3}$/.test(c))) return false;
    $("codes").replaceChildren(...codes.map((code) => {
      const item = document.createElement("li");
      item.className = "mono";
      item.textContent = code;
      return item;
    }));
    const text = "Rootwell recovery codes for " + name + "\nEach one signs in once, in place of a phone code.\n\n" + codes.join("\n") + "\n";
    $("codes-copy").onclick = async () => {
      try {
        await navigator.clipboard.writeText(text);
        $("codes-copy").textContent = "Copied";
      } catch {
        say("Copying is blocked here. Download them instead.");
      }
    };
    $("codes-download").onclick = () => {
      const link = document.createElement("a");
      link.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
      link.download = "rootwell-recovery-codes.txt";
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(link.href), 30000); // as ui.js: a slow download still finds its file (RW-17)
    };
    $("codes-step").hidden = false;
    return true;
  }

  // Leaving the page forgets what it held: typed passwords and codes, the
  // phone key and its QR code, and the recovery codes. A page the browser
  // brings back from its cache asks the server again instead.
  function forgetOnLeave(fields) {
    window.addEventListener("pagehide", () => {
      for (const id of fields) $(id).value = "";
      if (phoneCode) phoneCode.reset();
      $("phone-key").textContent = "";
      $("phone-qr").replaceChildren();
      $("codes").replaceChildren();
      $("codes-copy").onclick = null;
      $("codes-download").onclick = null;
      $("phone-step").hidden = true;
      $("codes-step").hidden = true;
    });
    window.addEventListener("pageshow", (event) => { if (event.persisted) window.location.reload(); });
  }

  function guard(form, run) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const buttons = form.querySelectorAll("button");
      if (form.dataset.busy) return;
      form.dataset.busy = "1";
      buttons.forEach((b) => { b.disabled = true; });
      say("");
      try {
        await run();
      } catch {
        say(failed);
      } finally {
        delete form.dataset.busy;
        buttons.forEach((b) => { b.disabled = false; });
      }
    });
  }

  // ── Sign in ─────────────────────────────────────────────────────────────
  if (mode === "login") {
    const done = /^#done=([a-z-]+)$/.exec(window.location.hash || "");
    if (done && wentThrough.has(done[1])) say(wentThrough.get(done[1])[1]);
    if (window.location.hash) window.history.replaceState(null, "", window.location.pathname);
    const passwordForm = $("password-form");
    const codeForm = $("code-form");
    const passkeyButton = $("passkey-sign-in");
    // The sixth digit signs in by itself; a letter, or the switch under the
    // boxes, takes a recovery code instead.
    const codeField = codeBoxes("code", "code-boxes", { auto: true, recovery: true, toggle: $("code-switch") });
    // A passkey may stand in for the phone code when the account has one and
    // this browser can use it.
    const offerPasskey = async () => {
      passkeyButton.hidden = true;
      if (!globalThis.rootwellPasskey || !globalThis.rootwellPasskey.supported()) return;
      const answer = await send("/api/session", undefined, "GET").catch(() => null);
      passkeyButton.hidden = !(answer && answer.ok && answer.value && answer.value.passkeys === true);
    };
    const showCode = () => {
      passwordForm.hidden = true;
      codeForm.hidden = false;
      codeField.reset(); // each time, the six boxes, empty
      $("code").focus();
      void offerPasskey();
    };
    const showPassword = () => {
      codeForm.hidden = true;
      passwordForm.hidden = false;
      codeField.clear(); // forgets a code typed and not sent
      $("name").focus();
    };
    // After a recovery code, the page says how many are left before going
    // on, so they do not run out unnoticed.
    const showLeft = (value) => {
      const left = value && value.recovery_left;
      if (!Number.isInteger(left) || left < 0 || left > 10) return window.location.assign("/certificates");
      codeForm.hidden = true;
      $("title").textContent = "You used a recovery code";
      $("recovery-left").textContent = left === 0 ? "No recovery code is left." : left === 1 ? "1 recovery code is left." : left + " recovery codes are left.";
      $("recovery-left").className = "notice " + (left === 0 ? "bad" : left <= 2 ? "weak" : "info");
      $("recovery-next").textContent = left === 0 ?
        "Make new codes now. Without them or your phone, the next sign-in needs a setup link from the server." :
        "Each one works once. Make new codes before they run out. If your phone shows no Rootwell code, set it up again on the Account page with Move to a new phone.";
      $("recovery-step").hidden = false;
      $("recovery-new").focus();
    };
    void send("/api/session", undefined, "GET").then((answer) => {
      if (answer.ok && answer.value && answer.value.stage === "code") showCode();
      if (answer.ok && answer.value && answer.value.stage === "ready") window.location.assign("/certificates");
    }).catch(() => {});
    guard(passwordForm, async () => {
      const name = $("name").value.trim();
      const password = $("password").value;
      $("password").value = "";
      if (!NAME.test(name) || !password) return say("That name and password do not match.");
      if (!rootwellPage.kept()) return say(notKept);
      const answer = await send("/api/session", { name, password });
      if (answer.status === 204) return showCode();
      say(answer.status === 429 ? tooMany : answer.status === 401 ? "That name and password do not match." :
        answer.status === 503 ? "Rootwell is busy. Try again." : failed);
    });
    guard(codeForm, async () => {
      const code = $("code").value.trim();
      // A phone code short of six digits is not sent, and stays to be
      // finished: sending it would only spend one of the few tries.
      if (!code || (codeField.mode === "phone" && !/^\d{6}$/.test(code))) {
        $("code").focus();
        return say(codeField.mode === "recovery" ? "Enter one of your recovery codes." :
          code ? "Enter the six digits your phone shows." : "Enter the code your phone shows.");
      }
      codeField.clear();
      const answer = await send("/api/session/code", { code });
      if (answer.status === 204) return window.location.assign("/certificates");
      if (answer.status === 200) return showLeft(answer.value);
      if (answer.status === 409 || (answer.status === 401 && /sign in again/i.test(answer.text))) {
        showPassword();
        return say(/too many/i.test(answer.text) ? "Too many wrong codes. Sign in again." : "Sign in again.");
      }
      say(answer.status === 429 ? tooMany : answer.status === 401 ? "That code does not match." : failed);
      $("code").focus();
    });
    passkeyButton.addEventListener("click", async () => {
      if (passkeyButton.disabled) return;
      say("");
      passkeyButton.disabled = true;
      try {
        const options = await send("/api/passkey/options", {});
        if (options.status !== 200 || !options.value) {
          return say(options.status === 409 ? "Passkeys work on a name, such as localhost, not on an IP address." : failed);
        }
        let signed;
        try {
          signed = await globalThis.rootwellPasskey.sign(options.value);
        } catch {
          return say("The passkey was not used. Try again, or enter a code.");
        }
        const answer = await send("/api/passkey", signed);
        if (answer.status === 204) return window.location.assign("/certificates");
        if (answer.status === 401 && /sign in again/i.test(answer.text)) {
          showPassword();
          return say("Too many wrong answers. Sign in again.");
        }
        say(answer.status === 429 ? tooMany : answer.status === 401 ? "That passkey was not accepted." : "Ask the passkey once more.");
      } catch {
        say(failed);
      } finally {
        passkeyButton.disabled = false;
      }
    });
    $("start-over").addEventListener("click", async () => {
      await send("/api/session", undefined, "DELETE").catch(() => {});
      say("");
      showPassword();
    });
  }

  // ── Setup ───────────────────────────────────────────────────────────────
  if (mode === "setup") {
    let name = "";
    forgetOnLeave(["setup-code", "password", "confirm", "phone-code"]);
    // A setup link carries its code, and when it replaces an account's
    // sign-in that account's name, in the fragment: browsers never send it.
    // Both are filled in, then the fragment leaves the address bar and the
    // history.
    const fragment = window.location.hash || "";
    const inLink = (text) => {
      const held = new URLSearchParams(text);
      const code = held.get("code") || "";
      return { code, name: held.get("name") || "", whole: /^[a-z2-7]{6}(-[a-z2-7]{6}){3}$/.test(code) };
    };
    let link = inLink(fragment.slice(1));
    const dropFragment = () => window.history.replaceState(null, "", window.location.pathname);
    if (window.location.hash) dropFragment();
    // A link opened where this page is open already changes only the fragment:
    // the browser loads nothing, and its code stayed out (ADR 0131). The page then
    // loads again, so that the server also says again whether there is an account.
    // Not once an account is on its way: the phone's key and the recovery codes
    // show only once, so there the link just leaves the address.
    window.addEventListener("hashchange", () => {
      const opened = window.location.hash;
      if (!opened) return;
      if ((inLink(opened.slice(1)).whole || opened === "#lost") && !$("setup-step").hidden && !$("setup-form").dataset.busy) window.location.reload();
      else dropFragment();
    });
    // The server says in the page whether there is an account (gate.go,
    // setupPage). Then only a link that names it is of use, and without one
    // the page leads to signing in: the first account's link, opened again,
    // or the address from the browser's history, makes no second one.
    const made = document.body.dataset.account === "made";
    const usable = link.whole && (!made || NAME.test(link.name));
    function replaceSignIn(account, what) {
      if (made) document.body.dataset.account = "replace";
      $("name").value = account;
      $("title").textContent = "Choose a new password";
      $("setup-intro").textContent = what + " replaces the password and the phone of " + account + ". Choose a new password; your phone comes next.";
      $("setup-line").textContent = setupLine(account);
    }
    // Someone signed in has no use for this page, unless a setup link brought
    // them here.
    if (!usable) {
      void send("/api/session", undefined, "GET").then((answer) => {
        if (answer.ok && answer.value && answer.value.stage === "ready") window.location.assign("/certificates");
      }).catch(() => {});
    }
    const noteBefore = $("setup-code-note").textContent;
    // The code the setup under way was begun with: it still works when that has to
    // begin again.
    let used = "";
    function fillIn() {
      $("setup-code").value = link.code;
      $("setup-code-note").textContent = "Filled in from your link";
      if (NAME.test(link.name)) {
        replaceSignIn(link.name, "This link");
        $("password").focus();
      } else {
        $("name").focus();
      }
    }
    if (usable) fillIn();
    // The whole link does as well as its code: it is what the server prints, and
    // what a person copies. The code stays in the field, and the rest of the link
    // does what opening it does.
    $("setup-code").addEventListener("input", () => {
      const typed = $("setup-code").value;
      const from = typed.indexOf("code=");
      const pasted = inLink(from < 0 ? "" : typed.slice(from).trim());
      if (!pasted.whole) return;
      link = pasted;
      fillIn();
    });
    // The line on the server needs the account's name, so it shows once a name
    // is typed. Someone who cannot open the link here types its code.
    const lostName = () => $("lost-name").value.trim();
    $("lost-name").addEventListener("input", () => {
      const known = NAME.test(lostName());
      $("lost-step").hidden = !known;
      $("lost-line").textContent = known ? setupLine(lostName()) : "";
    });
    $("lost-code").addEventListener("click", () => {
      if (!NAME.test(lostName())) return;
      replaceSignIn(lostName(), "The setup code");
      $("setup-code-note").textContent = "Or only its code, between code= and &name";
      $("setup-code").focus();
    });
    if (made && fragment === "#lost") {
      $("lost").open = true;
      $("lost-name").focus();
    }
    guard($("setup-form"), async () => {
      const code = $("setup-code").value.trim();
      name = $("name").value.trim();
      const password = $("password").value;
      const again = $("confirm").value;
      if (!code) return say("Enter the setup link, or its code.");
      if (code.length > 64) return say("That is not a setup link or its code. Copy the last line the installer printed.");
      if (!NAME.test(name)) return say("Choose a name of letters and digits; dots, dashes and underscores may follow.");
      if ([...password].length < 15) return say("Choose a password of at least 15 characters.");
      if (password !== again) return say("The two passwords differ.");
      if (!rootwellPage.kept()) return say(notKept);
      const answer = await send("/api/setup", { code, name, password });
      if (answer.status === 200 && answer.value && typeof answer.value.name === "string") {
        $("password").value = "";
        $("confirm").value = "";
        $("setup-code").value = "";
        used = code;
        name = answer.value.name;
        $("setup-step").hidden = true;
        if (!showPhone(answer.value)) say(failed);
        return;
      }
      // A code that does not work needs a new link: the line that makes one
      // is on this page, so it opens rather than naming a command.
      if (answer.status === 401) return await codeRefused("That setup code does not work" + (link.name && name === link.name ? " for " + link.name : "") + ", or it has run out.");
      say(answer.status === 429 ? tooMany :
        answer.status === 400 ? "Choose a password of at least 15 characters that is not a common one." : failed);
    });
    // An account can be there since this page opened: made here, where only the
    // answer was lost, or in another browser. The page then leads to signing in:
    // the line that makes a new link would be one that the server refuses.
    async function madeMeanwhile() {
      if (made) return false;
      const page = await send("/setup", undefined, "GET", 65536).catch(() => null);
      return Boolean(page && page.ok && page.text.includes('data-account="made"'));
    }
    async function codeRefused(text) {
      if (await madeMeanwhile()) return window.location.reload();
      // With an account made, a line without its name is refused.
      if (made) $("setup-line").textContent = setupLine(name);
      $("setup-more").open = true;
      say(text + " Make a new link with the line under “No link, or it ran out?”.");
    }
    let unanswered = false;
    guard($("phone-form"), async () => {
      const code = $("phone-code").value.trim();
      // Short of six digits, nothing is sent and the digits stay to be finished.
      if (!/^\d{6}$/.test(code)) return say("Enter the six digits your phone shows.");
      phoneCode.clear();
      const answer = await send("/api/setup/confirm", { code }).catch((failure) => { unanswered = true; throw failure; });
      if (answer.status === 200) {
        $("phone-step").hidden = true;
        if (!showCodes(answer.value, name)) say(failed);
        return;
      }
      if (answer.status === 409 || (answer.status === 401 && /start the setup again/i.test(answer.text))) {
        // The code before this one got no answer, but made the account.
        if (unanswered && await madeMeanwhile()) return window.location.assign("/login#done=account");
        $("phone-step").hidden = true;
        $("setup-step").hidden = false;
        if (answer.status === 409) {
          $("setup-code-note").textContent = noteBefore;
          $("setup-code").focus();
          return await codeRefused("That setup code no longer works.");
        }
        $("setup-code").value = used;
        $("password").focus();
        return say("Too many wrong codes, or the time ran out. Choose the password again.");
      }
      if (signedOut(answer)) return toSignIn(answer);
      say(answer.status === 503 ? notSaved : noMatch);
      $("phone-code").focus();
    });
  }

  // ── Account ─────────────────────────────────────────────────────────────
  if (mode === "account") {
    let name = "";
    // How you sign in, beside the cards that change it: drawn from what the
    // page reads anyway, the recovery codes left and the passkeys. A row
    // whose answer did not come stays hidden rather than guess.
    const safety = { left: null, passkeys: null };
    const drawSafety = () => {
      const kinds = [];
      if (safety.left !== null) {
        const n = safety.left;
        const kind = n === 0 ? "bad" : n <= 2 ? "soon" : "good";
        kinds.push(kind);
        $("safety-codes-mark").className = "stat-mark " + kind;
        $("safety-codes-title").textContent = n === 0 ? "No recovery code left" : n === 1 ? "1 recovery code left" : n + " recovery codes left";
        $("safety-codes-detail").textContent = n === 0 ? "Without the phone you could not sign in." :
          kind === "soon" ? "Make new ones before they run out." : "Each signs you in once without the phone.";
        $("safety-codes-go").hidden = kind === "good";
        $("safety-codes").hidden = false;
      }
      if (safety.passkeys !== null) {
        const n = safety.passkeys;
        $("safety-passkeys-mark").className = "stat-mark " + (n ? "good" : "info");
        $("safety-passkeys-title").textContent = n === 0 ? "No passkey yet" : n === 1 ? "1 passkey" : n + " passkeys";
        $("safety-passkeys-detail").textContent = n === 0 ? "A passkey can stand in for the phone code." : "Signs you in with a fingerprint, face or PIN.";
        $("safety-passkeys-go").hidden = n > 0 || $("passkey-add").hidden;
        $("safety-passkeys").hidden = false;
        $("safety-phone").textContent = n > 0 ? "Asked at sign-in, unless a passkey stands in." : "Asked at every sign-in.";
      }
      const worst = kinds.includes("bad") ? "bad" : kinds.includes("soon") ? "soon" : kinds.length ? "good" : "";
      if (!worst) return;
      $("safety-pill").className = "pill pill-" + worst;
      $("safety-pill").textContent = worst === "bad" ? "Needs you now" : worst === "soon" ? "Needs a look" : "All set";
      $("safety-pill").hidden = false;
    };
    // A row's button leads to the card that does it; it changes nothing itself.
    const lead = (id) => {
      $(id).scrollIntoView({ block: "center" });
      $(id).focus({ preventScroll: true });
    };
    $("safety-codes-go").addEventListener("click", () => lead("codes-new"));
    $("safety-passkeys-go").addEventListener("click", () => lead("passkey-name"));
    const left = (n) => {
      $("codes-left").textContent = n === 0 ? "None is left: make new ones." : n === 1 ? "1 is left." : n + " are left.";
      safety.left = n;
      drawSafety();
    };
    void send("/api/session", undefined, "GET").then((answer) => {
      if (!answer.ok || !answer.value || answer.value.stage !== "ready") return window.location.assign("/login");
      name = String(answer.value.name || "");
      $("account-name").textContent = name;
      // The server's line for this account, ready to paste.
      if (NAME.test(name)) $("lost-line").textContent = setupLine(name);
      left(Number(answer.value.recovery_left) || 0);
    }).catch(() => {});
    guard($("password-form"), async () => {
      const password = $("password").value;
      const next = $("next").value;
      const again = $("confirm").value;
      if (next !== again) return say("The two new passwords differ.");
      if ([...next].length < 15) return say("Choose a new password of at least 15 characters.");
      const answer = await sendFresh("/api/password", { password, next });
      if (answer.status === 204) return window.location.assign("/login");
      if (answer.status === 428) return say("Nothing changed. That needs a code from your phone.");
      say(answer.status === 429 ? tooMany : answer.status === 401 ? "The current password does not match." :
        answer.status === 400 ? "Choose a different password: at least 15 characters, not a common one, and not the one you have now." : failed);
    });
    forgetOnLeave(["password", "next", "confirm", "phone-code"]);
    $("phone-start").addEventListener("click", async () => {
      say("");
      const answer = await sendFresh("/api/phone", {}).catch(() => null);
      if (answer && answer.status === 200 && showPhone(answer.value)) return;
      say(answer && answer.status === 428 ? "Nothing changed. That needs a code from your phone." : failed);
    });
    guard($("phone-form"), async () => {
      const code = $("phone-code").value.trim();
      // Short of six digits, nothing is sent and the digits stay to be finished.
      if (!/^\d{6}$/.test(code)) return say("Enter the six digits the new phone shows.");
      phoneCode.clear();
      const answer = await sendFresh("/api/phone/confirm", { code });
      if (answer.status === 204) {
        $("phone-step").hidden = true;
        return say("Rootwell now uses the new phone. Other browsers are signed out.");
      }
      if (signedOut(answer)) return;
      say(answer.status === 409 ? "Start again with Move to a new phone." : answer.status === 428 ? "Nothing changed. That needs a code from your phone." :
        answer.status === 503 ? notSaved : noMatch);
      if (answer.status !== 409) $("phone-code").focus();
    });
    const passkeyList = $("passkeys");
    const drawPasskeys = (value) => {
      const list = value && Array.isArray(value.passkeys) ? value.passkeys : [];
      safety.passkeys = list.length;
      drawSafety();
      if (!list.length) {
        const empty = document.createElement("li");
        empty.className = "meta";
        empty.textContent = "No passkey yet.";
        return passkeyList.replaceChildren(empty);
      }
      passkeyList.replaceChildren(...list.map((p) => {
        const item = document.createElement("li");
        item.className = "between";
        const label = document.createElement("span");
        label.textContent = String(p.name) + " · added " + String(p.added).slice(0, 10) + (p.last_used ? " · last used " + String(p.last_used).slice(0, 10) : "");
        const remove = document.createElement("button");
        remove.className = "btn btn-ghost btn-sm";
        remove.type = "button";
        remove.textContent = "Remove";
        remove.addEventListener("click", async () => {
          say("");
          const answer = await sendFresh("/api/passkeys/remove", { id: p.id }).catch(() => null);
          if (answer && answer.status === 200) {
            drawPasskeys(answer.value);
            return say("The passkey is removed. Other browsers are signed out.");
          }
          say(answer && answer.status === 428 ? "Nothing changed. That needs a code from your phone." : failed);
        });
        item.append(label, remove);
        return item;
      }));
    };
    void send("/api/passkeys", undefined, "GET").then((answer) => { if (answer.ok) drawPasskeys(answer.value); }).catch(() => {});
    $("passkey-add").hidden = !(globalThis.rootwellPasskey && globalThis.rootwellPasskey.supported());
    $("passkey-add").addEventListener("click", async () => {
      say("");
      const options = await sendFresh("/api/passkeys/options", {}).catch(() => null);
      if (!options || options.status !== 200 || !options.value) {
        return say(options && options.status === 409 ? "Passkeys work on a name, such as localhost, not on an IP address." :
          options && options.status === 428 ? "Nothing changed. That needs a code from your phone." : failed);
      }
      let made;
      try {
        made = await globalThis.rootwellPasskey.create(options.value, $("passkey-name").value.trim());
      } catch {
        return say("No passkey was added.");
      }
      const answer = await send("/api/passkeys", made);
      if (signedOut(answer)) return toSignIn(answer);
      if (answer.status === 201) {
        $("passkey-name").value = "";
        drawPasskeys(answer.value);
        return say("The passkey is added. Other browsers are signed out.");
      }
      say(answer.status === 409 ? "This passkey is added already, or the account has ten." :
        answer.status === 400 ? "That passkey could not be added. It must ask for your PIN, fingerprint or face." : failed);
    });
    $("codes-new").addEventListener("click", async () => {
      say("");
      const answer = await sendFresh("/api/recovery-codes", {}).catch(() => null);
      if (answer && answer.status === 200 && showCodes(answer.value, name)) return left(10);
      say(answer && answer.status === 428 ? "Nothing changed. That needs a code from your phone." : failed);
    });
  }
  // ── Installation ────────────────────────────────────────────────────────
  if (mode === "installation") {
    // A list of certificates comes with it, each with its names.
    const mostInstallation = 262144;
    void send("/api/installation", undefined, "GET", mostInstallation).then((answer) => {
      if (!answer.ok || !answer.value) return say(failed);
      const v = answer.value;
      $("names").textContent = (Array.isArray(v.names) ? v.names : []).join(", ");
      $("fingerprint").textContent = String(v.fingerprint || "");
      $("serving").textContent = "The server certificate renews itself; this one lasts until " + String(v.serving_until || "").slice(0, 10) + ".";
      $("contents").textContent = Number(v.certificates) === 1 ? "1 certificate is saved." : Number(v.certificates) + " certificates are saved.";
      drawOwn(v);
    }).catch(() => say(failed));

    // A certificate of the operator's own (ADR 0128): which one browsers get
    // at which name. The server decides whether it fits.
    let own = null, choices = [];
    const day = (value) => String(value || "").slice(0, 10);
    const sayOwn = (text) => { $("own-status").textContent = text || ""; };
    // The name offered for a certificate: its first, or one below a wildcard.
    // The name a wildcard stands on is most often a website's already.
    const firstName = (choice) => {
      const names = choice ? choice.names : [];
      const wildcard = names.find((n) => n.startsWith("*."));
      return names.find((n) => !n.startsWith("*.") && !names.includes("*." + n)) || (wildcard ? "rootwell" + wildcard.slice(1) : names[0] || "");
    };
    const label = (choice) => choice.names[0] + (choice.names.length > 1 ? " and " + (choice.names.length - 1) + " more" : "") +
      " · " + choice.issuer + " · ends " + day(choice.not_after);
    function openOwnForm(cancel) {
      // With nothing else to choose, what is in use stays, with its Stop using it.
      $("own-used").hidden = !(cancel && own && choices.length === 0);
      $("own-none").hidden = choices.length > 0;
      $("own-form").hidden = choices.length === 0;
      $("own-cancel").hidden = !cancel;
      const list = $("own-certificate");
      list.replaceChildren(...choices.map((choice) => {
        const option = document.createElement("option");
        option.value = choice.fingerprint;
        option.textContent = label(choice);
        return option;
      }));
      const now = own && choices.find((choice) => choice.fingerprint === own.fingerprint);
      if (choices.length) list.value = (now || choices[0]).fingerprint;
      $("own-name").value = own ? own.name : firstName(choices[0]);
    }
    // Why Rootwell stays with this one, by the server's own word for it.
    const newerIs = {
      "key": "its key is not saved with it. Add the key there.",
      "name": "it is not for this name.",
      "kind": "browsers would not take it from a website.",
      "dates": "it is not valid today.",
      "issuers": "it was saved without its issuers' certificates, and some browsers would refuse it.",
      "unreadable": "it could not be opened.",
    };
    function drawOwn(v) {
      choices = (Array.isArray(v.own_choices) ? v.own_choices : []).filter((c) => c && Array.isArray(c.names) && c.names.length);
      own = v.own && typeof v.own.name === "string" ? v.own : null;
      const pill = $("own-pill");
      pill.hidden = !own;
      if (!own) return openOwnForm(false);
      const good = own.state === "used";
      pill.className = "pill pill-" + (good ? "good" : "bad");
      pill.textContent = good ? "In use" : own.state === "ended" ? "Ended" : "Not found";
      $("own-form").hidden = true;
      $("own-none").hidden = true;
      $("own-used").hidden = false;
      $("own-link").href = "https://" + own.name + ":4180/";
      $("own-link").textContent = "https://" + own.name + ":4180";
      $("own-issuer").textContent = own.issuer || "Unknown";
      $("own-ends").textContent = day(own.not_after) || "Unknown";
      $("own-notice").className = "notice bad";
      $("own-notice").textContent = own.state === "ended" ? "It has ended, so browsers refuse this name. Add a newer one in Certificates, or choose another." :
        "It is not among the certificates kept here any more, or has no key. Browsers refuse this name until you choose another.";
      $("own-notice").hidden = good;
      const newer = Object.hasOwn(newerIs, own.newer) ? newerIs[own.newer] : "";
      $("own-newer").textContent = newer && "The newer certificate that took its place in Certificates is not shown here: " + newer;
      $("own-newer").hidden = !newer;
      $("own-alone").hidden = !good || own.alone !== true;
      $("own-next").hidden = !good || Boolean(newer);
      $("own-listening").hidden = !good || (Array.isArray(v.listening) && v.listening.length > 0);
    }
    // What a refused choice means, by the server's own word for it.
    const ownRefusals = {
      "own-name": "Enter a DNS name, such as rootwell.example.com.",
      "own-covered": "At this name Rootwell shows its own certificate already. Choose another name, or run serving-names on the server again without this one.",
      "own-not-covered": "This certificate is not for that name.",
      "own-not-usable": "Browsers would not take this certificate from a website. Choose another.",
      "own-here": "You are at this name now. Open Rootwell at https://localhost:4180 to change it.",
    };
    const sayRefused = (answer) => sayOwn(ownRefusals[answer.refusal] || (answer.status === 428 ? "Nothing changed. That needs a code from your phone." :
      answer.status === 404 ? "That certificate is not kept here any more. Reload this page." : failed));
    $("own-certificate").addEventListener("change", () => {
      sayOwn("");
      $("own-name").value = firstName(choices.find((choice) => choice.fingerprint === $("own-certificate").value));
    });
    $("own-name").addEventListener("input", () => sayOwn(""));
    $("own-change").addEventListener("click", () => { sayOwn(""); openOwnForm(true); $("own-certificate").focus(); });
    $("own-cancel").addEventListener("click", () => { sayOwn(""); $("own-form").hidden = true; $("own-none").hidden = true; $("own-used").hidden = false; });
    guard($("own-form"), async () => {
      sayOwn("");
      const answer = await sendFresh("/api/installation/certificate", { name: $("own-name").value.trim(), fingerprint: $("own-certificate").value }, mostInstallation);
      if (answer.status !== 200 || !answer.value) return sayRefused(answer);
      drawOwn(answer.value);
      say("Browsers get your certificate at " + own.name + ". You sign in there anew.");
    });
    $("own-remove").addEventListener("click", async () => {
      const button = $("own-remove");
      if (button.disabled) return;
      button.disabled = true;
      sayOwn("");
      try {
        const answer = await sendFresh("/api/installation/certificate/remove", {}, mostInstallation);
        if (answer.status !== 200 || !answer.value) return sayRefused(answer);
        drawOwn(answer.value);
        say("Rootwell shows only its own certificate again. Yours stays in Certificates.");
      } catch {
        sayOwn(failed);
      } finally {
        button.disabled = false;
      }
    });
    // The backup is a file, not JSON: it is fetched and handed to the browser
    // as a download, after a fresh code when Rootwell asks for one.
    const fetchBackup = () => fetch("/api/backup", {
      method: "POST", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: rootwellPage.headers(true), body: "{}",
    });
    $("backup-download").addEventListener("click", async () => {
      const button = $("backup-download");
      if (button.disabled) return;
      button.disabled = true;
      say("");
      try {
        let response = await fetchBackup();
        if (response.status === 428 && globalThis.rootwellFresh && await globalThis.rootwellFresh()) response = await fetchBackup();
        if (response.status === 428) return say("Nothing was downloaded. A backup needs a code from your phone.");
        if (response.status !== 200) return say(response.status === 507 ? "This vault is too large to download here; copy it on the server with Rootwell stopped." : failed);
        const name = (/filename="([^"]+)"/.exec(response.headers.get("content-disposition") || "") || [])[1] || "rootwell-backup.db";
        const link = document.createElement("a");
        link.href = URL.createObjectURL(await response.blob());
        link.download = name;
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(link.href), 30000); // as ui.js: a slow download still finds its file (RW-17)
        say("Downloaded " + name + ". Keep it apart from the instance key's recovery code.");
      } catch {
        say(failed);
      } finally {
        button.disabled = false;
      }
    });
  }
})();
