"use strict";

// The session, on every workspace page. This script reads no file and holds
// no secret.
(function () {
  // Loading a page proves only the session's cookie, so it does not count as
  // use of the session. The page says that it is in use, with its page key too:
  // when it opens, and when the person does something in it, at most once a
  // minute. The tools work in the browser alone, and without this the session
  // would end under somebody who works with them (ADR 0124).
  let said = 0;
  function inUse() {
    said = Date.now();
    return window.fetch("/api/session/use", {
      method: "POST", headers: rootwellPage.headers(true), body: "{}",
      credentials: "same-origin", cache: "no-store", redirect: "error",
    }).then(function (response) {
      return response.status;
    }, function () {
      // Offline or stopped: the page stays, and says so when it is used.
      return 0;
    });
  }

  // Where nobody is signed in as it opens, the page goes to the sign-in page.
  inUse().then(function (status) {
    if (status === 401) window.location.replace("/login");
  });

  // Later it stays, since it may hold a new key that is nowhere else. It says
  // that the session ended; a sign-in in another tab is this page's too.
  let ended = null;
  function sayEnded() {
    const page = document.querySelector(".page-inner");
    if (ended || !page) return;
    ended = document.createElement("p");
    ended.className = "notice bad session-ended";
    ended.setAttribute("role", "alert");
    const link = document.createElement("a");
    link.href = "/login";
    link.target = "_blank";
    link.rel = "noopener";
    link.textContent = "Sign in again in a new tab";
    const text = document.createElement("span");
    text.append("Your session has ended. ", link, ", then go on here.");
    ended.append(text);
    page.prepend(ended);
  }
  // The dialog for a code (fresh.js) learns it too, from the server's answer.
  window.rootwellSession = Object.freeze({
    ended: function () {
      sayEnded();
      said = 0;
    },
  });
  let asking = false;
  async function acted(event) {
    if (asking || !event.isTrusted || Math.abs(Date.now() - said) < 60 * 1000) return;
    asking = true;
    let status = await inUse();
    if (status === 401) {
      // A fresh code gives the session a new cookie. One that was on its way
      // is there a moment later, so the page asks once more.
      await new Promise(function (go) { window.setTimeout(go, 1000); });
      status = await inUse();
    }
    if (status === 401) {
      sayEnded();
      said = 0;
    } else if (status === 204 && ended) {
      ended.remove();
      ended = null;
    }
    asking = false;
  }
  for (const what of ["pointerdown", "keydown", "input", "change", "drop"]) document.addEventListener(what, acted, true);

  // Sign out, from the rail. The page leaves only when the server confirms
  // it, so a failure never looks like a sign-out.
  document.addEventListener("DOMContentLoaded", function () {
    const button = document.getElementById("rail-sign-out");
    if (!button) return;
    const label = button.querySelector("span");
    button.hidden = false;
    button.addEventListener("click", async function () {
      if (button.disabled) return;
      button.disabled = true;
      try {
        const response = await window.fetch("/api/session", {
          method: "DELETE", headers: rootwellPage.headers(false),
          credentials: "same-origin", cache: "no-store", redirect: "error",
        });
        if (response.status === 204) {
          window.location.assign("/login");
          return;
        }
      } catch {
        // Reported below.
      }
      if (label) label.textContent = "Sign out failed; try again";
      button.disabled = false;
    });
  });
})();
