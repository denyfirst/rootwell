"use strict";

// The session, on every workspace page. This script reads no file and holds
// no secret.
(function () {
  // Loading a page proves only the session's cookie, so it does not count as
  // use of the session. The page says that it opened, with its page key too.
  // Where that is not signed in, the page goes to the sign-in page.
  window.fetch("/api/session/use", {
    method: "POST", headers: rootwellPage.headers(true), body: "{}",
    credentials: "same-origin", cache: "no-store", redirect: "error",
  }).then(function (response) {
    if (response.status === 401) window.location.replace("/login");
  }, function () {
    // Offline or stopped: the page stays, and says so when it is used.
  });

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
