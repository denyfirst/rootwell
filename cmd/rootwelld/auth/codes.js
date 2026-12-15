"use strict";

// The code from the phone, in six boxes. It stays one real field: its digits
// are spaced to sit in the boxes drawn behind it, so typing, pasting, the
// browser's one-time-code autofill and screen readers all work as with any
// field. A page hands rootwellCodes.attach the field and its holder:
//
//   <div class="code-boxes" id="…"><input class="code-input" …><span aria-hidden="true"></span>…</div>
//
// The holder's data-filled says how many digits are in, which lights the box
// the next one goes to. Options:
//   auto      the form goes as the sixth digit arrives, typed, pasted or filled
//             in, never while deleting; setting up a phone keeps its button.
//   recovery  a recovery code is taken too: a letter turns the boxes into
//             one plain field and keeps what was typed, as the toggle button
//             does. Anything else that is not a digit, such as the space or
//             dash some apps show in the middle, is dropped.
// Nothing here sends anything or keeps a code: the page's own form does.
(() => {
  const DIGITS = 6;

  function attach(input, box, options = {}) {
    const auto = options.auto === true;
    const recovery = options.recovery === true;
    const toggle = recovery ? options.toggle || null : null;
    let mode = "phone";

    function set(next, keep = "") {
      mode = next;
      box.dataset.mode = next;
      input.inputMode = next === "phone" ? "numeric" : "text";
      input.value = keep;
      box.dataset.filled = next === "phone" ? String(keep.length) : "0";
      if (toggle) toggle.textContent = next === "phone" ? "Use a recovery code" : "Use the code from your phone";
    }

    input.addEventListener("input", (event) => {
      if (mode !== "phone") return;
      const typed = String(input.value);
      if (recovery && /[A-Za-z]/.test(typed)) return set("recovery", typed.trim());
      const digits = typed.replace(/[^0-9]/g, "").slice(0, DIGITS);
      if (digits !== typed) input.value = digits;
      box.dataset.filled = String(digits.length);
      const deleting = event && typeof event.inputType === "string" && event.inputType.startsWith("delete");
      if (auto && digits.length === DIGITS && !deleting && input.form && typeof input.form.requestSubmit === "function") input.form.requestSubmit();
    });
    if (toggle) {
      toggle.addEventListener("click", () => {
        set(mode === "phone" ? "recovery" : "phone");
        input.focus();
      });
    }
    set("phone");
    return {
      // clear empties the field and keeps its way: a mistyped recovery code
      // is typed again as one.
      clear() { set(mode); },
      // reset empties it and goes back to the six boxes.
      reset() { set("phone"); },
      get mode() { return mode; },
    };
  }

  globalThis.rootwellCodes = Object.freeze({ attach });
})();
