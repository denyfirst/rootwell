"use strict";

// Small, shared drawing helpers for Rootwell's pages. They build elements with
// textContent only, so no file, certificate or server text is ever read as
// HTML. This script reads no file and makes no request.
(function () {
  const ns = "http://www.w3.org/2000/svg";
  const shapes = {
    certificate: [["soft-fill", "path", "M5 3.5h10l4 4v13H5z"], ["", "path", "M15 3.5v4h4M8.5 11h7M8.5 14.5h4.5"]],
    root: [["soft-fill", "path", "M12 3.5l7 3v5c0 4.4-3 8-7 9.5-4-1.5-7-5.1-7-9.5v-5z"], ["", "path", "M9 12l2.2 2.2L15.5 10"]],
    file: [["soft-fill", "path", "M6 3.5h8l4 4v13H6z"], ["", "path", "M14 3.5v4h4"]],
    key: [["soft-fill", "circle", "8,15.5,4"], ["", "path", "M11 12.5L19 4.5M16 7.5l2.2 2.2M13.8 9.7l1.8 1.8"]],
    lock: [["soft-fill", "rect", "5,10.5,14,10,2"], ["", "path", "M8 10.5V8a4 4 0 0 1 8 0v2.5"]],
    ok: [["soft-fill", "circle", "12,12,8.5"], ["", "path", "M8.3 12.4l2.6 2.6 4.8-5"]],
    bad: [["soft-fill", "circle", "12,12,8.5"], ["", "path", "M9 9l6 6M15 9l-6 6"]],
    alert: [["soft-fill", "circle", "12,12,8.5"], ["", "path", "M12 7.5v5.5M12 16.3v.2"]],
    download: [["", "path", "M12 4v11M7.5 10.5L12 15l4.5-4.5M5 20h14"]],
    x: [["", "path", "M6.5 6.5l11 11M17.5 6.5l-11 11"]],
    plus: [["", "path", "M12 5v14M5 12h14"]],
    chevron: [["", "path", "M9.5 6l6 6-6 6"]],
    trash: [["", "path", "M4.5 7h15M9.5 7V4.5h5V7"], ["soft-fill", "path", "M6.5 7l1 12.5h9l1-12.5"]],
    renew: [["", "path", "M19 12a7 7 0 1 1-2.05-4.95M19 4.5V9h-4.5"]],
    // As the menu draws Alerts and Watched sites.
    bell: [["soft-fill", "path", "M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 2h-15z"], ["", "path", "M10 20.5a2 2 0 0 0 4 0"]],
    eye: [["soft-fill", "path", "M2.5 12c2.2-4.3 5.4-6.5 9.5-6.5s7.3 2.2 9.5 6.5c-2.2 4.3-5.4 6.5-9.5 6.5S4.7 16.3 2.5 12z"], ["", "circle", "12,12,3"]],
  };

  function icon(name, extra) {
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("class", "icon" + (extra ? " " + extra : ""));
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    for (const [cls, kind, value] of shapes[name] || []) {
      const shape = document.createElementNS(ns, kind);
      if (kind === "path") shape.setAttribute("d", value);
      if (kind === "circle") {
        const [cx, cy, r] = value.split(",");
        shape.setAttribute("cx", cx); shape.setAttribute("cy", cy); shape.setAttribute("r", r);
      }
      if (kind === "rect") {
        const [x, y, w, h, rx] = value.split(",");
        shape.setAttribute("x", x); shape.setAttribute("y", y); shape.setAttribute("width", w); shape.setAttribute("height", h); shape.setAttribute("rx", rx);
      }
      if (cls) shape.setAttribute("class", cls);
      svg.appendChild(shape);
    }
    return svg;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  const day = 86400000;

  // A number of days as a person reads it: days while they matter, then
  // months and years for a long time.
  function span(days) {
    return days <= 120 ? days + " days" : days < 730 ? Math.floor(days / 30.44) + " months" : Math.floor(days / 365.25) + " years";
  }

  // Whole days, counted up: 73.9 days to go is 74 left; ended an hour ago is
  // "Expired today". One that has not begun says when it starts: browsers
  // refuse it until then, so it is not good yet, however long it lasts.
  function lifetime(notBefore, notAfter, now) {
    const start = Date.parse(notBefore), end = Date.parse(notAfter);
    if (!Number.isFinite(start) || !Number.isFinite(end)) return { kind: "plain", text: "Unknown dates" };
    if (end <= now) {
      const ago = Math.floor((now - end) / day);
      return { kind: "bad", text: ago === 0 ? "Expired today" : ago === 1 ? "Expired yesterday" : "Expired " + ago + " days ago" };
    }
    if (now < start) {
      const until = Math.floor((start - now) / day);
      return { kind: "early", text: until === 0 ? "Starts today" : until === 1 ? "Starts tomorrow" : "Starts in " + span(until) };
    }
    const left = Math.ceil((end - now) / day);
    return { kind: left <= 30 ? "soon" : "good", text: left === 1 ? "1 day left" : span(left) + " left" };
  }

  function pill(notBefore, notAfter, now) {
    const state = lifetime(notBefore, notAfter, now === undefined ? Date.now() : now);
    return el("span", "pill pill-" + state.kind, state.text);
  }

  // Whether a certificate works at this moment: begun and not yet ended.
  function current(notBefore, notAfter, now) {
    const kind = lifetime(notBefore, notAfter, now).kind;
    return kind === "good" || kind === "soon";
  }

  // The lifetime bar: start, end, and where today falls.
  function lifetimeBar(notBefore, notAfter, now) {
    const start = Date.parse(notBefore), end = Date.parse(notAfter);
    const wrap = el("div", "lifetime");
    if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start) return wrap;
    const at = now === undefined ? Date.now() : now;
    const share = Math.max(0, Math.min(1, (at - start) / (end - start)));
    const bar = el("div", "lifetime-bar");
    const fill = el("div", "lifetime-fill " + lifetime(notBefore, notAfter, at).kind);
    fill.style.width = (share * 100).toFixed(1) + "%";
    const today = el("div", "lifetime-today");
    today.style.left = "calc(" + (share * 100).toFixed(1) + "% - 1px)";
    bar.appendChild(fill);
    bar.appendChild(today);
    const dates = el("div", "lifetime-dates");
    dates.appendChild(el("span", "", formatDate(notBefore)));
    dates.appendChild(el("span", "", formatDate(notAfter)));
    wrap.appendChild(bar);
    wrap.appendChild(dates);
    return wrap;
  }

  function formatDate(value) {
    const when = new Date(value);
    if (!Number.isFinite(when.getTime())) return "";
    return when.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
  }

  // The attributes of a distinguished name as Go prints it ("CN=a,O=b\,c"),
  // in order. A comma, plus or equals sign after a backslash belongs to the
  // value, so no value can pass part of itself off as another attribute.
  function attributes(dn) {
    const text = String(dn || "");
    const found = [];
    let part = "", type = null;
    const finish = () => {
      if (type !== null) found.push([type, part]);
      type = null;
      part = "";
    };
    for (let at = 0; at < text.length; at++) {
      const c = text[at];
      if (c === "\\" && at + 1 < text.length) part += text[++at];
      else if (c === "=" && type === null) { type = part; part = ""; }
      else if (c === "," || c === "+") finish();
      else part += c;
    }
    finish();
    return found;
  }

  // The first value of one attribute that is not empty, or "".
  function attribute(dn, type) {
    const hit = attributes(dn).find(([name, value]) => name === type && value);
    return hit ? hit[1] : "";
  }

  // The common name of a distinguished name, or the whole name when there
  // is none.
  function commonName(dn) {
    return attribute(dn, "CN") || String(dn || "");
  }

  // The organization of a distinguished name ("O=Let's Encrypt"), or "".
  function organization(dn) {
    return attribute(dn, "O");
  }

  // Who issued a certificate, as a person knows them: the organization, else
  // the issuing certificate's own name.
  function issuerName(dn) {
    return organization(dn) || commonName(dn);
  }

  // RFC 3492: one xn-- label back to the letters it stands for, or null.
  function punycode(input) {
    const base = 36, tMin = 1, tMax = 26;
    const digit = (c) => (c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : base);
    const output = [];
    let n = 128, i = 0, bias = 72, first = true;
    const basic = Math.max(input.lastIndexOf("-"), 0);
    for (let j = 0; j < basic; j++) {
      if (input.charCodeAt(j) >= 128) return null;
      output.push(input.charCodeAt(j));
    }
    for (let index = basic > 0 ? basic + 1 : 0; index < input.length;) {
      const old = i;
      for (let w = 1, k = base; ; k += base) {
        if (index >= input.length) return null;
        const d = digit(input.charCodeAt(index++));
        if (d >= base) return null;
        i += d * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (d < t) break;
        w *= base - t;
        if (i > 0x10ffff * 64 || w > 0x10ffff * 64) return null;
      }
      const length = output.length + 1;
      let delta = first ? Math.floor((i - old) / 700) : (i - old) >> 1;
      first = false;
      delta += Math.floor(delta / length);
      let k = 0;
      for (; delta > ((base - tMin) * tMax) >> 1; k += base) delta = Math.floor(delta / (base - tMin));
      bias = k + Math.floor(((base - tMin + 1) * delta) / (delta + 38));
      n += Math.floor(i / length);
      i %= length;
      if (n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff) || output.length >= 63) return null;
      output.splice(i++, 0, n);
    }
    return String.fromCodePoint(...output);
  }

  // A DNS name as people write it: xn-- labels shown in their own letters,
  // unless they decode to something invisible or direction-changing.
  function unicodeName(name) {
    return String(name || "").split(".").map((label) => {
      if (!/^xn--/i.test(label)) return label;
      const decoded = punycode(label.slice(4).toLowerCase());
      return decoded && /[^ -~]/.test(decoded) && !/[\u0000-\u0020\u007f-\u00a0\u00ad\u115f\u1160\u180e\u200b-\u200f\u2028-\u202f\u205f-\u206f\u3000\ufeff]/.test(decoded) ? decoded : label;
    }).join(".");
  }

  function shortFingerprint(fingerprint) {
    const parts = String(fingerprint || "").split(":");
    return parts.length > 8 ? parts.slice(0, 4).join(":") + ":…:" + parts.slice(-2).join(":") : String(fingerprint || "");
  }

  // One browser download; the object URL lives 30 seconds, long enough for
  // every browser to start saving.
  function download(bytes, filename, type) {
    const url = URL.createObjectURL(new Blob([bytes], { type: type || "application/octet-stream" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.rel = "noopener";
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 30000);
  }

  // A file name a person recognises: the certificate's own name, made safe.
  function friendlyName(name, fallback) {
    const base = String(name || "").replace(/^\*\./, "wildcard.").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^[-.]+|[-.]+$/g, "").slice(0, 80).replace(/[-.]+$/, "");
    return base || fallback;
  }

  // The engine comes over the network, once the page needs it (ADR 0129). On a
  // slow line that takes seconds: waiting() is called to say so, unless the
  // engine is there almost at once.
  async function engine(waiting) {
    const timer = setTimeout(waiting, 300);
    try {
      return await globalThis.rootwellEngine();
    } finally {
      clearTimeout(timer);
    }
  }
  const gettingReady = "Getting ready to read files. On a slow connection this takes a few seconds…";
  const notReady = "This page could not get ready. Check your connection, and that you are still signed in, then try again. If that does not help, reload this page.";

  // Somebody who opens a file field, or drags a file in, needs the engine in
  // a moment: it comes while they choose. If it does not, engine() asks again.
  function engineSoon() {
    globalThis.rootwellEngine().catch(() => {});
  }

  // A drop zone: click or drop, then onFiles(files).
  function dropZone(zone, input, onFiles) {
    input.addEventListener("click", engineSoon);
    zone.addEventListener("dragenter", engineSoon);
    input.addEventListener("change", function () { if (input.files && input.files.length) onFiles(Array.from(input.files)); input.value = ""; });
    zone.addEventListener("dragover", function (event) { event.preventDefault(); zone.classList.add("is-over"); });
    zone.addEventListener("dragleave", function () { zone.classList.remove("is-over"); });
    zone.addEventListener("drop", function (event) {
      event.preventDefault();
      zone.classList.remove("is-over");
      const files = event.dataTransfer && event.dataTransfer.files;
      if (files && files.length) onFiles(Array.from(files));
    });
  }

  // The chain from the first non-CA certificate up through its issuers, as far
  // as the given certificates go: indexes into certificates, leaf first.
  function chainOrder(certificates, analysis) {
    const leaf = Math.max(0, certificates.findIndex((c) => !c.is_ca));
    const order = [leaf];
    const seen = new Set(order);
    let at = leaf;
    while (analysis.certificates[at] && analysis.certificates[at].parents.length) {
      const next = analysis.certificates[at].parents[0];
      if (seen.has(next)) break;
      order.push(next);
      seen.add(next);
      at = next;
    }
    return order;
  }

  function concat(parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.byteLength, 0));
    let at = 0;
    for (const part of parts) { out.set(part, at); at += part.byteLength; }
    return out;
  }

  // A password a person never has to think up: 24 letters and digits without
  // look-alikes (about 140 bits), drawn without bias.
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  function strongPassword() {
    const limit = 256 - (256 % alphabet.length);
    const pick = new Uint8Array(64);
    let out = "";
    while (out.length < 24) {
      crypto.getRandomValues(pick);
      for (const byte of pick) if (byte < limit && out.length < 24) out += alphabet[byte % alphabet.length];
    }
    return out;
  }
  // What the engine accepts for a new key or PFX password.
  function isStrongPassword(value) {
    return typeof value === "string" && value.length >= 20 && value.length <= 128 && /^[!-~]+$/.test(value);
  }

  // The password a made file is locked with. Generate shows one in clear, to
  // copy and keep. A typed one stays hidden and is typed twice: a slip nobody
  // can see would lock the file for good. changed() runs on every change, so
  // a page can drop a message that spoke of the password before.
  function newPassword({ field, again, againField, generate, copy, note, changed }) {
    let made = false;
    const twice = () => {
      againField.hidden = made || field.value === "";
      if (againField.hidden) again.value = "";
    };
    generate.addEventListener("click", () => {
      field.value = strongPassword();
      field.type = "text";
      made = true;
      twice();
      // Once made, the one button copies it; typing brings Generate back.
      const canCopy = !!(navigator.clipboard && navigator.clipboard.writeText);
      copy.hidden = !canCopy;
      generate.hidden = canCopy;
      note.hidden = false;
      changed();
    });
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(field.value);
        copy.textContent = "Copied";
        setTimeout(() => { copy.textContent = "Copy"; }, 2000);
      } catch {
        copy.hidden = true;
        generate.hidden = false;
      }
    });
    field.addEventListener("input", () => {
      // A changed password is the person's own, even one that began as made.
      made = false;
      field.type = "password";
      note.hidden = true;
      copy.hidden = true;
      generate.hidden = false;
      twice();
      changed();
    });
    again.addEventListener("input", changed);
    return {
      reset() {
        made = false;
        field.value = "";
        again.value = "";
        field.type = "password";
        againField.hidden = true;
        note.hidden = true;
        copy.hidden = true;
        generate.hidden = false;
      },
      // Why this password cannot lock the file, or "" when it can.
      problem(required) {
        const value = field.value;
        if (!value) return required ? "Use 20 to 128 letters, digits or symbols, or press Generate." : "";
        if (!isStrongPassword(value)) return "Use 20 to 128 letters, digits or symbols, " + (required ? "or press Generate." : "press Generate, or leave it empty.");
        if (!made && again.value !== value) return again.value ? "The two passwords differ. Type the same one twice." : "Type the password again.";
        return "";
      },
    };
  }

  // A plain ZIP (stored, not compressed) of a few small files, so one
  // download carries a certificate, its chain and its key together.
  const crcTable = new Uint32Array(256).map((_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  function crc32(bytes) {
    let c = 0xffffffff;
    for (const byte of bytes) c = crcTable[(c ^ byte) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  }
  function zip(files, when) {
    const at = when || new Date();
    const time = (at.getHours() << 11) | (at.getMinutes() << 5) | (at.getSeconds() >> 1);
    const date = ((Math.max(1980, at.getFullYear()) - 1980) << 9) | ((at.getMonth() + 1) << 5) | at.getDate();
    const encoder = new TextEncoder();
    const locals = [], centrals = [];
    let offset = 0;
    for (const file of files) {
      const name = encoder.encode(file.name);
      const crc = crc32(file.bytes);
      const size = file.bytes.byteLength;
      const local = new DataView(new ArrayBuffer(30));
      local.setUint32(0, 0x04034b50, true); local.setUint16(4, 20, true); local.setUint16(6, 0x0800, true);
      local.setUint16(10, time, true); local.setUint16(12, date, true); local.setUint32(14, crc, true);
      local.setUint32(18, size, true); local.setUint32(22, size, true); local.setUint16(26, name.byteLength, true);
      const central = new DataView(new ArrayBuffer(46));
      central.setUint32(0, 0x02014b50, true); central.setUint16(4, 20, true); central.setUint16(6, 20, true); central.setUint16(8, 0x0800, true);
      central.setUint16(12, time, true); central.setUint16(14, date, true); central.setUint32(16, crc, true);
      central.setUint32(20, size, true); central.setUint32(24, size, true); central.setUint16(28, name.byteLength, true);
      central.setUint32(42, offset, true);
      locals.push(new Uint8Array(local.buffer), name, file.bytes);
      centrals.push(new Uint8Array(central.buffer), name);
      offset += 30 + name.byteLength + size;
    }
    const directory = concat(centrals);
    const end = new DataView(new ArrayBuffer(22));
    end.setUint32(0, 0x06054b50, true); end.setUint16(8, files.length, true); end.setUint16(10, files.length, true);
    end.setUint32(12, directory.byteLength, true); end.setUint32(16, offset, true);
    return concat([...locals, directory, new Uint8Array(end.buffer)]);
  }

  // A private key refused for its size: another password would not help.
  const keyTooLarge = "An RSA key can be up to 8,192 bits, the most Rootwell reads.";

  // Why the engine did not say which certificate signed which.
  function chainProblem(code) {
    return code === "too-much-checking" ? "These certificates take too long to check together. Choose fewer of them at a time."
      : "These certificates do not belong together. Choose them one at a time.";
  }

  // What is wrong with one chosen file, in words that name the file. The
  // codes come from the engine's readFile.
  function fileProblem(name, code) {
    switch (code) {
      case "empty-input": return name + " is empty.";
      case "input-too-large": return name + " is too large.";
      case "certificate-request": return name + " is a certificate request, not a certificate. Send it to your certificate provider.";
      case "damaged-certificate": return name + " holds a damaged certificate.";
      case "key-too-large": return name + " holds a certificate whose RSA key is larger than 8,192 bits, the most Rootwell reads.";
      case "certificate-value-limit": return name + " holds a certificate that lists more than 4,096 names and other entries, the most Rootwell reads.";
      case "private-key-too-large": return name + " holds a private key that is too large. " + keyTooLarge;
      case "several-keys": return name + " holds more than one private key. Keep one key per file.";
      case "certificate-count-limit": return name + " holds more than 64 certificates.";
      case "p7b-unsupported": return name + " is a P7B file that holds more than certificates. Rootwell reads P7B files that hold certificates only.";
      case "key-parameters": return name + " has EC parameters that do not belong to its key.";
      case "unknown-block": return name + " holds something other than certificates and a private key, such as a public key or a revocation list.";
      default: return name + " is not a certificate, key or PFX file Rootwell can read.";
    }
  }

  // Why a PFX did not open. A wrong password is never blamed for a format
  // Rootwell does not read. empty: no password was typed.
  function pfxProblem(code, empty) {
    switch (code) {
      case "pfx-wrong-password": return empty ? "This PFX has a password. Enter it." : "That password does not open this PFX.";
      case "pfx-unsupported": return "This PFX uses a protection Rootwell cannot read. Export it again with AES-256 or TripleDES.";
      case "pfx-no-integrity": return "This PFX has no integrity check, so Rootwell cannot tell whether it was changed. Export it again with a password.";
      case "pfx-contents": return "This PFX opened, but it does not hold one private key with its certificate.";
      case "pfx-not-pfx": return "This file is not a PFX Rootwell can read.";
      case "pfx-key-too-large": return "The private key in this PFX is too large. " + keyTooLarge;
      case "pfx-too-much-checking": return "The certificates in this PFX take too long to check together.";
      case "pfx-certificate-value-limit": return "A certificate in this PFX lists more names than Rootwell reads.";
      case "pfx-certificate-key-too-large": return "This PFX holds a certificate whose RSA key is larger than 8,192 bits, the most Rootwell reads.";
      default: return "This PFX could not be opened. Try again.";
    }
  }

  // ── A field for names ──────────────────────────────────────────────────

  const isAddress = (value) => /^\d{1,3}(\.\d{1,3}){3}$/.test(value) || (value.includes(":") && /^[0-9a-f:.]+$/.test(value));

  // A name as the engine wants it: lower case, no scheme, path or port, and
  // international names in their xn-- form. Null when it cannot be one.
  function cleanName(raw) {
    let value = raw.trim().toLowerCase().replace(/^[a-z]+:\/\//, "").replace(/[/?#].*$/, "").replace(/\.$/, "");
    if (!value) return null;
    if (isAddress(value)) return value;
    value = value.replace(/:\d+$/, "");
    const wildcard = value.startsWith("*.");
    let host = wildcard ? value.slice(2) : value;
    if (/[^\x00-\x7f]/.test(host)) {
      try { host = new URL("http://" + host).hostname; } catch { return null; }
    }
    const labels = host.split(".");
    if (host.length > 253 - (wildcard ? 2 : 0) || labels.some((l) => !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return null;
    return (wildcard ? "*." : "") + host;
  }

  // Names typed or pasted into input become chips in box. unfit says why one
  // more is not taken, or "", and say tells the person, or clears what it told.
  function nameField(box, input, unfit, say) {
    let list = [];
    let noted = false;

    function note(text) {
      if (text || noted) say(text);
      noted = Boolean(text);
    }

    function add(text) {
      const refused = [];
      let problem = "";
      for (const raw of String(text).split(/[\s,;]+/)) {
        if (!raw) continue;
        const value = cleanName(raw);
        if (!value) { refused.push(raw); continue; }
        if (list.includes(value)) continue;
        problem = unfit(value, list);
        if (problem) break;
        list.push(value);
      }
      draw();
      note(refused.length ? refused.join(", ") + (refused.length === 1 ? " is not a name a certificate can hold." : " are not names a certificate can hold.") : problem);
    }

    function draw() {
      const chips = list.map((value) => {
        const chip = el("span", "chip", value);
        const remove = el("button");
        remove.type = "button";
        remove.setAttribute("aria-label", "Remove " + value);
        remove.appendChild(icon("x"));
        remove.addEventListener("click", () => { list = list.filter((v) => v !== value); draw(); input.focus(); });
        chip.appendChild(remove);
        return chip;
      });
      box.replaceChildren(...chips, input);
      input.placeholder = list.length ? "" : "Type a name, press Enter";
    }

    // What is still typed counts too.
    function take() {
      if (!input.value.trim()) return;
      add(input.value);
      input.value = "";
    }

    input.addEventListener("keydown", (event) => {
      if ((event.key === "Enter" || event.key === "," || event.key === " ") && input.value.trim()) {
        event.preventDefault();
        take();
      } else if (event.key === "Backspace" && !input.value && list.length) {
        list = list.slice(0, -1);
        draw();
      }
    });
    // Pasted lists split into names at once.
    input.addEventListener("input", () => { if (/[\s,;]/.test(input.value.trim())) take(); });
    input.addEventListener("blur", take);
    draw();
    return { names: () => [...list], set(values) { list = [...values]; draw(); }, take };
  }

  Object.defineProperty(globalThis, "rootwellUI", {
    value: Object.freeze({ icon, el, lifetime, pill, current, lifetimeBar, formatDate, commonName, organization, issuerName, unicodeName, shortFingerprint, download, friendlyName, dropZone,
      engine, engineSoon, gettingReady, notReady, isAddress, nameField,
      chainOrder, concat, strongPassword, isStrongPassword, newPassword, zip, fileProblem, pfxProblem, chainProblem, keyTooLarge }),
    writable: false, configurable: false, enumerable: false,
  });
})();
