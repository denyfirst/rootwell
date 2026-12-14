# ADR 0097: Website check names the certificate you keep; Inspect shows the public key

## Status

Accepted on 14 December 2026. It builds on the Website check of
[ADR 0084](0084-website-chain-diagnostics.md) and does not bring back the
uploaded-file comparison of
[ADR 0085](0085-local-expected-certificate-comparison.md) or the saved
handoff of [ADR 0086](0086-saved-certificate-website-navigation.md), both
retired on 22 November 2026.

## Context

In the maintainer's second test as a real user, three questions came up:

- What does Website check do, and does it look for the certificate kept in
  Rootwell? It did not: it explained the chain a site sends, but never said
  whether that was the certificate the person keeps, an older one they had
  replaced, or another one altogether.
- Should Inspect show the public key? It named the key's algorithm only, so
  there was nothing to pin, nothing to compare with a request, and no way to
  see that a renewal kept the same key.
- Inspect, Convert and Request each take a private key, which felt like
  Rootwell asking for keys everywhere. Only Certificates keeps one; the other
  pages use a key in the browser and forget it, but they did not say so.

## Decision

- After a check, the Website check page reads the kept certificates with the
  same signed-in `GET /api/inventory` the Certificates page makes, and
  compares the website certificate the site sent with them by its whole
  SHA-256 fingerprint. It then says one of:
  - "This is the certificate you keep in Rootwell", with a link to it;
  - that the site still sends a certificate the person has replaced, with a
    link to the newer one;
  - that the site sends another certificate than the one kept for this name,
    and which of the two ends later;
  - that nothing is kept for this name.
- A name alone never makes a match. It only finds the kept, not replaced
  certificate the site should be sending: one that lists the name, a
  wildcard one label above it, or the address itself. When several cover the
  name, the one that ends last is named.
- If the list cannot be read, the check result stands without that line. A
  list that arrives after a newer check started is dropped.
- The check API, its consent and its network bounds are unchanged; nothing
  about the check is saved, and the list is only read.
- Inspect shows a Public key card: the pin, the base64 SHA-256 of the
  certificate's SubjectPublicKeyInfo (the form `curl --pinnedpubkey
  sha256//` takes), a Copy pin button and the public key alone as a PEM file.
  The Inspect JSON (`rootwell.inspect.x509.v1`) gains `public_key.pin_sha256`
  and `public_key.pem`, an additive change the schema allows; `rootwell
  inspect` prints `public-key-sha256`.
- Inspect's key check, Convert and Request say where a key stays: in this
  browser, forgotten when the page is left, while Rootwell keeps keys only in
  Certificates, sealed. Request's "My own key" choice says the key is used
  there, not kept.

## Consequences

- A person who checks a site learns whether it serves the certificate they
  keep, and is told what to put on the server when it does not.
- The pin of a certificate can be copied for pinning, and compared across a
  renewal that keeps the key.
- The Website check page reads one more signed-in list. It is the list the
  Certificates page already shows to the same person.

Evidence: `TestPublicKeyPinAndPEM`, `TestInspectJSONCommand`, and the
Inspect, Website check, Convert and Request page tests. Each of these
sabotages failed its intended test:

- the pin taken over the whole certificate, in hex, or the PEM typed as a
  certificate;
- the pin left out of the report, of `rootwell inspect`, or of the browser
  engine;
- the Public key card not shown, Copy pin copying the PEM, or the file
  holding the pin;
- a kept certificate matched by name alone, or fingerprints compared without
  making their forms alike;
- a replaced certificate offered for the name, a wildcard covering any depth,
  an address not matched, or the earliest kept certificate named;
- the replaced line linking to the old certificate, or "ends later" reversed;
- an unreadable list shown as "nothing kept", or a late list landing under a
  newer check;
- the key wording on Inspect, Convert or Request left out.
