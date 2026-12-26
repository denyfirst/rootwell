# ADR 0121: Two website faults have names of their own

## Status

Accepted on 24 December 2026. It closes RW-19 from the
[review of 22 November](../AUDIT-2026-11-22.md), and amends the connections of
[ADR 0090](0090-website-check-internal-servers.md).
[ADR 0124](0124-what-the-read-before-the-release-found.md) changes what is said of a server
that takes RSA key exchange, and adds to what has a name.

## Context

Website check gave two faults of a server the sentence for another one. "It may
accept only TLS 1.0 or 1.1" was also said of a server that

- sends more certificates than Rootwell reads: ten, and 128 KiB together. A
  certificate file that holds a whole list of authorities does that;
- agrees on keys by RSA alone. A connection made that way has no secret of its
  own: whoever records it and gets the server's key later can read it. TLS 1.3 has
  no such exchange, and since July 2026 [RFC 10015](https://www.rfc-editor.org/rfc/rfc10015)
  says for TLS 1.2 that clients must not offer it and servers must not select it.
  Go, in which Rootwell is written, does not offer it.

Both send a person to the wrong place: the TLS version of such a server is fine.

## Decision

1. **Too many certificates is said as such**, with the two limits, what a website
   needs, and where to look. None of them is shown, as before.
2. **RSA key exchange is asked about, and never used.** A server that refuses a
   current greeting does not say why. So where it answers that it shares no
   encryption with Rootwell (the alerts 40 and 71), or hangs up on both greetings
   Rootwell has, Rootwell connects once more and offers four ciphers with RSA key
   exchange and nothing else. If the server takes one, Rootwell hangs up at that
   answer. No key is exchanged, no certificate is shown, and the server is named.
3. **The rest is as it was.** A check still makes three connections at most, and
   the question is asked only while one is left. It goes to the address that
   answered, under the same checks of address, session and time. Silence, another
   alert or an old TLS version asks nothing.
4. **A watched website that fails its check is called that.** The page said "No
   answer" of every website whose check gave no certificate, also of one that had
   answered and refused. It says "Check failed" now, and Certificates says that the
   website could not be checked. The sentence beside it has the reason.

## What was not chosen

- **One sentence with every guess in it**, without a connection more. A server also
  refuses with alert 40 when it has no website of that name. The person would then
  read about TLS versions and key exchange where neither is the matter.
- **Finishing the connection and showing the certificates.** That is using what the
  standard forbids, and it would make a server look half well that newer programs
  cannot reach.
- **Reading more certificates.** The limits bound what a server can make Rootwell
  do, and no website needs more.

## What it does not name

A server that agrees on keys only by Diffie-Hellman over a finite field (DHE)
still gets the sentence for an old TLS version, and so does one that takes only
RC4 or 3DES. Go has no DHE ciphers to ask with, and the others are too rare to
offer them. The same holds for a server that takes RSA key exchange with nothing
but AES-256-CBC-SHA256, which Go does not have either.

A server that takes RSA key exchange may take something better too, which Go does
not offer: DHE, ECDHE with CBC-SHA256 or CBC-SHA384, or a curve that no browser
uses. It gets the sentence about RSA key exchange, since that is what Rootwell saw.

## Verified by

- `internal/websiteprobe/faults_test.go`: each of the four ciphers, both alerts, a
  server that hangs up instead, servers that refuse for other reasons, the limit of
  three connections, and a session that ends during the question.
  `TestRSAKeyExchangeIsAskedAboutAndNeverUsed` reads what the server got: a greeting
  that offers nothing else, then the end, and no key.
  `TestMoreCertificatesThanRootwellReadsAreNamed` sends ten, eleven and a hundred
  certificates, and fewer that are too large together, over TLS 1.2 and 1.3.
- `scripts/test-watched.mjs` and `scripts/test-certificates.mjs`, for the words on
  the pages.
- Bent on purpose in 40 ways, 37 in the server and three on the pages, each was
  noticed by one of these.
- A trial on 24 December with OpenSSL's own server and Microsoft Edge. Before the
  change, a server with RSA key exchange only, one with eleven certificates and one
  with all of Ubuntu's 112 public authorities got the sentence for an old TLS
  version. With it, each has its own. A server that speaks only TLS 1.1 keeps that
  sentence, and one with ten certificates is read as before.
