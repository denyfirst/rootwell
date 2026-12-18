# ADR 0107: Five modules move to their latest versions

## Status

Accepted on 18 December 2026, for the third point of finding E-F11 of the
independent review of 16 December: `golang.org/x/crypto` and
`go.etcd.io/bbolt` were behind. It updates modules that
[ADR 0019](0019-offline-linux-operator-ceremony.md),
[ADR 0030](0030-pkcs12-dependency-and-profile.md) and
[ADR 0088](0088-keybash-foundation.md) adopted. No module is added or
removed.

## Context

- [`ENGINEERING.md`](../ENGINEERING.md) asks for a written review of every
  third-party dependency. An update changes the code Rootwell builds, so it
  gets the same review: what changed, the licence, the modules it brings in
  and what it parses.
- govulncheck found no known vulnerability in the versions in use. The
  updates are maintenance: a first release should not ship modules that are
  already behind.
- No update is automatic (ADR 0030). Each one is read and decided.

## Decision

| Module | Was | Now | Adopted by |
|---|---|---|---|
| `golang.org/x/crypto` | v0.59.0 | v0.62.0 | ADR 0030 |
| `golang.org/x/sys` | v0.50.0 | v0.51.0 | ADR 0019 |
| `golang.org/x/term` | v0.48.0 | v0.49.0 | ADR 0019 |
| `go.etcd.io/bbolt` | v1.5.0 | v1.5.1 | ADR 0088 |
| `software.sslmate.com/src/go-pkcs12` | v0.7.4 | v0.8.0 | ADR 0030 |

`github.com/youmark/pkcs8` (ADR 0033) has no newer version. Go stays at
1.27.5, its latest release.

What changed in the code Rootwell builds, read from the sources of both
versions of each module:

- **x/crypto:** nothing in the packages Rootwell builds. Those are `acme`,
  `argon2`, `blake2b`, `pbkdf2` and `scrypt`, and `cryptobyte`, which
  go-pkcs12 now uses. The changes are in `ssh` and `nacl/box`, which
  Rootwell does not import.
- **x/sys:**
  - a new CPU feature flag;
  - on Linux, new constants, the length of Unix socket addresses, and a
    `faccessat2` rule for Android only.

  Rootwell reaches x/sys only through x/term and bbolt, for terminal
  checks, file locks and syncs to disk.
- **x/term:** only its x/sys requirement.
- **bbolt:**
  - deleting a bucket now also deletes every bucket nested in it; before,
    some could be skipped;
  - its consistency check also finds an overflow page that is both in use
    and free;
  - its log lines print errors with `%v`.

  Rootwell never deletes a bucket, so the first change does not reach it.
- **go-pkcs12:** an ML-DSA key bag in the "both" form of RFC 9881 is now
  rewritten to the seed-only form before Go parses it. That form holds the
  seed and the expanded key, and OpenSSL writes it by default.
  - The rewrite reads with `cryptobyte`.
  - It needs one of the three ML-DSA OIDs and a 32-byte seed.
  - It returns nothing for every other key, so RSA and ECDSA key bags reach
    Go exactly as before.
  - It does not check that the expanded key matches the seed. The seed alone
    makes the key, and the key's own public key is what Rootwell compares
    with a certificate.

  Its own `go.mod` now asks for Go 1.26, below Rootwell's 1.27.5.

Rootwell opens RSA and ECDSA keys from a PFX only:
- Go 1.27 already read seed-only ML-DSA keys;
- with this version, OpenSSL's default form reads too;
- both stop at Rootwell's key-type check, as contents, before any
  certificate is matched.

The licences are unchanged:
- BSD-3-Clause for the Go modules and for go-pkcs12;
- MIT for bbolt.

No new module enters the build: `go.sum` changes only the lines of the five
modules. x/crypto v0.62.0 names x/net in its own `go.mod`, but Rootwell
builds no x/net package and x/net is not in `go.sum`. Every checksum comes
from the Go checksum database, and `go mod verify` passes.

## Consequences

- A PFX that OpenSSL writes around an ML-DSA key is refused as contents, as
  a seed-only one already was. Opening ML-DSA keys would be a decision of its
  own, with its own tests.
- The browser engine is rebuilt with go-pkcs12 v0.8.0. Its pages and workers
  offer the same functions as before.
- The decision records that adopted these modules point here for their
  current versions.

## Rejected alternatives

- **Keep go-pkcs12 v0.7.4.** Its only change in v0.8.0 is the ML-DSA
  rewrite, and Rootwell refuses ML-DSA keys either way. But staying behind
  means a later security fix lands on top of a skipped version, with more to
  read at the worst time.
- **Update only x/crypto and bbolt,** the two the review named. The other
  three were behind as well, and one review of all five costs less than two.

## Verified by

- `TestInspectRefusesMLDSAKeyInEitherForm` checks a PFX with an ML-DSA-65
  key:
  - the key is tried in its seed-only form and in the form OpenSSL writes;
  - each form is tried in OpenSSL's layout, and with a Windows machine-key
    attribute that sends the file to the chain reader;
  - the pinned decoder returns that key and its leaf;
  - Inspect and Open refuse it as contents and lend nothing.

  Three changes each make it fail:
  - with go-pkcs12 v0.7.4, the form OpenSSL writes does not read;
  - accepting ML-DSA in the chain reader;
  - sending every refusal of the bag lister to the chain reader.
- `pfxfixture.RawKeyBag` puts PKCS#8 bytes that Go does not write into a
  fixture.
- Every Go test, on Windows and in the Linux race run.
- Every page test on the engine rebuilt with these versions.
- govulncheck for Linux and for WebAssembly.
