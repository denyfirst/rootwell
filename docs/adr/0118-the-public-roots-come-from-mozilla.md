# ADR 0118: The public roots come from Mozilla

## Status

Accepted on 24 December 2026. It replaces the source of the public roots in
[ADR 0094](0094-releases-the-porch-way.md) and
[ADR 0050](0050-acme-staging-directory-transport.md).

## Context

The public roots decide which servers Rootwell believes: a website it checks or
watches, a mail server, Telegram and a certificate authority. Both images took
them from Debian's `ca-certificates`, as the pinned Go image carries it, and CI
kept the repository's copy equal to it.

The first weekly look (ADR 0117) found that list old. Of its 148 roots Mozilla
trusts 46 no more for websites, and 10 that it trusts were missing. Debian takes
its list from Mozilla too, but a stable release of it moves the list rarely.

## Decision

1. **`deploy/ca-certificates.crt` is Mozilla's own list, byte for byte.** It is
   the report of the roots trusted for websites that Mozilla publishes through the
   CCADB, the database root programs share. Nothing is added, left out or
   reordered, so anyone can fetch it and compare.
2. **Both images carry that file.** The Dockerfile copies it from the repository,
   as `scripts/build.sh` does for a release. Nothing is taken from the build image,
   so moving the Go image no longer moves what Rootwell trusts.
3. **It moves in a pull request.** Rootwell never fetches roots while it runs or
   while it is built. The weekly look says when the list is behind;
   `docs/ENGINEERING.md` says how to move it.
4. **Its licence stands beside the others.** The data is under the Community Data
   License Agreement, Permissive, 2.0, whose text has to be available with it:
   `docs/third-party/ccadb-LICENSE.txt`.

## What changed on the day

- **112 roots in place of 148.** Among those that left are all four of Entrust,
  DigiCert's three from 2006, Go Daddy Class 2, Starfield Class 2 and GlobalSign's
  R1. A server whose chain ends only in one of them is told as not trusted now, as
  in Firefox.
- **The list was compared with NSS,** the library Firefox takes its roots from. 111
  of the 112 are trusted for websites there too, with the same fingerprints. NetLock
  Arany is not in its newest source any more, and will leave this list as well.
- **71 real servers were asked with both lists,** Telegram, Let's Encrypt and 29
  mail servers among them. 70 are trusted by both. The other is DigiCert's
  demonstration page for its Trusted Root G4, with a certificate Firefox does not
  trust either.

## What it does not do

- **Mozilla's limits on single roots are not applied.** A list of certificates
  cannot carry them, and other programs that read one do not know them either.
  Mozilla does not trust new certificates of three of these roots, Izenpe.com since
  15 April 2026, Firmaprofesional since 6 August and emSign Root CA G1 since
  16 November, and trusts TUBITAK for `.tr` names only. Rootwell trusts all four
  without those limits. The websites of the first three already use certificates of
  other authorities. When Mozilla drops a root, the weekly look says so.
- **It can be ahead of Firefox.** The report leaves out DigiCert Trusted Root G4,
  which Firefox still trusts for certificates issued up to 14 September 2026.
  Rootwell calls such a certificate not trusted some months early. That is the safe
  side to be wrong on.

## Rejected alternatives

- **A newer Debian or Go image.** Debian would still decide when the list moves, and
  the pinned Go image would decide when Rootwell gets it.
- **Mozilla's `certdata.txt`,** the file Firefox is built from. It holds the limits,
  but needs a converter, and its result could be compared with nothing published by
  Mozilla itself.
- **curl's conversion of it.** Well known, but one more party to trust.
- **Go's `x509roots` module.** It would put the roots inside `rootwelld` in place of
  a file anyone can read in the image, and another dependency with them.
- **Leaving out the four limited roots.** Certificates they issued before their dates
  are still good, and Rootwell would say they are not.

## Verified by

- `internal/ociimage`: every root is one Go can read, an authority that names itself
  as its issuer, and there once; the file holds nothing beside them; the Dockerfile
  and `scripts/build.sh` name this one file. Twenty-one bent lists, Dockerfiles and
  build scripts fail it.
- `scripts/test-container-volume.sh`: the file inside the built image is this one,
  byte for byte, and the trust drill of ADR 0050 runs on it.
- `scripts/test-container-config.mjs` and `scripts/test-build-context.sh`: this file
  is the only one of `deploy/` that reaches the Docker build.
- `scripts/check-pins.mjs`, once a week and before a release: the list is Mozilla's
  of that day.
