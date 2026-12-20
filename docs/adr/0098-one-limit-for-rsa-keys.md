# ADR 0098: One limit for RSA keys, where every certificate is read

## Status

Accepted on 17 December 2026, for two findings of the independent review of
16 December. It lowers the 16,384-bit private-key bound of
[ADR 0034](0034-browser-encrypted-private-key-conversion.md), `MATCH.md` and
`FORMAT-MATRIX.md` to 8,192 bits, the bound
[ADR 0058](0058-staging-certificate-acceptance.md) already put on the keys of
an ACME answer.

## Context

- Checking a signature against an RSA key costs about the square of the
  key's size. Rootwell refused keys that are too small, but put no ceiling on
  the public key of a certificate, and a 16 MiB file can carry a key of
  millions of bits. The review measured a 65,536-bit key at about a tenth of a
  second per check on a server, and far longer on a page, where the check
  runs in the browser; each doubling of the key costs four times as much.
  The certificate list repeated a check for every saved root each time it
  loaded, and saving a file of certificates checked the same pairs again for
  every choice it offered.
- Two readers already stopped at 8,192 bits: the ACME answer reader and
  passkeys. Go's own TLS refuses a server's RSA key larger than that, so
  Website check and the mail sender never meet one.
- A P7B file was read element by element before its count was checked: 16
  MiB of empty elements took gigabytes in the browser.

## Decision

- One limit, `limits.MaxRSAKeyBits`, 8,192 bits, for every RSA key Rootwell
  reads: a private key, and the public key of a certificate or of a request.
  A private key was measured by its modulus alone, and after it was read when
  it came encrypted; [ADR 0113](0113-what-a-file-costs-is-measured-before-it-is-paid.md)
  measures every number of it first.
- Every certificate and request is read by `certinspect.ParseDER` or
  `certinspect.ParseRequestDER`, which refuse a larger RSA key before
  anything else sees it, so no signature is checked against one. An
  architecture test refuses `x509.ParseCertificate`,
  `x509.ParseCertificates` and `x509.ParseCertificateRequest` anywhere else in
  `cmd/` and `internal/`. The other kinds of key have fixed sizes.
- The pages say why a file is refused: it "holds a certificate whose RSA key
  is larger than 8,192 bits, the most Rootwell reads". Inspect and
  `rootwell inspect` say the same.
- Saving a file of certificates checks each pair of its at most 16
  certificates once, however many choices it offers: at most 256 checks. Since
  ADR 0113 their cost is bounded too.
- A P7B is counted while it is read. Each level may hold only so many
  elements (two, one, six, one, and 64 certificates), and one more stops the
  reading.

## Consequences

- A certificate whose RSA key is larger than 8,192 bits cannot be inspected,
  converted or kept, and a private RSA key larger than that, read up to 16,384
  bits before, is refused. Such keys are rare, and Go's own TLS refuses
  them, so Rootwell could never check a website that used one.
- The work a certificate file causes is bounded: a check against the largest
  RSA key Rootwell reads takes a few milliseconds on the server, and up to 20
  on a page. A P-521 key costs a page three times that, which ADR 0113 counts.

## Rejected alternatives

- 16,384 bits, the old private-key bound: four times the cost of every check,
  for keys Go's TLS already refuses.
- A ceiling in the algorithm policy only (`certverify`): not every reader
  applies the policy, and the reviewed ACME code depends on it as it is. The
  one reader every certificate passes through is where the limit cannot be
  missed.
- A budget of checks per file instead of remembering each pair: it would
  refuse a large real file at an arbitrary count, while remembering bounds the
  cost and refuses nothing. ADR 0113 adds a budget of their cost, not their
  count, which a large real file stays well inside.

## Verified by

`TestACertificateWhoseRSAKeyIsTooLargeIsRefusedWhereEveryCertificateIsRead`,
`TestARequestWhoseRSAKeyIsTooLargeIsRefusedBeforeItsSignature`,
`TestOnlyRSAKeysHaveASizeToLimit`,
`TestEveryCertificateAndKeyIsReadWhereItsSizeIsBounded`,
`TestSplitNamesACertificateWhoseRSAKeyIsTooLarge`,
`TestProcessNamesAnRSAKeyTooLargeToRead`,
`TestInspectNamesAnRSAKeyTooLargeToRead`,
`TestEachPairOfCertificatesIsCheckedOnce`,
`TestTheBundleReaderChecksSignaturesInOnePlace`,
`TestABundleOfManyElementsIsRefusedBeforeTheyAreRead`, and the browser engine
test, `scripts/test-browser-wasm.mjs`.
