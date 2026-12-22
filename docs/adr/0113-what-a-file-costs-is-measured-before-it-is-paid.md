# ADR 0113: What a file costs is measured before it is paid

## Status

Accepted on 20 December 2026, for findings RD-B1 to RD-B6 of the re-review of
18 December. It completes [ADR 0098](0098-one-limit-for-rsa-keys.md), and
changes how [ADR 0035](0035-browser-encrypted-key-import-and-plaintext-export.md)
opens an encrypted key.
[ADR 0115](0115-what-the-second-re-review-changed.md) amends it: a key without
all of its numbers is refused too, and the sentences on PFX files and P-521
authorities below are corrected.

## Context

ADR 0098 gave every RSA key one limit, 8,192 bits, and bounded how many
signatures a file can have checked. The re-review found ways around both, and
two more costs without a limit:

- **A private key was measured after the costly part.** An encrypted PKCS#8
  key, the key in a PFX and an old-style encrypted PEM key were first read by
  crypto/x509, which checks a key's numbers against each other. A 60 KB key of
  480,000 bits took 5.2 seconds, a 126 KB PFX 18, and the server's own check of
  an added key 3. Only a plain key was measured first, and only its modulus: an
  ordinary 2,048-bit modulus with huge factors took 3.6 seconds.
- **A hundred checks are not always cheap.** In the pages' engine one check
  takes half a millisecond with a usual RSA key and 58 with a P-521 key. Sixteen
  P-521 certificates that share one name ask for 256 checks, and Inspect stood
  still for 4 to 7 seconds on the reviewer's file.
- **A certificate could list millions of names.** A 16 MB file with six million
  empty names took 4 seconds and 588 MiB of the page's memory. The limit of
  4,096 values was checked after everything had been read.
- **Website check recommended a certificate browsers would refuse.** It told a
  person to put the certificate they keep on the server because it ends later,
  without looking at when it starts.
- **The architecture test could be walked around**, through a function that
  reads a certificate or a key for its caller, such as `tls.X509KeyPair`.

## Decision

- **Every number of an RSA private key is measured first.**
  `keymatch.CheckPKCS1Size` and `CheckPKCS8Size` read a key's numbers without
  calculating with them, and refuse any longer than 8,192 bits. What they
  cannot read is refused too. A plain key, an encrypted PKCS#8 key and an
  old-style key all pass through them before crypto/x509 sees the key.
- **An encrypted PKCS#8 key is opened with the standard library**: PBKDF2, AES
  and the padding check, for the one profile ADR 0035 accepts. The
  `youmark/pkcs8` decoder parsed the key itself, so nothing could be measured
  between. It still writes Rootwell's own output and reads that back.
- **The key in a PFX is capped by its length.** The decoder opens the key
  itself, so the preflight refuses a key bag longer than 8 KiB before a
  password is tried. The largest key Rootwell reads takes under 5 KB. A key
  over the limit that still fits is refused after it opens.
- **Signature checks have a price, not a count.** `internal/signaturecost`
  gives each check about the milliseconds it takes in the pages' engine, from
  the kind and size of the key and the length of the certificate it hashes. One
  set of certificates may ask for 2,000: about two seconds on a page and under
  half a second on the server. Past it the set is refused; nothing is answered
  from half of the checks. A file of 64 certificates signed with RSA keys of
  8,192 bits asks for less than a third.
- **A certificate is counted before it is read.** `certinspect` counts the DER
  elements a certificate or request is made of, extensions included, and stops
  past 16,384. Then at most 4,096 names, uses and extensions are accepted,
  wherever a certificate is read.
- **The refusal says what is wrong.** The pages and the server name a key that
  is too large, certificates that take too long to check, and a certificate
  that lists too much. A key that is too large is never called a wrong
  password.
- **Website check looks at both dates.** It recommends the certificate kept
  here only while browsers accept it. For one that has not started it says from
  when; for one that has ended it says to renew it.
- **The architecture test names every reader.** Each function that reads a
  certificate or a key, directly or for its caller, may be called only where
  its size is bounded.

## Consequences

- A set of certificates that all share one name and P-521 keys may be refused
  although each is valid: five fit, six do not. So may a file with one P-521
  authority and the certificates it issued, one check each: 31 of them fit, 33
  do not. An ordinary P-521 chain asks for one or two checks per certificate.
  The person is told to choose fewer at a time.
- A certificate of more than 4,096 names cannot be kept or converted, which is
  far more than any public authority puts in one.
- A private RSA key made with unusually long numbers, such as an unreduced
  private exponent beyond 8,192 bits, is refused even if its modulus is small.
- **What stays, and is accepted.** A PFX can hide a second key inside its
  encrypted certificate safe, where nothing can be measured before the decoder
  opens it ([ADR 0031](0031-bounded-pfx-public-inspection.md)). Its password
  work and its size are then not capped. A PFX is at most 1 MiB, the file's own
  password must open it, and it is opened only in a page worker that is stopped
  at its deadline, 45 or 90 seconds, or in the command line's one run, 10
  seconds; never on the server. The same holds for a certificate in that safe
  that lists too many names: 1 MiB holds about a twelfth of the review's file.
  And it holds for a key in the usual place that leaves out its CRT values: the
  decoder calculates them, which 8 KiB does not keep cheap. A factor of 16,000
  bits took 15 seconds, one that fills the bag runs into the deadline.
- ML-DSA private keys cannot be cleared from memory after use: Go gives no way
  to. They live only in one-shot workers on the pages.

## Rejected alternatives

- A count of checks per file, lower than 256: it would refuse ordinary RSA
  files to stop rare P-521 ones, or let the P-521 ones through.
- Checking signatures in a worker with a deadline: the page would stay
  responsive, but a file would fail or pass by the speed of the computer, and
  the server needs a limit anyway.
- A limit on the PFX file instead of its key bag: a real chain fills far more
  than the key does.
- Measuring the modulus only: the factors cost as much, and nothing ties their
  size to it before the key is read.

## Verified by

`TestEveryNumberOfAnRSAKeyIsMeasured`, `TestNothingUnmeasuredPasses`,
`TestMeasuringLeavesAKeyAsItWas`, `FuzzWhatCryptoX509ReadsIsMeasured`,
`TestAKeyTooLargeIsNamedAndNeverCalledAWrongPassword`,
`TestOnlyAKeyWithItsPaddingOpens`, `TestALockedKeyOfAnotherFormIsRefused`,
`TestAKeyTooLargeIsNamed`, `TestAPrivateKeyTooLargeIsNamed`,
`TestAKeyBagTooLongIsRefusedBeforeThePassword`,
`TestAKeyJustTooLargeIsNamedAfterThePassword`, `TestTheLargestKeyFitsItsBag`,
`TestACheckIsNeverCountedBelowWhatItTook`,
`TestALargeCertificateCostsItsHashing`, `TestWhatIsNotKnownIsNotCheap`,
`TestABudgetStopsAtItsLimitAndStaysStopped`, `TestALargeHonestFileFits`,
`TestProcessBoundsSignatureWork`, `TestInspectNamesTooMuchChecking`,
`TestPrepareNamesTooMuchChecking`, `TestTooMuchCheckingIsRefusedByName`,
`TestNothingIsCheckedPastTheLimit`,
`TestWhatACertificateIsMadeOfIsCountedBeforeItIsRead`,
`TestACertificateListsAsManyValuesAsTheLimit`,
`TestElementsAreCountedToTheLastOne`, `FuzzEveryListedValueWasCounted`,
`TestSplitNamesACertificateWithTooManyValues`,
`TestLinuxWhatIsTooLargeIsRefusedByName`,
`TestEveryCertificateAndKeyIsReadWhereItsSizeIsBounded`, and the page tests
`scripts/test-browser-wasm.mjs`, `scripts/test-inspect.mjs`,
`scripts/test-convert.mjs`, `scripts/test-certificates.mjs` and
`scripts/test-website-check.mjs`.

The reviewer's files, before and after the change:

| File | Before | After |
|---|---|---|
| Encrypted key, 480,000 bits, opened | 5.2 s | under 10 ms |
| The same key, the server's check when adding it | 3.0 s | 2 ms |
| PFX with a key of 1,000,000 bits | 17.9 s | 12 ms |
| Old-style key, 370,000 bits | 3.2 s | under 10 ms |
| Plain key, 2,048-bit modulus, huge factor | 3.6 s | under 10 ms |
| Sixteen P-521 certificates with one name, page engine | 4.1 to 6.9 s | 2.1 s, refused |
| Six million empty names, page engine | 4.0 to 6.6 s, 588 MiB | 1.4 s, 35 MiB |
| A key hidden in a PFX's encrypted safe, 3,000,000 rounds | 1.3 s | unchanged, accepted |

In headless Edge against a real `rootwelld` on the Linux test machine, 42
checks passed: every file above a limit was named on Inspect, Convert and
Certificates, the longest any of them held the page was about three seconds, the
server answered each within a quarter of a second, ordinary files still
opened and were saved, and Website check told a person to wait for a kept
certificate that starts next month, then recommended one in use now.
