# ADR 0095: Separate certificates are named, not offered

## Status

Accepted on 30 November 2026. It refines the selection step of
[ADR 0047](0047-certificate-material-and-key-match.md) and changes nothing it
accepts or refuses.

## Context

The maintainer's first test as a real user added an old demo file that held
two unrelated, self-signed website certificates. Add certificate asked
"Which certificate?" and offered both. Whichever one was picked, saving
refused it: ADR 0047 keeps only a certificate's own chain and its same-key
renewals in one saved record, and refuses anything unrelated. The page then
said only "Rootwell could not read these files."

The refusal is right. Offering a choice that saving then refuses is not.

## Decision

- Without a selection, `certificatepair.PrepareBundle` offers only the
  candidates that saving would accept. It checks each one with the same
  chain assembly that saving uses, on the public certificates alone; it
  does not read the key again.
- When none can be saved because the files hold certificates unrelated to
  each other, it answers `ErrSeparate`. That error wraps `ErrInvalid`, so
  every caller that does not ask for it sees the same refusal as before. The
  same applies when a key picks the certificate, and when a fingerprint is
  given.
- A CA named as an issuer of the chain that did not sign it is a name-only
  issuer. It stays a plain `ErrInvalid`: it is never called merely separate.
  A certificate whose issuer is in the files by name but did not sign it is
  also refused plainly.
- On check and on save, the API answers `400` with
  `X-Rootwell-Refusal: separate-certificates`. The Certificates page then
  says: "These files hold separate certificates. Rootwell keeps one
  certificate, with its own chain, at a time: add each one from its own
  file." No other refusal carries the header.

## Consequences

- Same-key renewals from one issuer are still offered as a choice, and every
  offered choice saves.
- What saving accepts and refuses is unchanged. The existing refusal tests
  pass as before; new tests pin the name, the name-only issuer and the
  header.

Evidence: `TestBundleSeparateCertificatesAreNamedNotOffered`,
`TestBundleSelectionMatchMismatchAndIssuerRefusals`,
`TestLinuxSeparateCertificatesAreNamed` and the Certificates page test. Each
of these sabotages failed its intended test:

- offering every choice again;
- calling a name-only issuer separate;
- dropping the refusal of unrelated certificates;
- leaving out the header;
- sending the header on every `400`.
