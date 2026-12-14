# ADR 0096: A certificate authority's key is refused by name

## Status

Accepted on 14 December 2026. It names a refusal that
[ADR 0047](0047-certificate-material-and-key-match.md) already makes, the
same way [ADR 0095](0095-separate-certificates-are-named-not-offered.md)
names separate certificates. It changes nothing Rootwell accepts or refuses.

## Context

In the maintainer's second test as a real user, Add certificate was given a
test authority's certificate together with its own private key. Saving
refused it, as it should: Rootwell keeps the keys of the certificates that
websites and services use, never a key that can sign a certificate for any
name. The page said only "Rootwell could not read these files." The files
were read; the person could not tell what to do instead.

## Decision

- `certificatepair.PrepareBundle` answers `ErrAuthorityKey` when the key it
  is given belongs to a certificate authority in the files, or when the
  certificate a key would join is a certificate authority, also when the
  files hold only authorities and a key of none of them. `ErrAuthorityKey`
  wraps `ErrInvalid`, so every caller that does not ask for it sees the same
  refusal as before.
- Check and save of a new certificate, and check and save of a key added
  later, answer `400` with `X-Rootwell-Refusal: authority-key`. Adding a key
  later reaches the same check through the certificate store.
- The Certificates page then says: "This is a certificate authority (CA).
  Rootwell never keeps a CA's private key: it could sign a certificate for
  any website. Add the CA certificate alone, without its key."
- A certificate authority's certificate alone is still saved, as before.

## Consequences

- What saving accepts and refuses is unchanged; the existing refusal tests
  pass as before.
- A person who adds an authority with its key learns why, and how to add it.

Evidence: `TestBundleAuthorityKeyIsNamed`,
`TestLinuxAuthorityKeysAreRefusedByName` and the Certificates page test.
Each of these sabotages failed its intended test:

- answering a plain `ErrInvalid` for an authority's own key;
- answering a plain `ErrInvalid` when the chosen certificate is an authority;
- calling files that hold only authorities, with a key, separate;
- leaving out the header on check and save;
- leaving out the header when a key is added later;
- the page ignoring the header.

## Later

Added on 14 December 2026, after the retest of `v0.1.0-rc4`: a saved
authority's sheet still offered "Add the key", a step the server always
refuses. Each record the inventory API lists now carries `authority` when
its certificate is a certificate authority's. The Certificates page then
shows "Never kept" in the list and "Never kept for a certificate authority"
in the sheet, with the reason, and no button. Nothing the server accepts or
refuses changes. Evidence: `TestTheListShowsIPNamesKeyTypeAndIssuers` and
the Certificates page test; showing the button for an authority again, or
leaving `authority` out of the list, fails them.
