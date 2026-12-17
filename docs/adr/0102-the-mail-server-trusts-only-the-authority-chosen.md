# ADR 0102: The mail server is trusted through the public roots or the one authority chosen for it

## Status

Accepted on 17 December 2026, for finding C-F7 of the independent review of
16 December. It amends the e-mail channel of
[ADR 0092](0092-alerts-by-email-and-telegram.md), and keeps the password rule
of [ADR 0101](0101-alert-channels-fit-and-stay-with-their-server.md).

## Context

- The mail server's certificate was checked against the public roots and
  every self-signed authority saved in Certificates, as Website check does,
  so that a company mail server with its own authority works.
- Certificates is where people keep what they want to follow to its end.
  Saving an authority there, perhaps a test one or one a colleague sent, made
  it able to vouch for any mail server name. Whoever holds its key could then
  stand between Rootwell and the mail server and receive the mail password
  at the next alert, with no change to the alert settings at all.
- Website check is different: it only reports, and says which saved root a
  chain ended at.

## Decision

- The e-mail channel says where its server's certificate comes from: a
  public authority (the default), or one authority saved in Certificates,
  chosen by name on Alerts. The page shows the chosen one's SHA-256
  fingerprint, and the settings keep it by that fingerprint.
- A public authority means the public roots alone. A chosen authority means
  that authority alone: neither the public roots nor any other saved
  authority vouches for the server.
- The authorities offered are the self-signed authorities Website check finds
  in Certificates. Saving refuses any other fingerprint, with its own
  sentence, and changes nothing.
- An authority later removed from Certificates vouches for nothing: each
  send stops before any lookup or connection, the log says why, and the page
  asks for another authority, or a public one.
- The authority is part of the server the password was given for: choosing
  another, or going back to the public roots, needs the password typed again.
- Choosing it is part of saving the channel, so it needs a fresh code, as
  before.

## Consequences

- A company mail server with its own authority still works, once the owner
  chooses that authority on Alerts.
- Settings saved before this change have no authority, so they use the
  public roots alone. A mail server that needed a saved authority fails its
  next send with the TLS sentence, until the authority is chosen. No release
  carried the old rule.
- Website check and watched sites still try every saved root, as ADR 0090
  says.

## Rejected alternatives

- Keeping a copy of the chosen authority in the alert settings: removing it
  from Certificates would then leave it trusted without being seen there.
- Trusting the public roots besides the chosen authority: a server with its
  own authority does not need them, and every extra root can vouch for it.
- A separate list of mail authorities: Certificates is already where they
  are seen, followed and removed.

## Verified by

`TestTheMailAuthorityIsAFingerprintOrNone`,
`TestMailIsCheckedOnlyAgainstTheAuthorityChosenForIt`,
`TestAKeptPasswordStaysWithItsServer`,
`TestLinuxTheMailServerTrustsOnlyTheAuthorityChosenForIt`,
`TestEmailGoesOnlyOverVerifiedTLS` and `scripts/test-alerts.mjs`.
