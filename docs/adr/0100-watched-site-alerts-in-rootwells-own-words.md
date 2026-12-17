# ADR 0100: Watched-site alerts in Rootwell's own words, told until they arrive

## Status

Accepted on 17 December 2026, for three findings of the independent review of
16 December. It amends what a watched website keeps and how a change is told
([ADR 0093](0093-watched-websites.md)), and how Website check reads a
handshake that does not finish ([ADR 0084](0084-website-chain-diagnostics.md)).

## Context

- An alert about a watched website carried words the server chose. A check
  kept the certificate's subject as the certificate's name, and the first
  problem as the finding's title, which quotes certificate names. Both went
  into the mail and the Telegram message, so a server could write "sign in
  again at" and an address of its own there, and the line and paragraph
  separators U+2028 and U+2029 passed as line breaks. ADR 0093 and C118 said
  that nothing a server sent is kept.
- A watched change was marked as told when the check found it, before it was
  sent. When no channel delivered it, the alert log said why, but the change
  was never said again.
- Website check reads the certificates when the server sends them, before
  the server proves it holds the website certificate's key. A handshake that
  stopped there was only a note, so a server that sent a copy of someone's
  public chain without its key was "verified".

## Decision

- A watched site keeps the verdict, the first problem as a sentence of
  Rootwell's own chosen by the finding's code, and the served certificate's
  fingerprint and end. No name is kept. A record an older version wrote with
  one still opens, and the name is dropped when it is next written. A test
  lists every finding that changes a verdict, in the chain report and in the
  probe, and requires a sentence for each.
- An alert about a watched site holds the target the person entered, dates,
  Rootwell's sentences and the link to Website check. It says the site "now
  serves another certificate" and when the one before ended.
- A change counts as told only when a channel delivered it, or when no
  channel is set up. `Notify` says when channels are set up and none
  delivered; the change is then said again at the site's next check, six
  hours later, until one delivers it.
- A line of a message holds no control, format, line or paragraph separator
  character.
- A handshake that did not finish is never verified. Its finding needs
  attention and says the server stopped before it proved it holds the
  certificate's key. A server that asks for a client certificate over
  TLS 1.2 stops at the same point, so it is shown the same way; over TLS 1.3
  the server proves its key before it asks, and stays verified.

## Consequences

- No server can write words into an alert. The alert names no certificate;
  Website check, one link away, shows the chain.
- While every channel is down, a change is said once per check, every six
  hours, and each try is in the alert log.
- A website that asks visitors for a client certificate over TLS 1.2 needs
  attention, since Rootwell cannot see it prove its key.

## Rejected alternatives

- Cleaning the server's names before they go out: a name in printable
  characters can still say anything.
- Saying a change again in the hourly loop: a channel down for a day would
  repeat it every hour, and a list of changes waiting to be told would have
  to stay in step with each site's record.
- Telling an unfinished TLS 1.2 handshake apart by Go's error text: error
  wording is no contract.

## Verified by

`TestAServerThatCannotProveItsKeyIsNeverVerified`,
`TestIncompleteHandshakeStillShowsCertificatesAndRepeatsAreNamed`,
`TestAWatchedSiteAlertHoldsOnlyRootwellsOwnWords`,
`TestEveryProblemAWatchedSiteCanHaveHasRootwellsOwnSentence`,
`TestAChangeNotDeliveredIsToldAgain`, `TestEachChangeIsToldOnce`,
`TestAnOlderRecordWithTheServedNameStillOpens`,
`TestNotifySaysWhenNothingArrived`, `TestPlainTextStaysOnOneLine`,
`TestLinuxAWatchedChangeNotDeliveredIsSaidAgain`,
`TestLinuxWatchedChangesGoThroughTheAlertService` and
`TestAWatchMessageSaysWhatChanged`.
