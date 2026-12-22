# ADR 0114: An alert names each problem once, and shows what it means

## Status

Accepted on 20 December 2026, for findings RC-B1 to RC-B6 of the re-review of
18 December. It amends how a watched site's change is told
([ADR 0100](0100-watched-site-alerts-in-rootwells-own-words.md)) and how a
mail's header is written
([ADR 0101](0101-alert-channels-fit-and-stay-with-their-server.md)).
Amended on 22 December 2026 by
[ADR 0115](0115-what-the-second-re-review-changed.md): a problem of one
certificate is told for each certificate that has it, a check that got no
answer forgets no problem, and the sentences below on the alert log are
corrected.

## Context

The re-review found the earlier alert fixes in place, and these left:

- **A name could be an encoded word.** A mail header carries text outside
  ASCII as encoded words, such as `=?utf-8?q?bak=C4=B1?=`. Rootwell takes out
  the characters that start a line or turn text around, but a certificate's
  name can be such a word itself, in plain ASCII. It passed, and the mail
  reader showed what it decodes to: those same characters, in the subject.
- **A second problem was silent.** What was told about a watched site was its
  certificate and verdict. A site already told "needs attention", because its
  certificate ends soon, told nothing when a server then answered with a copy
  of its chain and without its key, which is also "needs attention". The same
  held for a failed chain that fails for another reason. ADR 0093 promises an
  alert when a site "has a problem it did not have".
- **An alert could repeat.** A watched change that was delivered, but whose
  line in the alert log could not be written, did not count as told, and was
  sent again every six hours. Writing this fix showed the same for
  certificates, every hour, while the vault takes no writes.
- **Two lines of a mail's header could be longer than the documents say:** the
  recipients, all on one line, up to about 2,500 octets, and the first line of
  an encoded subject, 81.
- Two sentences in ADR 0100 were not exact: a change that is gone by the next
  check is not said again, and a server that requires a client certificate
  over TLS 1.2 has proved its key by then; Rootwell just cannot see it.

## Decision

- **No name is read as an encoded word.** Text from a certificate loses the
  mark that starts one: `=?` becomes `= ?`. A subject that holds the mark all
  the same is encoded, so it is shown as it is written. The first rule also
  holds when a mail filter decodes the subject and writes it again.
- **A subject's encoded words are Rootwell's own,** one on each line, no line
  longer than the 76 characters RFC 2047 allows, `Subject: ` included. Each
  recipient has a line of its own.
- **What was told includes every problem.** A check keeps the code of each
  finding that speaks against the site. A problem not told yet, on the same
  certificate, is told, alone; one that is gone is forgotten, so it is told
  again if it comes back. With another certificate, every problem is named
  beside it.
- **The most important problem comes first:** what failed, then a server whose
  key was not seen, then the rest. The Watched sites page shows the first.
- **What arrived is told,** whatever the vault does next. `Notify` says
  whether a change was told apart from any trouble. A certificate's step that
  was delivered but could not be recorded is remembered in memory and recorded
  by a later run. The daemon's log says an alert was sent but not recorded.
  Trouble with one site's alert no longer keeps the sites after it from their
  check that hour.
- A finding for SHA-1 has a sentence of its own; the test that asks for one
  now reads codes with digits too.
- The finding for an unfinished handshake says Rootwell "could not confirm
  that the server holds the certificate's key", which is true of both servers.

## Consequences

- A site with several problems can send more alerts than before, each about
  something new.
- A site with a problem when Rootwell is updated is told about once more,
  since an older version did not keep which problem it told.
- If Rootwell restarts while the vault takes no writes, a certificate's alert
  that already went out is sent once more. So is a watched change when the
  vault stops taking writes between the site's check and its mark.
- A change that no channel delivered and that is gone by the next check is
  not said. The alert log on the Alerts page keeps it, with the reason, among
  its last 60 lines.

## Rejected alternatives

- Ranking the unfinished handshake first and keeping the verdict as what was
  told: every other second problem would stay silent.
- Keeping a list of changes waiting to be told: ADR 0100 rejected it, and the
  alert log already shows them.
- Sending only after the vault took a "sending now" mark: a channel that then
  fails would need the mark taken back, by the same vault that may not write.
- Telling a server that requires a client certificate apart by the order in
  which Go runs its TLS 1.2 steps: that order is no contract, and the mistake
  would call a server without the key verified.

## Verified by

`TestANameIsNeverReadAsAnEncodedWord`, `TestAMailSubjectIsFoldedAndBounded`,
`TestEveryRecipientHasItsOwnLine`,
`TestAnAlertThatArrivedIsNotRepeatedWhenItCannotBeRecorded`,
`TestNotifySaysWhenNothingArrived`,
`TestANewProblemIsToldOnASiteThatHasOneAlready`,
`TestAnOlderToldProblemIsSaidOnceMore`, `TestAChangeNotDeliveredIsToldAgain`,
`TestTheMostImportantProblemOfAWatchedSiteComesFirst`,
`TestEveryProblemAWatchedSiteCanHaveHasRootwellsOwnSentence`,
`TestAlertTroubleIsNamed`,
`TestLinuxACopiedChainIsToldOnASiteThatEndsSoon`,
`TestAServerThatCannotProveItsKeyIsNeverVerified` and
`TestIncompleteHandshakeStillShowsCertificatesAndRepeatsAreNamed`.
