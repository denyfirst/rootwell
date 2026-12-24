# ADR 0101: Alert channels keep a password with its server, fit every message, and share the check slot fairly

## Status

Accepted on 17 December 2026, for three findings of the independent review of
16 December. It amends the alert channels of
[ADR 0092](0092-alerts-by-email-and-telegram.md) and the slot that watched
checks share with people's checks ([ADR 0093](0093-watched-websites.md)).
[ADR 0120](0120-a-check-waits-in-line-and-the-ssh-help-has-no-gaps.md) puts a
person's check in line for that slot too.

## Context

- The page never has the saved mail password, so it asks the daemon to keep
  it. The daemon kept it whatever else changed: a session with a fresh code
  could point the mail settings at another host, port, security or user and
  keep the password, and the next alert signed in there with it.
- Telegram takes at most 4096 characters in one message, counted in UTF-16.
  An alert about many certificates could be longer; Telegram refused it, the
  refusal was explained as a problem with the chat, and the alert never
  arrived. One alert also listed every certificate due and every place each
  is used, without bound.
- The mail subject was encoded but never folded, so a long name outside
  ASCII made a Subject line longer than RFC 5322's 998 octets, which mail
  servers may refuse or break.
- Watched checks waited for Website check's single slot by asking once a
  second, while a person's check took it whenever it was free. A session
  that asked without pause could keep watched checks from ever running.
  Test messages were ten seconds apart, with no daily bound.

## Decision

- A kept mail password stays only for the host, port, security and user
  name it was given for. Another one needs the password typed again: the
  daemon refuses with its own sentence and changes nothing, and the page
  says so before it sends anything, and marks the field.
- One alert names at most ten certificates and three places for each, and
  counts the rest. A Telegram message longer than 4000 UTF-16 units goes as
  several, split at line ends, a longer line between characters, each
  marked "(2/3)", at most ten; past that the last says the rest did not fit.
  With every message within Telegram's limit, a 400 answer is about the chat,
  as the page says.
- A subject is cut at 250 characters. When it is encoded, it is folded
  between its encoded words, so no line of it is longer than 76 octets
  (corrected by
  [ADR 0114](0114-an-alert-names-each-problem-once-and-means-what-it-shows.md);
  the first line was up to 81).
- While a watched check waits for the slot, a person does not take two turns
  in a row, so a person cannot keep the watched checks from theirs. With
  nobody waiting, a person's checks are only five seconds apart, as before.
  (Corrected on 24 December 2026: this said that neither side can starve the
  other.)
- At most 20 test messages go out in a UTC day, besides the ten seconds
  between two; the 21st is refused until the next day, with `Retry-After`.

## Consequences

- Moving the mail settings to another server or user needs the password
  again, even for the owner.
- A long alert reaches Telegram as several messages. If one of them is
  refused, the alert counts as not delivered there and the next run sends
  all of them again.
- During a run of watched checks, a person's own check is refused while the
  slot is taken or its gap runs. It is not put in line, and a watched check may
  take the next turn too, so a person may have to try several times.
  (Corrected on 24 December 2026: this said that a person waits at most one
  watched check for each of their own. Since
  [ADR 0120](0120-a-check-waits-in-line-and-the-ssh-help-has-no-gaps.md), of the
  same day, that holds: a person's check waits in line.)

## Rejected alternatives

- Forgetting the password whenever any mail setting changes: a new recipient
  or sender would need it typed for nothing.
- Telling Telegram's refusals apart by their words: they are no contract,
  and are never shown.
- Putting the waiting watched check first whenever it waits: a person could
  not check anything during a whole run.

## Verified by

`TestAKeptPasswordStaysWithItsServer`,
`TestTheSecretsAreKeptApartAndNeverShown`,
`TestTelegramSplitsWhatIsTooLongForOneMessage`,
`TestAMailSubjectIsFoldedAndBounded`,
`TestOneMessageListsABoundedNumberOfCertificates`,
`TestPeopleAndWatchedChecksTakeTurns`,
`TestLinuxPeopleAndARunOfWatchedChecksShareTheSlot`,
`TestLinuxTestMessagesAreBoundedADay`,
`TestLinuxATestNeedsAChannelAndWaitsBetweenTries` and
`scripts/test-alerts.mjs`.
