# ADR 0112: No try goes uncounted, and a right password is only half a sign-in

## Status

Accepted on 20 December 2026, for findings RB-N1 to RB-N5 of the re-review of
18 December. It changes the sign-in limits of
[ADR 0088](0088-keybash-foundation.md), as the review of 16 December left
them. [ADR 0115](0115-what-the-second-re-review-changed.md) lets a setup under
way outlast every change to its account, and lets known browsers pass a line
of unknown ones. Since [ADR 0124](0124-what-the-read-before-the-release-found.md)
a browser is known by its page key, and there is no device cookie any more.

## Context

The limits count failed tries per account name, per address and per known
device, in three tables of 4,096 entries. The review of 16 December made the
name table keep every count for its hour, so that no flood can start a name's
count again. What was left:

- **A full name table let a name go uncounted.** With nothing in it to forget,
  one new name a minute went on uncounted, and then new names waited a minute.
  Whoever kept the table full with made-up names could be that one each time:
  in a test, 180 wrong passwords in three hours at the owner's name with none
  refused, and 96 phone codes in two hours instead of 15.
- **A right password cost nothing.** Its try was given back at once, so someone
  who had only the password could open sign-ins without end, and 64 of them
  pushed out the owner's, which waited for its code.
- **64 signed-in sessions kept a setup out.** A setup code, the way back when
  someone else holds the account, was answered with "too many sign-ins are
  open".
- **A local process could hold back a setup.** Setup codes counted against
  their address, and every loopback address counts as one. A process on the
  server that kept that address waiting kept out a setup over `localhost` or
  an SSH tunnel for as long as it liked.
- **A device cookie told names apart.** Rootwell opened the account's record
  only when the name that came with the cookie had an account. With a made-up
  cookie a refused answer took 91 microseconds for the account's name and 43
  for another. The first unknown name after a start also took twice as long as
  a known one, since the hash it was checked against was made then.

## Decision

- **The rest are counted together.** A name or device that a full table has no
  room for is counted in one count they all share: five failures, then the same
  growing wait. One that gets a count of its own later starts from the shared
  count until that is forgotten, so its own is never lower than what was tried
  at it.
- **Addresses are not.** When every address in a full table waits, a further
  one goes uncounted and does not wait. Whoever filled the table has more
  addresses than it holds, so a shared wait would only keep others out. The
  names still count.
- **A right password stays counted until a code follows.** The session keeps
  the password step's try. It pays for the first code, which goes on without a
  wait and without a second count. A complete sign-in gives it back, so a
  sign-in still costs nothing. When a code could not be checked, the session
  keeps the try for the next one.
- **A try is given back where it was counted.** It remembers its counts. The
  wait it started ends with it; a wait that a later failure started stays.
- **Nothing but a session holds back a setup or a fresh code.** A setup code is
  120 random bits, checked before any costly work, so it needs no limit. The
  new phone's code in a setup, and a fresh code or passkey, end their session
  after five wrong ones, as before, and count nowhere else.
- **A setup always finds room.** In a full session table a setup code ranks
  above a complete sign-in, so it takes the place of the oldest one.
- **The same work for every name.** A device cookie is looked up in every
  account's record, and the name is compared only after a digest matched. An
  unknown name's password is checked against a hash that is part of the
  program.

## Consequences

- Right passwords without a code add up. Someone who enters the password five
  times within an hour and never a code waits a minute on a browser that never
  signed in. The page says "Too many tries" instead of "Too many wrong tries".
- Whoever keeps the name table full keeps every name without a count waiting,
  up to fifteen minutes at a time instead of one. Either way the owner signs in
  from a known device, and a setup code or a restart helps on any other.
- Someone who has both the password and the phone loses a signed-in session
  when a setup begins while the table is full.
- A device cookie costs one more record to open for each account. There is one
  account.

## Rejected alternatives

- Keeping the minute's wait for names without a count: the try that starts the
  wait is the one that goes uncounted, and a guesser can be that one each time.
- A larger table: whoever fills 4,096 entries fills more.
- Dropping the oldest name: that is what the review of 16 December ended.
- Limiting each account's half-finished sign-ins apart: the owner's and the
  other one's look the same, so a limit would keep the owner out.
- Making a refused answer take a fixed time: it hides the difference only while
  the server is idle, and it is simpler to do the same work.

## Verified by

`TestAFullNameTableCountsTheRestTogether`,
`TestAFullNameTableStillCountsTheOwnersName`,
`TestAFloodNeverGivesANameMoreTries`, which plays random floods against a
gate whose table never fills, `TestAFullTableKeepsTheOwnerInAndTellsNoName`,
`TestATryGivenBackLeavesWhatLaterOnesCounted`,
`TestARightPasswordCountsUntilACodeFollows`,
`TestACodeThatWasNotCheckedCostsNothingMore`,
`TestWrongSetupCodesHoldNobodyBack`,
`TestNothingHoldsBackASetupOrAFreshCode`,
`TestSignInsThatStopAtThePasswordEndNoSignedInSession`,
`TestASetupFindsRoomAmongSignedInSessions` and
`TestAnUnknownNameTakesTheSameWork`.

On the lab VM, `rootwelld` before and after the change, attacked over HTTPS
from several hundred addresses:

- Of 130 right passwords without a code, 130 went on before, and the owner's
  own half-finished sign-in was gone. Now five went on, and the owner's code
  worked.
- With 4,096 made-up names counted, one try a minute at the owner's name went
  on uncounted before, every minute. Now five went on, and the wait after the
  next one was two minutes. The owner signed in from a known device meanwhile.
- With the loopback address waiting, a setup code was refused before and works
  now.
- A refused answer to a made-up device cookie took 131 microseconds longer for
  the account's name than for another before, and 11 now, less than the
  measurement's own noise.
