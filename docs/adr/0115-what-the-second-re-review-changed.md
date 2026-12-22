# ADR 0115: What the second re-review changed

## Status

Accepted on 22 December 2026, for the findings of the second re-review: five
fresh readers of the fixes made after the first one, in ADR 0108 to ADR 0114.
They found nothing of high severity, one of medium (R2B-1) and fifteen of
low. Each section below amends the record it names.

## Sign-in (R2B-1 to R2B-3; amends ADR 0112)

### Context

- **A change to the account ended its setup (R2B-1, Medium).** A setup code
  is the way back for an owner whose password someone else has. Setup asks
  for a password, a phone code and ten saved recovery codes, which takes
  minutes. A new password, new recovery codes, a new phone or a passkey, all
  open to whoever is signed in with a fresh code, ended every other session of
  the account, a setup under way included. The one who had the account could
  end each setup the owner began, and the code was used up. The session that
  made the change could also come back to life after a finished setup had
  ended it, because it was written again under the new revision.
- **Strangers held back the owner's password check (R2B-2, Low).** One
  password is checked at a time, for its cost in memory, and a check waits
  five seconds for its turn. Everyone stood in one line. Twenty wrong tries a
  second, from anywhere, kept the owner's browser, a setup and a change of
  password from their turn, although the limits of ADR 0112 let each of them
  try.
- **A try the server could not check counted as wrong (R2B-3, Low).** A right
  code whose use could not be saved, on a full disk say, was given back at
  sign-in but not everywhere, and a try given back began the hour again in
  which failures are kept. A password change also made its own browser an
  unknown one.

### Decision

1. **Nothing but another setup ends a setup.** A change to the account ends
   its sessions that are older than the change, but not a setup, and not a
   session made after it. A setup, once finished, ends all the others, as
   before. A session that was ended meanwhile is not written again: the
   change stands, and the page says to sign in again.
2. **Two lines for the password check.** Someone the server knows (a browser
   the account signed in with, a session, a setup code already accepted)
   waits in the short line. Everyone else first waits for the one place
   strangers have, so at most one of them is ahead of someone known. Still
   one password is checked at a time.
3. **What was not checked is given back, everywhere.** A code that was right
   and could not be saved, a check that got no turn, a full session table and
   an account that cannot be read all give the try back, with the wait it
   began, and the hour counts on from the failure before it. A later failure
   keeps what it began. The browser that changes the password stays known.
4. **The pages say which it was.** "Could not be saved" is not "wrong", and a
   page whose session has ended goes to the sign-in page.

### Verified by

`cmd/rootwelld/recovery_test.go`, nine tests, and
`scripts/test-rootwelld-auth.mjs` for the pages. Twenty-nine versions of the
code, each bent in one place, all fail a test.
