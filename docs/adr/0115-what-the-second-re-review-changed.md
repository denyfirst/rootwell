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

## The installer (R2E-1 to R2E-4, R2E-8; amends ADR 0104 and ADR 0109)

### Context

- **The number typed was believed (R2E-1, Low).** `--version` is typed or
  pasted, and the compose file starts one image by its digest. Nothing
  compared the two. `install.sh` run in the folder of one release with the
  number of another wrote the wrong number down as the release the server
  runs, and the next upgrade, or the refusal of an older release, was decided
  by it.
- **Going back was a line to paste (R2E-2, Low).** The line had a release to
  fill in, and changed the compose file and `.env` before it knew that the
  copy could be restored. When it stopped half way, the older release was one
  `docker compose up` away from the vault the newer one had opened. It wrote
  into `data-BACK`, so it could be used once.
- **An upgrade stopped half way did not go on (R2E-3, Low).** Stopped while it
  copied the vault, by a lost connection or a full disk, it left a half copy
  under the copy's own name. The next run took that name for an upgrade that
  had been made before, and refused. A full `/etc` left the compose file or
  the release file empty.
- **An override could hide the vault (R2E-4, Low).** Compose's account of the
  mounts was read for both services together, and only for three places. An
  override that took the vault from the service, or put a file over the vault
  inside its directory, passed: the upgrade copied one vault and the service
  opened another. What an override sets as the command was said to be checked,
  and is not.
- **The compose check took other spellings of the host's root (R2E-8, Info).**
  `//`, `/.` and `/srv/..` passed as directories, and so did a path the
  compose file says itself.

### Decision

1. **The image says which release it is.** Its label
   `org.opencontainers.image.version` is in the part its digest covers. Once
   the image is there, and before anything of Rootwell's changes, it has to be
   the number given: at a first install, at an upgrade, and when a release is
   started again.
2. **`install.sh --back` goes back.** It takes no number. The release is the
   newest one before the running release whose compose file an upgrade kept,
   and the copy is the one that upgrade made. It checks both, the key's place
   and the image before it stops Rootwell. The older release's own `restore`
   writes the copy into a new directory; if that fails, the release that ran
   starts again. Then `.env` changes first and the compose file second, so an
   older release never stands on a vault a newer one opened. Every way back
   gets a directory of its own, and the ones that stay are named, with the
   line that removes each.
3. **Every step can be the last one.** New files are written beside the ones
   they replace, down to the disk, and put in place by a rename. The copy of
   the vault is called `.part` until the new release's files are in place; a
   copy without its last name says that an upgrade was stopped. Run again,
   the same line finishes an upgrade or a way back, wherever it was stopped.
   Going back over an unfinished upgrade is refused.
4. **An upgrade replaces what the one before left.** That is its copy of the
   vault, as before, and now its compose file, and a copy under the same name
   from an upgrade that was gone back from: going back restored that copy.
5. **Each service has exactly its directories.** Compose is asked for each of
   the two services on its own: the data and the key for one, and the backups
   too for the other, each from the directory `.env` names, and nothing more,
   from whatever source: another directory, a file, memory, a secret or
   another container. The command an override sets is the person's own
   (`--listen` is set that way), and is not checked.
6. **The compose check knows the directories.** It reads the variables Compose
   fills them in from, requires each at its own place, and takes a path only
   whole, in its shortest form, and at least two names deep.

### Rejected alternatives

- **Take the number from the image and ask for none.** The person says what
  they mean to install; that the two agree is the check.
- **Keep the vault of the newer release in place and convert it back.** There
  is no way back in the format, and guessing one loses keys.
- **A file that says how far an upgrade came.** It is one more file that can
  be half written. The names of the files say it already.

### Verified by

`scripts/test-install-script.sh`, which now also kills `install.sh` before
each step of an upgrade and of a way back, runs the same line again, and
compares what is there; `scripts/test-install-settings.sh`, against Docker
Compose itself; and `scripts/test-container-config.mjs`. Twenty-five versions
of `install.sh`, each bent in one place, all fail a test. Going back with a
real Docker is part of the next dry run.

## The vault file (R2A-1 to R2A-5; amends ADR 0111)

### Context

- **A file that reads right could still be written into wrongly (R2A-1,
  Low).** The check of ADR 0111 asks whether bbolt can read a file. bbolt
  needs more to write into one. With one letter of one key changed between two
  pages, every record opened, but the first writes beside it left a file that
  no longer did. Every open writes the file anew, which mends this, but where
  that failed, as on a full disk, the vault went on with the file it had.
- **A small backup could fill the disk (R2A-2, Low).** Records in one page
  could share their bytes. A changed backup of 8 MiB named thousands of
  records of a megabyte each, and `restore` was killed as it wrote them out,
  before it could clean up.
- **On a full disk, what had succeeded was called failed (R2A-3, Low).** The
  vault writes its file anew as it closes. Where only that failed, `restore`
  and `key-restore` stopped before they wrote the key file, and `key-export`
  before it showed the code. None said that the disk was full.
- **A rotation that failed on a full disk was not settled (R2A-4, Low).** Of
  the two keys neither counted as the one in use, because the vault did not
  close cleanly with either. Both stayed, and the next rotation refused.
- **A path could go up through the working directory (R2A-5, Info).** A path
  that is not whole starts at the directory the shell names in `PWD`, and a
  `..` there was not seen. Eight rules of ADR 0111 had no test of their own.

### Decision

1. **Whole, and sound.** The check now also says whether a file is as bbolt
   writes one: each page starts with the key its branch gives it, a branch has
   two ways at least, all leaves of a tree lie equally deep, and records lie
   one after another without a gap. A file that is whole but not sound is
   written anew at open, as every file is. Where that fails, the vault does
   not open, the file stays as it is, and the command says to make room on the
   disk. A sound file still opens on a full disk.
2. **Records may not share bytes.** What the records of a page hold may not
   add up to more than the page. Such a file is damaged.
3. **Only the rewrite failed.** Close says so with an error of its own,
   `ErrNotRewritten`. The commands then finish what they do, and say that the
   file could not be written anew and what to do.
4. **A key that opens the vault is in use**, also when the vault cannot be
   written anew as it closes.
5. **A working directory with `..` in its name is refused** when a path starts
   at it.

ADR 0111 said that a refused `restore` leaves the directory empty whatever
goes wrong. That holds for whatever it can notice, not for a process that is
killed.

### Rejected alternatives

- **Refuse every file that is not sound.** Today such a vault mends itself at
  the next open. Refusing it would take a working vault away for a flaw that
  costs nothing.
- **Never open where the rewrite fails.** A full disk would then keep Rootwell
  from starting, and the person from the certificates in it.

### Verified by

`internal/vault/sound_test.go`: one file for each rule, which no other rule
refuses, and more than a thousand changed files, with bbolt writing into each
one that is called sound. The first of these tests found two of the rules
above, the two ways and the equal depth. `FuzzCheckStructure` now writes too.
Forty random runs of bbolt, and 220 longer ones on the lab machine with a
crash in many of their writes, never gave a file that is not sound.
`cmd/rootwelld/full_disk_linux_test.go` has the commands. Thirty-four
versions of the code, each bent in one place, all fail a test.

## Files (R2D-1 to R2D-4; amends ADR 0113)

### Context

- **A key could leave out numbers and still be calculated with (R2D-1, Low).**
  crypto/x509 reads an RSA key without its three CRT values and calculates
  them, which takes the cube of the length of a factor. Each number was
  measured, but a missing one was not missed. A locked key of 3 KB kept a page
  busy for 9 seconds and the server for 2; in a PFX, where only the length of
  the key counts, a prepared file ran into the page's deadline. A key could
  also have thousands of primes, and was read again for each certificate.
- **Website check followed a replacement one step (R2D-2, Low).** Where a
  certificate had been replaced twice and the site still sent the first, the
  page spoke of the second. It told a person to renew, or to wait, although
  the right certificate was already kept.
- **Two refusals had no name (R2D-3, Info).** The Request page answered a key
  that is too large with "Check the key file and its password", and a PFX with
  a certificate of too many names was said not to hold a key with its
  certificate.
- **A file of one P-521 authority and its certificates can be refused
  (R2D-4, Info)**, and ADR 0113 did not say so.
- **A made-up key counted as the certificate's (Info).** For an RSA key of more
  than two primes, Go compares neither the primes nor the private exponent with
  the modulus. A key with the public numbers of any certificate, and 3, 5 and 7
  for primes, was "matched" and could be saved as its key, though it signs
  nothing.

### Decision

1. **A key has all of its numbers, and at most five primes.** The size check
   refuses any other before crypto/x509 sees it. RFC 8017 requires the CRT
   values, every tool writes them, and OpenSSL makes no key of more than five
   primes. In a PFX the decoder reads the key itself, so there the cost stays,
   and ADR 0113 now names it among those it accepts.
2. **Website check names the newest one kept.** It follows each replacement to
   the last record there is, and stops at one it has already passed.
3. **The Request page says what is wrong with the key**: too large, locked, or
   not opened by that password. A PFX says when a certificate in it lists too
   many names or has a key too large.
4. **A key of more than two primes must sign once** before it counts as the key
   of a certificate: its primes must give the modulus, and a signature made
   with it must check with the public key. Keys of two primes are compared as
   they are read, so they pay nothing.

### Rejected alternatives

- **Open the key of a PFX ourselves first, to measure it.** A second key hidden
  in the encrypted safe would still reach the decoder, so the accepted cost
  would remain, and there would be a second reader of PFX encryption to keep
  right.
- **Refuse keys of more than two primes.** They are rare, but OpenSSL makes
  them, and nothing is wrong with one that works.

### Verified by

`TestAKeyWithoutAllItsNumbersOrWithManyPrimesIsRefused`,
`TestAMadeUpKeyOfThreePrimesDoesNotMatch`, `TestAPFXWithAMadeUpKeyIsRefused`,
`TestACertificateTooCostlyInAPFXIsNamed`, `TestAKeyBagHoldsEightKiB`,
`TestWhatComesOutOfALockedKeyIsCleared`,
`TestExistingKeyCSRFormatsAndEncryptedInput`,
`FuzzWhatCryptoX509ReadsIsMeasured`, and the page tests
`scripts/test-browser-wasm.mjs`, `scripts/test-browser-csr.mjs`,
`scripts/test-request.mjs`, `scripts/test-convert.mjs`,
`scripts/test-certificates.mjs` and `scripts/test-website-check.mjs`. Three of
them close gaps the reviewer found by bending the code: the limit of the key
bag, the clearing of what comes out of a locked key, and a kept certificate
that has ended. Thirty-three versions of the code, each bent in one place, all
fail a test.

## Alerts (R2C-1 to R2C-6; amends ADR 0092, ADR 0100 and ADR 0114)

### Context

- **A second certificate that ends soon was silent (R2C-1, Low).** What was
  told about a watched site was the code of each problem. An issuer and the
  website certificate that both end soon share one. With the issuer told
  first and then put right, the website certificate's own end was never told;
  the next alert came once the site was broken.
- **An undelivered change could leave no trace (R2C-2, Low).** ADR 0114
  accepts that a change which no channel delivered, and which is gone by the
  next check, is not said, because the alert log keeps each try. The log kept
  20 lines, and a certificate's alert that cannot be delivered adds one an
  hour. After a day the change was nowhere. Test messages, open to every
  signed-in session, filled the log too.
- **A missed answer made old problems news (R2C-3, Info).** A check that got
  no answer forgot every other problem, so each short outage of a site with a
  lasting problem sent two alerts, the second about nothing new. And a problem
  that went away while another one's alert was lost was not told when it came
  back.
- **The daemon's log missed trouble or misnamed it (R2C-4, Info).** Where a
  run's time ended after an alert that could not be recorded, nothing was
  printed. On a full disk only the first hour said that a record was missing;
  the later ones said that the alerts could not be prepared.
- **A test left a gap (R2C-5, Info)**: two alerts in a row that could not be
  recorded.
- **A date to come was called past (R2C-6, Info)**: "The one it served before
  ended 21 Jan 2027", on a day in December.

### Decision

1. **The end, the dates and the strength are told for each certificate.** The
   code of such a problem holds the first 16 digits of the certificate's
   fingerprint, and its sentence says whether it is the website certificate or
   an issuer's. A site with such a problem when Rootwell is updated is told
   about once more.
2. **A failure that repeats keeps one line.** A try that fails with the same
   subject and the same reasons takes the place of the line before it, with
   the new time, and so does a test of the same channel. The log keeps 60
   lines, more than the 50 websites that may be watched, and the page shows
   the latest 20 and the older ones on request.
3. **Only a check that saw a certificate forgets a problem.** One that got no
   answer keeps what was told. A problem that is gone is forgotten even while
   another change waits to be told.
4. **A run names its first trouble**, also when its time ends or the vault
   fails after it, and every run says that a record is missing for as long as
   it is.
5. The alert says "was valid until".

### Rejected alternatives

- **Tell every problem for each certificate.** The others are about the chain
  or the server as a whole, and one alert about them is enough to act on.
- **A list of changes that wait to be told.** ADR 0100 rejected it: a change
  that is gone needs no action, only a trace.

### Verified by

`TestLinuxEachCertificateThatEndsSoonIsTold`, with real chains over 42 days;
`TestAProblemOfOneCertificateNamesIt`,
`TestTheSameProblemOfAnotherCertificateIsTold`,
`TestWhatIsToldOfASiteCheckByCheck`,
`TestAPersonIsToldExactlyWhatTheyDoNotKnow`, which walks every story of five
checks over seven states of a site, with alerts that arrive or are lost, more
than 200,000 in all; `TestTheAlertLogKeepsOneLineForTheSameFailure`,
`TestWhichLineOfTheLogRepeatsAnother`,
`TestTwoAlertsThatCannotBeRecordedAreBothRemembered`,
`TestLinuxTheTroubleOfARunIsNamedWhenItsTimeEnds`,
`TestLinuxTheTroubleOfARunIsNamedWhenTheVaultFails`,
`TestAWatchMessageSaysWhatChanged` and `scripts/test-alerts.mjs`. Thirty-three
versions of the code, each bent in one place, all fail a test.

## The release (R2E-5 to R2E-7; amends ADR 0094 and ADR 0108)

### Context

- **Ignored files reached the signing machine's run (R2E-5, Info).** ADR 0108
  let them stay as "files the build does not read". `rootwelld` embeds whole
  folders of pages, an ignored `.log` in one of them included. And `cmd`,
  which `release.ps1` uses to write git's bytes to a file, looks for a program
  in the current folder first: an ignored `git.exe` in the checkout ran there.
  Nothing on GitHub can put a file there, so this is a second lock, not a
  hole.
- **Two things from GitHub were taken too easily (R2E-6, Info).**
  `release.ps1` fetched `main` by its short name. With a tag of that name on
  the server, `origin/main` stayed where it was, and a tag passed whose signer
  the default branch no longer trusts. And `BUILD`, which nothing rebuilds,
  was printed before anything had checked it, and only three of its fields
  were read: a second build script and terminal codes in it would have been
  signed.
- **The refusals that matter most had no test (R2E-7, Info).** With any one of
  five checks taken out of `release.ps1`, its test still passed: the
  comparison of the rebuilt files, the list, the commit in `BUILD`, the commit
  checked out, and the build script. The check of the workflows knew two
  spellings of the default branch, and took a comparison that stopped nothing.
- **The install lines asked the reader to fill in a number.** `V=vX.Y.Z` has
  to be edited before it is pasted, on a server, by the person least sure
  what belongs there.

### Decision

1. **Ignored files count as changes**, except in nine folders that neither
   the build nor the script reads, by name, and the browser engine, which
   `build.sh` always makes again. `cmd` is told not to look in the current
   folder.
2. **The default branch is fetched by its full name**, as the workflows do.
3. **`BUILD` holds exactly the eight lines the workflow writes**, in its order
   and in printable characters. `check-release-list.sh` says so, for
   `release.ps1` before it prints or reads it, and for `reproduce.yml`.
4. **Every line of the release jobs that can bring something in is written
   down** in `check-release-workflows.mjs`, and another one fails it, whatever
   it is called.
5. **A release names itself.** The number is written into the lines of
   `install.md` and `verify.md` by the pull request before the release, and
   `check-release-tag.sh` refuses a release whose own pages name another, or
   none. A candidate may stand on any.

### Rejected alternatives

- **Print the lines with the number in the release's notes.** GitHub lets
  notes be edited after a release is published, without a signature, a review
  or a trace. The pages in the repository change only by a signed commit that
  passed its checks, and the lines carry the key a person trusts.
- **Build in a fresh copy of the tag instead of the checkout.** Nothing
  ignored would lie there, but `release.ps1` itself runs from the checkout,
  and two folders are two things to look at when a build differs.

### Verified by

`scripts/test-release-script.sh`, run on Windows with eleven versions of
`release.ps1`, each bent in one place; `scripts/test-release-list.sh` and
`scripts/test-release-tag.sh`, with five of each check; and
`scripts/check-release-workflows.mjs`, with seven of the workflows and the
script: all fail. CI runs all four, and skips what needs Windows, as the
first one says.
