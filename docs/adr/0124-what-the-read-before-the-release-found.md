# ADR 0124: What the read before the release found

## Status

Accepted on 27 December 2026. It amends
[ADR 0119](0119-the-session-cookie-alone-opens-nothing.md),
[ADR 0120](0120-a-check-waits-in-line-and-the-ssh-help-has-no-gaps.md),
[ADR 0121](0121-two-website-faults-have-names-of-their-own.md),
[ADR 0122](0122-the-way-back-is-tried-on-a-real-docker.md) and
[ADR 0123](0123-a-red-check-on-main-is-told-and-stops-a-tag.md).
[ADR 0125](0125-what-the-second-read-before-the-release-found.md) says what a second
read found in it: points 4, 6, 9, 10, 14, 15 and 17 go further there, and signing out is
not enough between two servers at one address.

## Context

[`ENGINEERING.md`](../ENGINEERING.md) asks that material fixes are read again. Pull
requests 193 to 197 came after the [review of 16 December](../AUDIT-2026-12-16.md):
the page key, the line at Website check, two faults with names of their own, the way
back, and the watch over `main`. Three readers that had not seen them written read
them on 26 December, each a part, and tried what they suspected.

They found nothing of high severity, one point of medium, eleven of low and eight
notes. What the five were made for held: the session cookie alone opens nothing.

## The release path

1. **A tag called `main` could stand for the branch** (medium). `main-checks.yml` ran
   `git fetch origin main`, and git takes a tag of that name before the branch. With a
   tag of that name, whoever can write to the repository could have had a file of
   their own run there, in a job that may write issues, and the watch over `main`
   would have been theirs. The branch is fetched by its full name now, and only an
   administrator can create a tag, of any name and not of `v*` alone.
2. **The answers a release goes by are of the last day.** One older than that may
   have been given before a fault was known, or before new public roots. CI's answer
   keeps, since it runs once for each commit.
3. **The tag goes on the commit that was asked about.** The statement asked about
   `HEAD` and then tagged `HEAD`; a merge or another window in between could have
   moved it. Both statements keep one commit now, and nothing is pushed for a tag that
   is on another. Nor is one pushed while a pull request is open against `main`. The
   build refused such a tag already, but only once it was on GitHub, where it stays
   for ever: that is how the dry run on `v0.1.0-rc9` began.
4. **`release.ps1` reads no replaced objects.** After `git replace` on the machine
   that signs, git shows another file under the same commit, and every question asked
   of git agrees with it.
5. **The watch sees more.** A workflow file that ends in `.yaml`, two jobs of one name,
   and a run that failed without a red job were not seen.
6. **`install.sh` gives no lines for SSH where a `Match` block goes by where a
   connection comes from.** Its lines hold for every connection of the account, so they
   could have opened to every place what only one may reach. The guide shows what to
   add to such a block.

## The session

7. **The page key alone makes a browser a known one.** Before, that took a device
   cookie beside it. Another program at `localhost` could put a cookie of its own in
   its place, and the owner then waited behind everybody's wrong passwords, which being
   known was made to prevent. The device cookie is gone. The page key opens nothing
   there; it only chooses which count a wrong password goes to.
8. **Work in a page is use.** The tools work in the browser and ask the server for
   nothing, so after fifteen minutes of work the session was over, and Convert said
   that the right password was wrong. A page says that it is in use when the person
   clicks, types or drops a file in it, at most once a minute. The session still ends
   after fifteen minutes with nobody there, and after eight hours in any case.
9. **A session that ends under an open page is said on that page.** The page stays,
   since it may hold a new key that is nowhere else, and works on after a sign-in in
   another tab. A worker that does not start blames no password.
10. **Rootwell reads 64 KiB of headers, not 8.** Two large cookies of another program
    at `localhost` made every request too large, and shut Rootwell out of that browser.

## Website check

11. **The slot is free once the check is over.** It was given back after the answer was
    written, and an answer that nobody took kept every other check waiting for up to 56
    seconds.
12. **A stop begins no check.** One in line could still have begun in the five seconds
    that requests under way get.
13. **What is said of RSA key exchange is what was seen.** A server that took it was
    told that it takes only that. It may have ECDHE too, in a form that Go does not
    offer, and its owner would have looked for a fault that is not there.
14. **More faults have names.** A list so large that Go refuses it is too many
    certificates as well. One that cannot be read, or whose RSA key is larger than
    8,192 bits, is said as such. Both got the sentence for an old TLS version.
15. **A reason that is known is kept.** When a later connection ran out of the check's
    15 seconds, the page said only that the check did not finish.
16. **A watched check that the end of its run cut short is not written down.** It would
    have been shown as a fault of the website for six hours.
17. **The page asks before it says that the session ended.** A fresh code in another
    tab ends a check that is under way, and the person is still signed in.

## What was not chosen

- **Asking the server for a status every few minutes while a page is open.** A page
  left open would then never let its session end. Only what the person does counts,
  not what a script does.
- **Leaving for the sign-in page when a session ends.** That is right for a page that
  has just opened. Later it would throw away a key that the browser has just made.
- **No limit on headers.** Whoever fills more than 64 KiB with cookies keeps Rootwell
  closed in that browser, until the person deletes the cookies of `localhost`.
- **Keeping apart two servers opened at one address.** To the browser they are one
  site. The [guide](../install.md) said to sign out of the first; since ADR 0125 it says to
  use a browser profile for each.
- **Lines for SSH made from such a `Match` block.** Only the person knows which places
  the rule is for.

## What it does not do

- **Two servers at one tunnel address.** Until the person signs out of the first, the
  second receives both of its secrets. After the sign-out it still knows the page key,
  which stays the same. That opens nothing; it can use up that browser's five tries. It
  can also leave a script at the address, which a sign-out does not end (ADR 0125).
- **A browser that forgets the site's data** is a new one the next time, and its page
  key too. Some do that by themselves for a site that is not visited for a while.
- **A server that hides behind the same refusal.** What Website check cannot tell apart
  is listed in [ADR 0121](0121-two-website-faults-have-names-of-their-own.md).

## A correction

[ADR 0122](0122-the-way-back-is-tried-on-a-real-docker.md) says that `GOSUMDB`,
`GONOSUMDB` or `GOPRIVATE` of the machine turn off the check of a fetched toolchain. With
Go 1.27.5 none of them does so alone: Go asks for the check all the same, and with
`GOSUMDB=off` the build then stops. It takes `GOSUMDB=off` together with a folder in
place of the proxy, for which Go makes an exception. `build.sh` was tried with that too,
and refuses the false toolchain, as it did before.

## Verified by

- `scripts/test-main-checks.sh`, `scripts/test-tag-push.sh`,
  `scripts/test-release-script.sh` and `scripts/check-release-workflows.mjs`, for the
  release path; `scripts/test-ssh-rule.sh`, on OpenSSH itself on Ubuntu 24.04 and
  Debian 13, and `scripts/test-install-script.sh`, for the lines.
- `cmd/rootwelld/page_key_test.go`, `limits_test.go`, `https_test.go` and
  `website_turn_test.go`, `internal/websiteprobe/faults_test.go`,
  `scripts/test-session.mjs`, `scripts/test-convert.mjs`, `scripts/test-request.mjs` and
  `scripts/test-website-check.mjs`.
- Bent on purpose in 89 ways, 17 in the release path and the installer, 38 in the
  server and 34 in the pages, each was noticed by one of these but for one that changes
  nothing: a browser past its thirty days is unknown whether or not its entry is left.
- Microsoft Edge, with Rootwell's own service and a clock that the trial moves. Another
  program overwrote every cookie and tried twenty-one wrong passwords, and the owner
  signed in. With four cookies of 3,800 bytes beside it Rootwell opened. Thirty-two
  minutes of work in Convert, with real clicks and keys, opened the same locked key
  thirty-two times; sixteen minutes without anybody ended the session. Twenty minutes
  away and the right password: the page said that the session had ended, and opened the
  key after a sign-in in another tab.
