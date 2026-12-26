# ADR 0123: A red check on main is told, and stops a tag

## Status

Accepted on 25 December 2026. It adds to [ADR
0116](0116-one-release-standard-for-every-denyfirst-product.md) and [ADR
0122](0122-the-way-back-is-tried-on-a-real-docker.md), and amends [ADR
0117](0117-what-is-behind-is-said-once-a-week.md) for the public roots.
[ADR 0124](0124-what-the-read-before-the-release-found.md) takes only answers of the last
day for a release, ties the tag to the commit that was asked about, and fetches `main`
by its full name.

## Context

A pull request is merged on its own green checks. Then `main` runs them again, and
the scheduled workflows run by themselves, and nobody waits for any of it. In the
same week Porch cut a release while a fuzz target of its was red every night, and
Keybash's `main` was red for two days while its pull requests were green.

Rootwell's own record, read for this decision, is no better. **Fuzzing was red on 18
nights between 30 September and 15 December 2026, and nobody was told:**

- **Twelve were go's own time limit.** `go test -fuzz` compares two errors that say
  "context deadline exceeded" and are not the same one, and then calls its own
  `-fuzztime` a failure. The code is still so in Go 1.27.5. All thirteen logs, from
  twelve nights, end with the same five lines and nothing else;
- **four were one test,** which looked for the input inside a fixed error message
  and found one letter of it there. It is fixed since 5 October;
- **two were a network:** GitHub refused one of fifty-two jobs that ask at once, and
  Go's checksum database another.

None was a fault of Rootwell's. The day one is, it would have looked the same.

Three more things came to light:

- **Two merges can lose a run.** CI's runs on `main` shared one group, which holds
  one run that waits: a third merge replaced the second one's.
- **Old public roots stopped nothing.** The weekly look opens an issue and passes,
  and what makes a tag reads how a job ended and no issue.
- **The fingerprint on two pages was held by nothing.** With the release key
  replaced in a copy of the repository, and the old fingerprint left in
  `docs/install.md` and `docs/verify.md`, every test passed.

## Decision

1. **`main-checks.yml` keeps one issue open while anything that runs on `main` by
   itself is not green,** and closes it when all of it is. It is Porch's, and the
   two scripts have Porch's code but for the names. What counts is the newest
   answer of each job. One that has said nothing for nine days is not green either.
   The issue is public, so it names the check and links to it, and says nothing of
   what was found.
2. **No release tag is made while one of them is not green on that very commit.**
   `scripts/main-checks.sh` is asked by the statement in `docs/releasing.md` that
   makes the tag. It waits for what still runs. No answer is no green.
3. **A fault that the release cures does not stop it.** That is the look for known
   vulnerabilities in the release before it. A pinned version that is only behind
   stops nothing either.
4. **Old public roots end red.** `security-watch.yml` compares them with Mozilla's
   every night. They decide which servers Rootwell believes, so no release goes out
   with old ones. The weekly table still lists them.
5. **`security-watch.yml` always reads the latest release.** Until now one could be
   named by hand. How that job ends now says whether `main` is red, and an older
   release would have answered in its place.
6. **`scripts/fuzz.sh` says what a night of fuzzing means.** Go's time limit passes
   only when nothing else was printed, the whole time was used, and the target
   passes its known inputs once more. A target that tried no input is red: go passes
   one whose name no target of the package has. What gave no answer is asked for
   again, twice.
7. **Each commit on `main` has a run of CI of its own.** On a pull request a newer
   push still ends the older run.
8. **`scripts/check-release-workflows.mjs` holds all of this to the files:** a
   schedule added later has to be watched, the repository asked about is this one,
   the names of what stops no release have to be the workflows' own, and every page
   that names the release key names the one of `.allowed_signers`, by its letters
   and by its fingerprint.

## What it does not see

- **CodeQL.** No file here starts it. It is a required check of every pull request,
  a pull request has to be up to date before it merges, and `main` then holds the
  same files.
- **Main checks itself.** If every schedule stops, as GitHub stops them after sixty
  days in which nothing happens here, nothing ends any more and so nothing looks.
  The statement before a tag still does.
- **A fault that takes longer than five minutes to find,** as before.

## Rejected alternatives

- **GitHub's own mail.** It goes only to whoever last changed the schedule, and for
  those 18 nights it was not enough.
- **A dry run that waits for the scheduled checks too.** Its tag is no release, and
  waits for CI.
- **Running a red night again until it is green.** It hides the one that means
  something. Each of the two harmless kinds has a cause, so each is answered by it.
- **Passing every run that ends with "context deadline exceeded".** A target can say
  those words itself.

## Verified by

- `scripts/test-main-checks.sh`, against a stand-in for GitHub: twenty-seven answers
  and issues on Linux, and the statement of `docs/releasing.md` in PowerShell on
  both systems, on a commit whose checks are green, red, old or silent.
- `scripts/test-fuzz.sh`: go itself on a target that finds nothing, one that finds
  something, one that is not there and one whose known input fails; and go's own
  five lines with one thing changed at a time.
- `scripts/test-pins.mjs`: the roots alone, current, old and without an answer.
- `scripts/check-release-workflows.mjs`.
