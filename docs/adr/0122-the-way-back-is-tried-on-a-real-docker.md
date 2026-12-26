# ADR 0122: The way back is tried on a real Docker

## Status

Accepted on 25 December 2026. It amends the terminal rule of
[ADR 0088](0088-keybash-foundation.md) for
`restore`, the tests of [ADR 0115](0115-what-the-second-re-review-changed.md), and
the release procedure of [ADR 0108](0108-the-signing-machine-runs-only-the-tag.md)
and [ADR 0116](0116-one-release-standard-for-every-denyfirst-product.md).
[ADR 0124](0124-what-the-read-before-the-release-found.md) has `release.ps1` read no
replaced objects, and corrects what is said below of Go's checksum database.

## Context

On 25 December the signed files of `v0.1.0-rc7` upgraded a server that ran
`v0.1.0-rc5`. The upgrade held, also with the connection cut half way and with one
left waiting for an image. **Going back failed, and would have on every server:**

- `install.sh --back` runs the older release's `restore` with nothing to type at,
  since the key file is there and nothing is asked;
- `rootwelld restore` refused to start without a terminal, whether it had something
  to ask or not. The newer release started again, and nothing was lost.

The test of the way back had passed for three days. It runs `install.sh` against a
stand-in for Docker, whose `restore` copies a file and asks for no terminal.

The same day Keybash compared its own release path with Rootwell's and named four
gaps. All four were tried here on `v0.1.0-rc7`, and are real:

- **A changed file git was told not to look at.** With
  `git update-index --assume-unchanged`, or `--skip-worktree`, on
  `check-release-tag.sh`, `git status` said nothing and `release.ps1` ran the
  changed file on the signing machine.
- **A test that passes without the stop it is there for.** `release.ps1` with the
  stop after the tag check taken out still passed: the test read the refusal of the
  check, not whether anything came after it.
- **Go's checksum database could be off.** `go.sum` holds the hashes of the modules,
  not of the toolchain. That one is checked against the public database, unless
  `GOSUMDB`, `GONOSUMDB` or `GOPRIVATE` of the machine says not to.
- **Nobody asked how CI ended on `main`.** It runs there again after a merge.

None of the four touched `v0.1.0-rc7`: its files were built apart, before the tag,
and its signature was checked against them.

## Decision

1. **`restore` needs a terminal only to ask.** Where the key file is there, it reads
   and prints no secret, and runs without one. Without the key file it asks for the
   recovery code, so it still refuses before it makes anything. The other commands
   that read or print a secret need a terminal always.
2. **CI installs, upgrades and goes back on a real Docker**, with the files
   `build.sh` makes and nothing in their place
   (`scripts/test-install-on-docker.sh`): once as at a person's terminal, once
   without. Which vault answers is told by its certificate authority. The newer
   release changes the vault first, so going back shows that it brings the older one.
   The stand-in stays: only there can a run be stopped at every step.
3. **`release.ps1` asks git with an index of its own**, made from the commit for that
   question. Marks in the checkout's index do not reach it, and git has to read every
   file.
4. **`build.sh` takes no Go setting of the machine's** but those that say where
   things are kept or fetched from. `scripts/test-build-settings.sh` goes by the list
   `go env` gives, so a setting a new Go brings fails CI until somebody has looked at
   it.
5. **A release tag is pushed only once CI has passed its commit on `main`.** The
   statement that pushes it asks GitHub at that moment, and says `STOP` for anything
   but `success`. After every merge the maintainer reads how `main` ended.
6. **Each of the 25 stops of `release.ps1` was taken out, one at a time,** to see
   whether its test notices. It did not for three that no later stop makes good: git
   could not say what changed, the default branch could not be fetched, and the
   signature did not verify. Each has a case of its own now. Behind the others that
   it did not notice stands another stop, or no signature is left to upload.

## What was not chosen

- **Giving `restore` a terminal from `install.sh`.** Going back would then work only
  where a person sits at one, and a question that nobody expects could wait there
  for ever.
- **Asking `git ls-files -v` for the marks**, as Keybash does. It names every marked
  file, changed or not. A new index answers the question itself: is this the commit?
- **Making the stand-in ask for a terminal.** It would know this fault and not the
  next one.

## What stays

Going back into `v0.1.0-rc5`, `-rc6` or `-rc7` does not work with `install.sh`, since
those bring their own `restore`. None of them is a release, and only the owner's test
server runs one.
