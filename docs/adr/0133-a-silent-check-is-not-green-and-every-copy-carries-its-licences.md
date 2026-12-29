# ADR 0133: A silent check is not green, and every copy carries its licences

## Status

Accepted on 29 December 2026. It amends
[ADR 0123](0123-a-red-check-on-main-is-told-and-stops-a-tag.md), which left CodeQL out, and
adds to [ADR 0122](0122-the-way-back-is-tried-on-a-real-docker.md).

## Context

The release path was compared once more with what the other Denyfirst products do, before the
first release. Two points were open in the look at `main` that stands before a tag, and one in
what a release holds:

- **A run that was cancelled before any job began passed for green.** It has no job that could
  be red. Of CI only the newest run is read, and the commit of a release has one, so no older
  run answered in its place.
- **CodeQL was not asked about.** It has no file here, so a script that reads the files never saw
  it. ADR 0123 trusted that every pull request has to pass it. That says nothing of the run on
  `main`, and nothing of a CodeQL that somebody switched off.
- **A release carried no licence but Rootwell's name for one.** The programs are built from Go and
  six modules, the pages use a typeface, the sign-in a list of passwords and the image a list of
  public roots. Each asks that its text comes with every copy. Three of the texts were in the
  repository and none in a release, and the QR code's steps are those of a generator that no
  page named.

## Decision

1. **A workflow none of whose jobs said anything has not run,** and that is not green. An older
   run still answers for a cancelled one where older runs are read.
2. **CodeQL is asked about by name,** on `main` after a merge, once a week, and on the commit of
   a release. Switched off, it is not green. It says that the look was taken, not that nothing
   was found, so the guide sends the maintainer to the open alerts before a release.
3. **Each stop of `release.ps1` was taken out again, one at a time.** Since ADR 0122 the script and
   its test had changed. Eight stops have a case of their own now that had none: no key, no
   tag, a download that failed, a draft without its list or its record, a tag that does not
   build, a tag that names no release key, and a key that signs nothing. Six have none, and the
   test says at its top which and why.
4. **A tag that is not there is said in the script's own words.** Windows PowerShell ended it with
   git's before, which name no way on.
5. **Every program carries the licence of Rootwell and those of all it is built from,** and prints
   them: `rootwell licences`, `rootwelld licences`, `rootwell-probe --licences`. The image
   holds `rootwelld`, so it carries them too. `docs/third-party/README.md` has the list.

## What was not chosen

- **The texts as files beside the programs.** Each program can be downloaded alone, and is then
  a copy without them. A file more on the signed list is also one more that every check of a
  release has to know.
- **A list for each program of what that one uses.** It would be shorter and could be wrong in
  three places.
- **A page in the browser.** It would be one more thing that answers without a sign-in, or one
  more row that nobody looks for. Whoever runs the server has the command.

## Checks

- `scripts/test-main-checks.sh`: a cancelled run, one that skipped all it has, and CodeQL red,
  silent, switched off, of another branch and of the commit before, for `main` and for a tag.
  The script was broken in thirteen ways, and the test noticed each.
- `scripts/test-release-script.sh`: with each of the 25 stops taken out in a copy, it failed for 19.
  The other six are the ones its top names. Behind two of them another check stops, and four
  cannot be brought about from outside.
- `TestEveryPartHasItsLicence` asks Go what the programs of every target are built from, and
  holds the list, the page and the texts to that. The text of a module is the one that came
  with its version, so a licence that changes is read by a person first. Broken in eight ways,
  each noticed.
- `scripts/test-build-context.sh` and `scripts/test-container-config.mjs` for what the image's
  build takes in.

No lawyer has read the list.
