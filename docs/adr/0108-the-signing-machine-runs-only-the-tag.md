# ADR 0108: The signing machine runs only the tag

## Status

Accepted on 18 December 2026, for findings RE-B1, RE-B2 and RE-B6 of the
fresh re-review of the fixes made for the independent review of 16 December.
It amends [ADR 0094](0094-releases-the-porch-way.md), which made every
release step run the default branch's copy of the tag check.
Amended on 22 December 2026 by
[ADR 0115](0115-what-the-second-re-review-changed.md): files git ignores count
as changes too, and two sentences on what the workflows' jobs read of the
default branch are corrected here.

## Context

ADR 0094 made `build-release.yml`, `reproduce.yml` and `release.ps1` run
the default branch's copy of `scripts/check-release-tag.sh`, never the
tag's own, so that a tag could not bring the check that decides whether it
is trusted. The re-review found that this copy is code, and that it ran in
the two places where code matters most.

- **On the maintainer's machine (RE-B1, High).** `release.ps1` wrote the
  default branch's copy out of `git show origin/main:...` and ran it with
  bash, before anything was compared. That machine holds the release key. A
  commit merged after the tag, which the maintainer had not read as part of
  this release, ran there with the maintainer's rights. It gained nothing:
  `release.ps1` itself and the build script come from the tag, so a tag
  old enough to carry a weaker check carries a weaker `release.ps1` as
  well.
- **In the jobs that hold tokens (RE-B1).** The workflows ran the same copy
  inside the build job, which holds `contents: write` and `packages: write`,
  and inside the reproduce job, which decides whether a release is called
  reproduced. A commit to the default branch could change what was built and
  use the build's token to stage it, or change the reproduce job's verdict.
- **A tag with a line break (RE-B6, Info).** A tag given by hand to a
  workflow can hold a line break. `grep -x` matches line by line, so
  `v0.1.0` followed by anything on the next line passed the name check on
  its first line.
- **The offline install lines (RE-B2, Medium).** When the download did not
  verify, they removed it with `rm -f ... rootwell-image_*.tar`. In zsh, and
  in bash with `failglob`, a pattern that matches nothing stops the command
  before it runs. With no image downloaded, nothing was removed, and the
  next line handed the unchecked `install.sh` to root. The re-review showed
  it with a changed `install.sh` served without the image.
- **The draft before it is published (RE-B2).** The publish block checked
  only that the draft carried the signature `release.ps1` made. Until it is
  published, a draft can still change: the build workflow run again, or
  anyone who can write to the repository, can replace a file on it.
  Immutable releases fix the files only from the publish on.
- **What `release.ps1` counted as unchanged.** It asked `git diff --quiet
  HEAD`, which does not see added files. It runs the checks and the build
  from the checkout, so the checkout has to be the tag and nothing else. A
  `go.work` file, which `.gitignore` hides, or one in any folder above the
  checkout, points Go at other copies of the modules; `build.sh` did not
  turn that off. The comparison with the public build would refuse the
  result, but the build should not read it at all.

## Decision

1. **`release.ps1` runs the tag's own files.** It checks the tag with the
   checkout's `scripts/check-release-tag.sh`, as it already took the list
   check and the build script from the tag. The default branch is fetched
   and read only as data: its `.github/commit-signers` and its history.
   Nothing the default branch holds runs on the machine that holds the key.
2. **The workflows check the tag in a job of its own.** In
   `build-release.yml` and `reproduce.yml`, a job called `tag` runs the
   default branch's copy of the check, still never the tag's own. It has
   `permissions: {}`: no token, and no checkout. It fetches the tag and the
   default branch as data. The build and reproduce jobs wait for it
   (`needs: tag`) and run nothing of the default branch. The reproduce job
   reads one file of it, as data and on purpose: `.allowed_signers`, to say
   whether the tag trusts the same release keys. Code a commit to
   the default branch brings can at most get the answer wrong there, and
   `release.ps1` asks again before anything is signed.

   The tag job says which commit it checked. The build and reproduce jobs
   fetch the tag again, and stop unless it is still on that commit. The tag
   rulesets already keep a release tag from moving; the jobs do not lean on
   them for it.
3. **A tag holds only the characters of a tag name.** Every workflow that
   matches a tag refuses one that is empty or holds any character outside
   letters, digits, dots and hyphens, before the name check. The build and
   reproduce jobs check again themselves rather than trust another job.
4. **The checkout is the tag and nothing else.** `release.ps1` asks
   `git status --porcelain --untracked-files=all --ignored=matching`, which
   sees changed, added and ignored files. It asks before anything runs, and
   again before the rebuild, so a file added while it runs is caught too.
   Only what neither the build nor the script reads is not counted: nine
   folders by name, `dist` and `dist-local` among them, and the browser
   engine, which `build.sh` always makes again.
   `build.sh` sets `GOWORK=off`, so only `go.mod` and `go.sum` say which
   modules are built, wherever it runs.
5. **The install lines remove files by name.** The offline block's STOP
   branch removes `"rootwell-image_${V}.tar"`, never a pattern. The lines
   hold no pattern at all, so they act the same in sh, bash with
   `failglob` and zsh.
6. **The release goes public only as it was signed.** The publish block in
   [`releasing.md`](../releasing.md) downloads the whole draft once more and
   compares it, by name and hash, with what `release.ps1` left in
   `dist\<tag>`: the files it checked and rebuilt, and the signature it
   made. Anything missing, added or different stops it, and the release
   stays a draft.

## Consequences

- A fix to the tag check reaches `release.ps1` only with the next tag. That
  was already true of `release.ps1` and `build.sh`, which come from the tag.
  The workflows still run the newest check.
- A release workflow runs one more short job before it builds.
- The maintainer's checkout has to hold the tag with no added files, not
  only no changed ones, and no ignored file outside the folders named above.
- Publishing downloads the draft a second time, the image included.
- `release.ps1` changed, so [`releasing.md`](../releasing.md) asks for a
  dry run before the next release: `v0.1.0-rc7`.

## Rejected alternatives

- **Keep running the default branch's copy on the maintainer's machine, from
  a commit the maintainer names.** The maintainer would then read two
  commits for one release, and the tag's own `release.ps1` still decides
  which copy runs. The tag is what was reviewed and signed.
- **Run the check inside the build job, before the token is used.** A step
  can change files that later steps in the same job read. A job of its own
  shares nothing with the build but its result.
- **Check the published release after the fact only.** `reproduce.yml` does,
  but once a release is published it cannot change. A wrong file found then
  stays public under the signature.
- **Leave ignored files alone.** This record did at first, for files "the
  build does not read". It does read some: `rootwelld` embeds whole folders
  of pages, and `cmd`, which `release.ps1` used, ran an ignored `git.exe` that
  lay in the checkout (ADR 0115).

## Verified by

- `scripts/test-release-script.sh` runs `release.ps1` in a throwaway
  repository with throwaway keys and a stand-in for `gh`. The default branch
  there has moved on with a copy of the check that passes the tag and
  leaves a mark when it runs.
  - An added file and a changed file each stop it before anything runs.
  - The tag's own check runs, and the mark is never left.
  - On Windows, where a release is signed, two more cases run: a file added
    while it runs stops it before the rebuild, and nothing is signed; a
    draft that matches is rebuilt, compared and signed, and the signature
    verifies for Rootwell releases. Elsewhere the script says it skips
    them.
  - Run against `release.ps1` as it was, five of its checks fail.
- `scripts/check-release-workflows.mjs` reads what the test cannot run:
  - the `tag` jobs have no token and run the default branch's check;
  - every other job of a release workflow waits for them, reaches outside
    only in the lines the check writes down, and stops unless its checkout is
    the commit the tag job checked;
  - every tag match is preceded by the character check;
  - `release.ps1` reads no file of the default branch and asks git twice;
  - `build.sh` sets `GOWORK=off`.

  Each of the three workflows as they were fails it, and so do
  `release.ps1` as it was, `build.sh` without the line, a build job
  without the commit comparison, and a tag job that does not say its
  commit. The comparison itself, run in a throwaway repository, passes the
  same commit and stops on an empty or another one.
- `scripts/install-lines-test.sh` runs both install blocks in
  `bash -O failglob`, and in zsh where it is installed:
  - a good release reaches the install with its checked files;
  - a changed `install.sh` served without the image stops;
  - an `install.sh` changed after signing stops.

  With the pattern put back, the case without the image fails.
- The publish block was run in Windows PowerShell 5.1 with a stand-in for
  `gh`. A draft that matches is published. A draft with a file changed,
  added or missing, or without the signature, stays a draft. The block as
  it was published the first three.
- Go reads a `go.work` file in a folder above the checkout: `go env GOWORK`
  names it, and with `GOWORK=off` says `off`.
