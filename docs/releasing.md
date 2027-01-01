# Cutting a release

The maintainer's procedure, the same for every Denyfirst product (ADR 0094,
ADR 0116). Two parties make a release: a workflow builds from the tagged
source on a machine the maintainer does not control, in a public log, and
cannot sign; the maintainer signs on their own machine and does not build.
Do not collapse the two because one is inconvenient.

The two are not worth the same to an attacker. Whoever takes over the
workflow gets nothing signed. The maintainer's machine holds the key that
signs commits and tags, a GitHub login that administers this repository, and
the release key behind its passphrase. Whoever controls it while that
passphrase is typed can sign what they like, though not in secret:
`reproduce.yml` rebuilds every release in public.

Every step below is in Porch's procedure because skipping it has already gone
wrong once there.

**The first release is `v0.1.0`.** The install on a clean host (Phase 3e) and the
review (Phase 4) came before it, and the dry run on `v0.1.0-rc15` passed with the
scripts as they were then. They have changed since: before `v0.2.0` comes a dry run
on `v0.2.0-rc1`.

---

## Landing a change

**Act inside the branch check, not after printing it.** A failed
`git switch -c` leaves you on `main`:

```powershell
$branch = 'topic/rootwell-thing-2026-01-01'
git switch -c $branch main

if ((git branch --show-current) -eq $branch) {
  git apply "$env:USERPROFILE\Downloads\thing.patch"
} else {
  Write-Host 'STOP: not on the branch, nothing applied' -ForegroundColor Red
}
```

```powershell
if ((git branch --show-current) -eq $branch) {
  git commit -S -m "What changed" -m "Why"
} else {
  Write-Host 'STOP: not on the branch, nothing committed' -ForegroundColor Red
}
```

**Stage by name, and read the index before and after.** `git add -A` has
swept logs and a patch file into commits on `main`.

```powershell
git status --short
git add docs/releasing.md internal/ociimage/rootwell.go
git status --short
```

**A commit message carries the reason for the change, and nothing else.** No
attribution trailers, no session, tool or account identifiers, no link a
reader of this repository cannot follow. A message is public and permanent.
So are a branch's name and a pull request's description: the branch name is
written into the merge commit for ever.

**Write diagnostic output outside the repository:**

```powershell
gh run view $id --log | Out-File -Encoding utf8 "$env:TEMP\run.log"
```

**Merge commits only, once the checks are green.** Auto-merge is off on
purpose.

```powershell
gh pr checks --watch
gh pr merge --merge
```

Straight after `gh pr create`, `gh pr checks --watch` reports that no checks
exist and exits, because none is queued yet. Wait a few seconds.

**After the merge, read how CI ended on `main`,** before the next change. It
runs there again, on the merge commit, and nobody is waiting for it:
Keybash's `main` was red for two days in December 2026 while every pull
request was green. Nothing printed means that it still runs, or never
started. Anything but `success` is found out and fixed first. While anything
that runs on `main` by itself is red, an issue called "A check on main is not
green" is open as well (`main-checks.yml`, ADR 0123).

```powershell
git checkout main
git pull
gh run list --workflow ci.yml --branch main --event push --commit "$(git rev-parse HEAD)" --limit 1 --json conclusion --jq '.[].conclusion'
```

---

## Before the first time

- **The signing key**, the one Porch's releases use, separate from the key
  that pushes to GitHub, at
  `%USERPROFILE%\.ssh\id_ed25519_denyfirst_release` or wherever `-SigningKey`
  points. Its public half is in `.allowed_signers`. It is never a GitHub
  secret. It has a passphrase and is never added to `ssh-agent`: any program
  that runs as the same user could sign with a key loaded there.
- **`gh`**, signed in as somebody who can edit releases.
- **Go**, any recent version: `go.mod` names the toolchain and Go fetches it,
  which is what makes a build on Windows match the runner's.
- **The image's package, public.** The workflow pushes
  `ghcr.io/denyfirst/rootwell` by digest and reads it back anonymously; if
  GitHub created the package private, make it public, link it to this
  repository, and run the workflow again for the same tag.
- **Tags that nobody can delete or move, and that only an administrator
  can create**: two tag rulesets on this repository. "Released tags are
  immutable" restricts updates and deletions of `v*`, with no bypass at all.
  "Only admins create release tags" restricts creations, for every name, with
  Repository admin allowed through. They are separate because a bypass applies to
  every rule in its ruleset: one ruleset with the admin bypass would let
  an administrator move a release tag too. Without the first, a signature
  over a tag says nothing about what was released; without the second,
  anybody able to push could start a release build.
- **Immutable releases**, in the repository's settings: once published, a
  release's files and tag never change, so the signature covers exactly
  what users download. A draft can still be changed and deleted.
- **`bash`**: the script checks the tag and the list, and rebuilds, with
  it. Git for Windows ships one.
- **A way to run the script.** Windows refuses script files by default. Run it
  in a child process instead of changing the machine's policy:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.1.0
```

---

## The dry run

Once, on a tag you are not releasing, before the first release and after any
change to `release.ps1`, `build.sh` or the `check-release-*.sh` scripts, and
with no pull request open against `main`:

```powershell
git checkout main
git pull
$commit = git rev-parse HEAD
git tag -s v0.1.0-rc1 -m "Dry run of the release procedure. Not a release." $commit
if ("$(git remote get-url --push --all origin)" -notmatch '^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)denyfirst/rootwell(\.git)?$') {
Write-Host "STOP: this is not rootwell's repository; nothing was pushed. Take the tag away here: git tag -d v0.1.0-rc1"
} elseif ("$(git ls-remote origin refs/heads/main)" -cne "$(git rev-parse 'v0.1.0-rc1^{commit}')`trefs/heads/main") {
Write-Host "STOP: v0.1.0-rc1 is not on the commit GitHub's main is on; nothing was pushed. Take the tag away here: git tag -d v0.1.0-rc1"
} elseif ("$(gh run list -R denyfirst/rootwell --workflow ci.yml --branch main --event push --commit (git rev-parse 'v0.1.0-rc1^{commit}') --limit 1 --json conclusion --jq '.[].conclusion')" -cne 'success') {
Write-Host "STOP: CI on main has not said success for the commit of v0.1.0-rc1; nothing was pushed. If it still runs, wait and paste this statement again; else take the tag away here: git tag -d v0.1.0-rc1"
} elseif ("$(git rev-parse 'v0.1.0-rc1^{commit}')" -cne $commit) {
Write-Host "STOP: v0.1.0-rc1 is not on the commit it was to be made on in this window; nothing was pushed. Take the tag away here, and begin again where it is made: git tag -d v0.1.0-rc1"
} elseif ("$(gh pr list -R denyfirst/rootwell --state open --base main --limit 1 --json number --jq length)" -cne '0') {
Write-Host "STOP: a pull request is open against main, or GitHub did not say; nothing was pushed. Close it and paste this statement again, or merge it, take the tag away here and begin again: git tag -d v0.1.0-rc1"
} else { git push origin v0.1.0-rc1 }
do { Start-Sleep 5; $id = gh run list --workflow=build-release.yml --limit 1 --branch v0.1.0-rc1 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
git worktree add --detach ..\rootwell-release v0.1.0-rc1
Set-Location ..\rootwell-release
powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.1.0-rc1
```

The tags `v0.1.0-rc1` to `v0.1.0-rc15` are used. A dry run is numbered after the
release it is for: the next one is `v0.2.0-rc1`, and that goes into every line above.
A further `v0.1.0-rc` would count as older than `v0.1.0`, and `install.sh` would refuse
to put it over that. After a `STOP`, end the wait for a build
with Ctrl+C: there will be none. A dry run's tag waits for CI and not for the
scheduled checks, which a release's does.

Stop there: do not upload or publish. Tags cannot be deleted or moved, so the
`-rc1` tag stays for ever; that is the rule working. Delete the draft, without
`--cleanup-tag`, and the folder:

```powershell
Set-Location ..\rootwell
gh release delete v0.1.0-rc1 --yes
git worktree remove ..\rootwell-release
```

---

## The release

First a pull request that names the release on the pages people paste from:
both `V=` lines of `docs/install.md`, the one of `docs/verify.md`, and what
those pages say about the newest release. The tag check refuses a release
whose own pages name another one, or none; a dry run's tag may stand on any.
Between that merge and the publish, the lines on `main` print `STOP`: there is
nothing to download yet.

```powershell
git checkout main
git pull

# Every line here has to say V=v0.1.0. Another number is a stop: the tag
# check would refuse the tag, and the tag exists for ever.
Select-String -Path docs\install.md, docs\verify.md -Pattern '^V=' | ForEach-Object { $_.Line }

# The scheduled checks, on this commit and not on yesterday's. The statement
# that makes the tag takes none older than a day, and waits for the first two.
# The third says which versions are behind, in an issue: that stops nothing, so
# read it and decide.
gh workflow run security-watch.yml
gh workflow run fuzz.yml
gh workflow run versions.yml

# Nothing may be waiting. Any output here is a stop: Porch has three times
# cut a release one merge early. The statement that pushes the tag asks again,
# and the build workflow refuses such a tag as well, but by then the tag exists
# for ever and the cure is the next number.
gh pr list --state open

git log --oneline -1              # the commit this will release

# No tag while a check on this commit is not green: CI and CodeQL after the
# merge, and from the last day known vulnerabilities, the public roots and every
# fuzz target. It waits for what still runs, about twenty minutes and forty at
# most, and names what is red. The commit is kept, so the tag goes on the one
# that was asked about even if this folder moves on meanwhile.
if (($commit = git rev-parse HEAD) -and "$(git -c 'alias.checks=!sh scripts/main-checks.sh' checks $commit)" -ceq 'green') {
git tag -s v0.1.0 -m "rootwell v0.1.0" $commit
} else { $commit = 'none'; Write-Host 'STOP: a check on main is not green, or gave no answer; no tag was made' }

# Pushed only from this repository, and only on the commit GitHub's main is
# on, asked at this moment, once CI has passed it there: a pushed tag stays
# for ever. On 22 December 2026 a tag meant for Porch went into another
# product's repository, because the window was open in its folder. The local
# main is not asked: a commit made on it by mistake is on no branch of GitHub,
# and git pull does not say so.
# A tag that is there already means either that this version is released or
# that something older than you think is about to be: cut the next number.
if ("$(git remote get-url --push --all origin)" -notmatch '^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)denyfirst/rootwell(\.git)?$') {
Write-Host "STOP: this is not rootwell's repository; nothing was pushed. Take the tag away here: git tag -d v0.1.0"
} elseif ("$(git ls-remote origin refs/heads/main)" -cne "$(git rev-parse 'v0.1.0^{commit}')`trefs/heads/main") {
Write-Host "STOP: v0.1.0 is not on the commit GitHub's main is on; nothing was pushed. Take the tag away here: git tag -d v0.1.0"
} elseif ("$(gh run list -R denyfirst/rootwell --workflow ci.yml --branch main --event push --commit (git rev-parse 'v0.1.0^{commit}') --limit 1 --json conclusion --jq '.[].conclusion')" -cne 'success') {
Write-Host "STOP: CI on main has not said success for the commit of v0.1.0; nothing was pushed. If it still runs, wait and paste this statement again; else take the tag away here: git tag -d v0.1.0"
} elseif ("$(git rev-parse 'v0.1.0^{commit}')" -cne $commit) {
Write-Host "STOP: v0.1.0 is not on the commit it was to be made on in this window; nothing was pushed. Take the tag away here, and begin again where it is made: git tag -d v0.1.0"
} elseif ("$(gh pr list -R denyfirst/rootwell --state open --base main --limit 1 --json number --jq length)" -cne '0') {
Write-Host "STOP: a pull request is open against main, or GitHub did not say; nothing was pushed. Close it and paste this statement again, or merge it, take the tag away here and begin again: git tag -d v0.1.0"
} else { git push origin v0.1.0 }
do { Start-Sleep 5; $id = gh run list --workflow=build-release.yml --limit 1 --branch v0.1.0 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
```

After a `STOP`, end the wait for a build with Ctrl+C. Where no tag was made, the
push says so and pushes nothing, and a tag left from an earlier try is not
pushed either. Both statements belong in one window: the second one knows from
the first which commit was asked about. Find out why the check is red. One that
failed for a reason outside the code, such as a network, is started again, and
the statement pasted again: the newest answer counts. A known vulnerability in the
release before this one stops nothing, since this one is its cure.

CI runs both statements as they are written here: the one that makes the tag
against a stand-in for GitHub (`scripts/test-main-checks.sh`), the one that
pushes it from this repository and from others (`scripts/test-tag-push.sh`).
CodeQL is read there too, and has to be switched on. That says that it looked, not
that it found nothing: before a release, see on the repository's **Security** page
that no alert is open.

Always give `gh run watch` the run's id; without one it opens a menu. The run
can wait in GitHub's queue for several minutes, with one job listed and no
steps. That is no error: do not push the tag again, and do not cancel it.

The workflow builds every artifact, runs `go vet`, `go test` and
`govulncheck` against the tagged source, pushes the image by digest and reads
it back anonymously, writes `SHA256SUMS` and `BUILD`, and leaves a **draft**
release nobody else can see. To rebuild after a failure:

```powershell
gh workflow run build-release.yml -f tag=v0.1.0
```

GitHub lists a build started by hand under `main` and not under its tag. To find
it, put `--event workflow_dispatch` in place of `--branch v0.1.0` in the lines here.

If the build stopped because a pull request was open against main, read
which one it names:

- **One this release needs:** merge it, then cut the next number. The tag
  holds none of it, and it cannot be moved.
- **One it does not need,** such as a pull request someone opened from a
  fork after you checked: the tag is on the source you meant. Close the
  pull request if it is not wanted, and run the build by hand as above. A
  build started by hand skips only that check.

Check that both gate steps ran:

```powershell
$id = gh run list --workflow=build-release.yml --limit 1 --branch v0.1.0 --json databaseId --jq '.[].databaseId'
gh run view $id --log | Select-String "Refuse to stage"
```

### Sign

In a folder of its own, beside the one you work in:

```powershell
git worktree add --detach ..\rootwell-release v0.1.0
Set-Location ..\rootwell-release
powershell.exe -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Tag v0.1.0
```

A folder somebody works in gathers files git ignores, such as old builds and
logs, and the script refuses it. This one holds the tag and nothing else. If it
is there already, from another tag, the script refuses that too: remove it
with the lines under "Publish" and begin again.

The script needs the tag checked out, with nothing changed or added, and
asks git again before it rebuilds. Files git ignores count too, since the
build could read them. Only what lies in `dist`, `dist-local`, `bin`,
`scratch`, `tmp`, `local` and a folder whose name begins with a dot, `.github`
apart, may stay, and the browser engine a development build left.

It checks the tag first, with the tag's own `scripts/check-release-tag.sh`:
signed by a key in the default branch's `.github/commit-signers`, carrying its
own name, on the default branch and, for a release, named by its own pages.
The default branch's signers and history are read as data; none of its files
runs here, on the machine that holds the key (ADR 0108).
It reads `SHA256SUMS` line by line against the draft's files: each listed
once with its hash, the release's own files named, nothing in the draft off
the list, and `BUILD` exactly the eight lines the workflow writes. Then it
rebuilds every artifact from the checked-out tag and compares, the image and
the compose file included. All of this always runs;
`-Compare`, which made the comparison optional, is accepted and changes
nothing. **Expect every artifact to match,
on Windows too.** If the Go on your PATH is the version `go.mod` names, the
build uses the installed `GOROOT`; read the `goroot` line in `BUILD` before
treating a difference as anything else.

Any difference refuses the signature, and so does anything else the script
does not accept. It says why and signs nothing. Do not work around it.

### Publish

The notes go on before the release is published, or the draft's "not signed
yet" text goes public. Still in `..\rootwell-release`, write them to
`NOTES.md`, then:

```powershell
$dir = 'dist\v0.1.0'; $sig = 'dist\v0.1.0\SHA256SUMS.sig'; $got = Join-Path $env:TEMP ('release-' + [guid]::NewGuid())
if (-not (Test-Path NOTES.md)) { Write-Host 'STOP: NOTES.md does not exist; nothing was uploaded' } elseif (Test-Path $sig) {
gh release upload v0.1.0 dist\v0.1.0\SHA256SUMS.sig --clobber
gh release edit v0.1.0 --notes-file NOTES.md
$body = (gh release view v0.1.0 --json body --jq .body) -join "`n"
$noted = ($body.Length -gt 0) -and ($body -notmatch 'no signature yet')
gh release download v0.1.0 --dir $got
$mine = @(Get-ChildItem -Force -File $dir | ForEach-Object { $_.Name + ' ' + (Get-FileHash $_.FullName).Hash } | Sort-Object) -join "`n"
$theirs = @(Get-ChildItem -Force -File $got -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ' ' + (Get-FileHash $_.FullName).Hash } | Sort-Object) -join "`n"
$ok = ($mine -match 'SHA256SUMS\.sig ') -and ($theirs -ceq $mine)
Remove-Item -Recurse -Force $got -ErrorAction SilentlyContinue
if ($ok -and $noted) {
gh release edit v0.1.0 --draft=false
Remove-Item NOTES.md
} elseif (-not $noted) { Write-Host 'STOP: the notes are not on the release; it stays a draft' } else { Write-Host 'STOP: the draft does not hold exactly the files release.ps1 checked and signed; it stays a draft' }
} else { Write-Host "STOP: $sig does not exist, so release.ps1 signed nothing; nothing was uploaded" }
```

The signature comes from the directory named for the tag, which only
`release.ps1` writes, so a signature made for another tag cannot be uploaded.

CI pastes the block into Windows PowerShell line by line, against a stand-in
for `gh` and a draft in every state it can be in
(`scripts/test-publish-block.sh`).

The block is one statement. PowerShell reads it to the last brace before it
runs any of it, so no step that fails can be followed by the publish, and the
release is published only once everything downloaded back from it is, by name
and hash, exactly what `release.ps1` left in `dist\v0.1.0`: the files it
checked against the list and rebuilt, and the signature it made, with nothing
missing and nothing added. Until it is published a draft can still change:
the build workflow run again, or anyone who can write to the repository, can
replace a file on it, and the signed list would no longer say what goes
public. Immutable releases fix the files only from the publish on. The notes
read back from it must not be the draft's either.
That holds only while every `elseif` and `else` sits on the line its brace
closes: pasted into a PowerShell window, an `if` runs as soon as its brace
closes at the end of a line, and an `elseif` on the next line is a command of
its own that does not exist. Porch learned each of these by publishing a
release without its signature or its notes.

Publication starts `reproduce.yml`: it verifies the signature, checks the tag
and the default branch trust the same keys, rebuilds on a runner, compares,
and reads the image back from the registry. Watch the run for this tag, not
the newest run:

```powershell
do { Start-Sleep 5; $id = gh run list --workflow=reproduce.yml --limit 1 --branch v0.1.0 --json databaseId --jq '.[].databaseId' } until ($id)
gh run watch $id
```

Runs are found by `--branch` and the tag, never by a `jq` filter with quotes
in it, which Windows PowerShell 5.1 strips. `.[].databaseId`, not
`.[0].databaseId`, which prints `null` before the run exists.

Nobody is told of a release, and no server gets it, before that run is green.
Then the folder can go:

```powershell
Set-Location ..\rootwell
git worktree remove ..\rootwell-release
```

`Permission denied` means that a window was opened in that folder. Close it, and
delete the empty folder that is left.

### Afterwards

Release notes say what an upgrader has to be told. `--notes-file` is read
from the current directory; check the published page, not that the command
ran. `NOTES.md` is UTF-8 without a byte-order mark.

Then look at the release as a stranger would, from an empty folder that is
deleted after, with what `docs/verify.md` says: the signature, every file
against the list, `BUILD`'s tag and commit, the tag's own signature
(`git verify-tag`), the image's digest, both runs, and the notes on the page.

If something is wrong after publishing, make the next number. A published
release and its tag never change.

---

## What each step is for

| Step | What it establishes |
|---|---|
| The look before the tag | Everything that runs on `main` by itself passed on this very commit |
| Signed tag | Which commit is being released, and by whom |
| Public build | The binaries and the image correspond to that commit, in a log anyone can read |
| Gates in the workflow | That commit passes its own tests and carries no known reachable vulnerability |
| `release.ps1` checks | It runs only the tag's own files, from a checkout with nothing changed or added; the tag is the maintainer's, signed and on the default branch; the build record names this tag, this commit and the tag's own build script; the list says exactly what the draft holds; every file rebuilds here to the same bytes |
| The signature | The list of hashes came from the key in `.allowed_signers` |
| The publish block | What goes public is exactly what `release.ps1` checked and signed for |
| `reproduce.yml` | Someone other than the maintainer can rebuild the same bytes, the tag and the release are signed, every published file is on the signed list, and the registry serves the signed image |

No one of these is enough alone.

---

## Repository settings this depends on

- **Merge commits only.** Squash and rebase merging are disabled: a rebase
  cannot keep a commit signature, and GitHub does not re-sign.
- **Every CI job that always runs is a required check of `main`.** One that
  is not named there can fail and still be merged.
- **Nobody can delete or move a `v*` tag, and only an administrator can
  create a tag of any name**, in two separate rulesets, because a bypass applies
  to every rule in its ruleset. Otherwise a signature over a tag says nothing
  about what was released, and anybody able to push could start a release
  build. A tag called `main` could also be taken for the branch.
- **Immutable releases.** A published release's files and tag never change.
- The creation rule and immutable releases were turned on for Rootwell on
  16 December 2026, after the review; the rule against moving or deleting
  a tag dates from 21 September 2026. The creation rule covers every name, not
  `v*` alone, since 27 December 2026.
