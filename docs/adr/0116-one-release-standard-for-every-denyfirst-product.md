# ADR 0116: One release standard for every Denyfirst product

## Status

Accepted on 22 December 2026. It adds to
[ADR 0094](0094-releases-the-porch-way.md) and
[ADR 0108](0108-the-signing-machine-runs-only-the-tag.md), and changes nothing they decided.

## Context

Denyfirst's products now share one way to work on GitHub and one way to
release, and Rootwell's is the one the others copy. Rootwell was read against
it, rule by rule. The way a tag is checked, a draft is read, rebuilt and
signed, and a release is published and reproduced already held. These did not:

- **The build took the machine's own Go settings.** `GOAMD64`, `GOFLAGS`,
  `GOARM64` and `GOFIPS140`, set in a shell or kept by `go env -w`, change the
  bytes, and a newer Go on PATH was used in place of the one `go.mod` names.
  `release.ps1` would then refuse to sign, for a reason that looks like
  tampering.
- **Nothing in CI built or signed on Windows,** where the maintainer does
  both. `scripts/test-release-script.sh` skipped the rebuild and the signature
  everywhere but there, and nothing ran the block that makes a release public.
- **Two builds of one tag could run at once,** one from the push and one
  started by hand, and replace each other's draft half way.
- **A dropped download was not tried again.** The install lines printed `STOP`
  for a connection that broke once.
- **A tag was pushed from whatever folder the window was in.** On 22 December
  2026 a candidate's tag meant for Porch went into another product's
  repository, where it stays for ever.
- **The release was signed in the folder somebody works in.** `release.ps1`
  refuses files git ignores, and such a folder gathers them: old builds, logs,
  a key file for a test. They had to be moved aside on the day of a release.
- **Known vulnerabilities were looked for once a week.** One published on a
  Tuesday would have waited for six days.
- **The papers.** They said that taking over either party to a release yields
  nothing. That is true of the workflow. The maintainer's machine holds the
  key that signs commits and tags, a GitHub login that administers the
  repository, and the release key behind its passphrase. The contributing
  rules stood in a file only some tools look for.

## Decision

1. **`build.sh` sets every Go setting that decides the bytes** and reads
   neither the environment nor `go env -w` for them. The toolchain is the one
   `go.mod` names, whatever is on PATH.
2. **A CI job on Windows builds the release and compares it with the one built
   on Linux,** then runs `release.ps1` to its signature in Windows PowerShell,
   with throwaway keys, and the publish block of `docs/releasing.md` line by
   line, as it is pasted, against a stand-in for `gh`. Only the hash of the list
   of hashes crosses from one job to the other.
3. **One build of a tag at a time.** The second waits. None that has begun is
   cancelled: it could stop between deleting a draft and staging the next.
4. **The install lines ask for each file three times.** The check after them
   is the same: a part of a file, or a file that never came, still ends in
   `STOP`.
5. **`docs/releasing.md` says what each party is worth to an attacker,** and
   gains three steps: the scheduled checks run before a tag, the release key
   stays out of `ssh-agent`, and a published release is looked at from outside.
6. **The rules are in `CONTRIBUTING.md`,** where GitHub shows them to everybody.
   `AGENTS.md` is gone, and none of its rules is weaker.
7. **`release.ps1` lets a folder stay whose name begins with a dot,** `.github`
   apart, in place of a list of tools' folders. Go passes over such a folder,
   and `build.sh` reads what it copies by name.
8. **The statement that pushes a tag looks first.** It pushes only where a push
   goes to this repository on GitHub and nowhere else, whichever way its address
   is written, and only a tag on the commit GitHub's `main` is on,
   which it asks GitHub for. The maintainer no longer has to compare two hashes
   by eye. The first version asked the local `main`, and would have pushed a tag
   on a commit made there by mistake and never pushed.
9. **The release is signed in a folder of its own,** a worktree of the tag that
   holds the tag and nothing else, and goes away once `reproduce.yml` is green.
10. **`security-watch.yml` runs every night,** on `main` and on the newest
    release.

## Rejected alternatives

- **`curl --retry`.** By default it tries again after a time-out and some
  answers of the server, not after a connection that was reset, and the option
  for that is missing in older versions.
- **Hand the Linux build to the Windows job as an artifact.** That takes a
  third-party action. A hash is enough to say whether the bytes are the same,
  and both jobs print the list.
- **Refuse to build where such a setting is found.** The bytes would be right,
  but the maintainer would have to change their machine to release.

## Verified by

`scripts/test-reproducible-build.sh`, whose second build has such settings;
`scripts/install-lines-test.sh`, with a connection that drops for every file,
and twice for one; `scripts/test-release-script.sh`;
`scripts/test-publish-block.sh`, as Porch has one; `scripts/test-tag-push.sh`;
`scripts/check-release-workflows.mjs`; and the CI job "The same release bytes on
Windows, and a release script that signs". Each setting of `build.sh`, left to
the machine, changes the bytes or stops the build, and forty-four bent versions
of the lines, the workflows, `release.ps1`, the publish block, the push and the
signing folder all fail a test.
