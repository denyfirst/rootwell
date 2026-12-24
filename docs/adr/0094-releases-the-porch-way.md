# ADR 0094: Releases the Porch way

## Status

Accepted on 29 November 2026. It is the release half of Phase 3e in
PRODUCT-PLAN section 7. The owner asked for Rootwell's releases to be made
exactly as Porch's are, signed with the same Denyfirst release key, as
Keybash's will be. The install on a clean host, the other half of Phase 3e,
follows on this.
Amended on 22 December 2026 by
[ADR 0115](0115-what-the-second-re-review-changed.md): the number in the
install and verify lines is written before the release, not by the reader.
Amended on 24 December 2026 by
[ADR 0118](0118-the-public-roots-come-from-mozilla.md): the public roots are
Mozilla's list, not the Go image's.

## Context

Rootwell has never been released. The plan said `scripts/install.sh` would
install it from source under systemd, with upgrade and uninstall scripts, and
that releases would be signed and reproducible. It did not say who builds,
who signs, or how anybody checks either.

Porch already answers that, and has been releasing that way since August
2026: [docs/releasing.md](../releasing.md) and
[docs/verify.md](../verify.md) here are its procedure. Two parties make a
release and neither can do it alone. A workflow builds from the signed tag
on a machine the maintainer does not control, in a public log, and cannot
sign. The maintainer rebuilds on their own machine, signs the list of hashes
only if every byte matches, and publishes. After publication, another
workflow verifies the signature and rebuilds once more. A server runs the
release's container image by its digest, named in a compose file the
signature covers.

Rootwell already runs in a container in practice, with Docker Compose, a
read-only root, no capabilities and its key apart from its data; every
end-to-end test since 24 November ran that way.

## Decision

**The method is Porch's, file for file.**

- `.allowed_signers` and `scripts/release.ps1` are Porch's, byte for byte:
  the identity `releases@denyfirst.dev`, its Ed25519 key, and the script the
  maintainer already runs for Porch.
- `scripts/build.sh`, `.github/workflows/build-release.yml`,
  `.github/workflows/reproduce.yml`, `docs/releasing.md`, `docs/verify.md`
  and `internal/ociimage` are Porch's, with Rootwell's names and files.
- CI refuses a second copy of the build command and parses `release.ps1`, as
  Porch's does.

**What a release holds** (`scripts/build.sh`):

- `rootwell` and `rootwell-probe`, the offline tools, for Linux, macOS and
  Windows;
- `rootwelld` for Linux on amd64 and arm64;
- `rootwell-image_<tag>.tar`, the container image for both processors, and
  `docker-compose.yml`, which starts it by digest;
- `BUILD`, the record of how it was built, and `SHA256SUMS`, which lists
  everything and is the one file the maintainer signs.

Every program answers `--version` with the tag it was built from.

**The image** is written by `internal/ociimage`, not by Docker, so it
reproduces like the binaries: every entry sorted, owned by root, at a fixed
time. It holds `rootwelld`, the files `rootwelld` serves (taken by name, so
nothing else beside them can enter, as `.dockerignore` keeps the development
image), and the public roots. It starts as the Dockerfile's last stage does.

**The public roots** are `deploy/ca-certificates.crt`, the bundle the
Dockerfile's pinned Go image carries (Debian's `ca-certificates`). CI
compares the two, so moving the pin fails until the file moves with it.
Porch carries its own root stores because grading against them is its
product; Rootwell only needs the roots the development image already trusts.

**What differs from Porch,** and why:

- No fallback to the default branch's build script. Porch keeps one for a
  tag cut before its script existed; every Rootwell tag has its script.
- `GOTOOLCHAIN` is set from `go.mod` in the release workflows, as Rootwell's
  CI already does. The toolchain is the same one Porch's workflows fetch.
- The release workflow allows 60 minutes and its tests 40, because
  Rootwell's tests keep the production password and recovery-key iterations.
- No demonstration build: Rootwell has no public instance.

**The install changes with it.** A server runs the release's
`docker-compose.yml`, checked as `docs/verify.md` says, as Porch's servers
do. `scripts/install.sh`, `upgrade.sh` and `uninstall.sh` under systemd are
dropped from the plan. The container already keeps the boundary they would
have built: no shell, a read-only root, no capabilities, no network for the
maintenance commands. A second way to run Rootwell would be a second thing to
keep safe.

## Consequences

- Rootwell, Porch and Keybash have one release procedure and one key. A
  person who checks one checks them all the same way.
- Two builds, on Windows and on Linux, with an installed or a fetched
  toolchain, made the same 14 files on 29 November 2026. Porch measured the
  same on 2026-08-23.
- The image is published to `ghcr.io/denyfirst/rootwell`. The first push
  creates the package, which has to be made public before the release can
  name it (docs/releasing.md).
- The repository must refuse tag deletion and moves, or a signature over a
  tag says nothing about what was released.
- Nothing is released by this. The first tag waits for the clean-host
  install, the independent review of Phase 4 and the owner's go-ahead.

## Amendment, 30 November 2026: one install script

The owner asked for one set of lines that installs Docker and everything
else at once. Mohur's release already does that: the release carries
`install.sh` on the signed list, the install lines check the list and the
script, and only then run it as root. Rootwell does the same.

This `install.sh` is not the systemd one dropped above. It runs the same
container from the same checked compose file, so there is still one way to
run Rootwell. It only does what the lines would have asked a person to type:

- It installs Docker from the system's own packages, on Ubuntu 24.04 or later
  and Debian 13 or later, and only if `docker compose` is missing. It never
  adds anyone to the `docker` group.
- It makes the three private directories, makes the vault through the
  maintenance container (the recovery code is still shown once, and
  confirmed with `SAVED`), and starts the image the compose file names by
  digest. An image file is used only if it holds that digest.
- Run again with a newer version, it fetches the new image first, copies the
  vault into the backup directory, keeps the old compose file for going back,
  and starts the new release. It refuses an older release on a vault a newer
  one has opened.
- Every check comes before the first change.

A release now carries 15 files. `scripts/install-lines-test.sh` runs the
lines in `docs/install.md` as they are, against a build served from the
machine and signed with a throwaway key: a good release hands root exactly
the checked files, and a changed file, another key, another release's list,
no signature or a missing file stops before root is handed anything. The
reproducible build runs it on every pull request.

## Amendment, 16 December 2026: signed for Rootwell alone

The independent review before the first release found that the install
lines took any list the Denyfirst release key had signed. That key signs
Porch's and Mohur's releases too, with the same namespace, `file`. Porch's
published list names a `docker-compose.yml` and holds the text `_vX.Y.Z_`,
which was all the lines asked of a list, and `sha256sum --ignore-missing`
passes over a file the list does not name. Anybody able to upload to a
Rootwell release could have served Porch's genuine list and signature with
an `install.sh` of their own, and the lines would have handed it to root.

Now:

- Rootwell's lists are signed for the namespace
  `rootwell-release@denyfirst.dev`. `release.ps1` signs for it and no
  other; it is fixed in the script, not a parameter. The install lines,
  `verify.md` and `reproduce.yml` verify for it, so no other product's
  signature passes. One key still signs every product: a second key would
  be a second secret to keep, and the namespace does the separating.
- The lines require, line for line, the list's entries for `install.sh`,
  `docker-compose.yml` and `rootwell-image_${V}.tar`, as Mohur's do for
  its files. A list that does not name a file never vouches for it, and the
  image's line ties the list to the named release.
- `verify.md` writes the key out as the install lines do, instead of
  fetching it from the repository the release comes from.
- `install.sh` takes only `vX.Y.Z` and `vX.Y.Z-rcN`, and places a
  candidate before its release. It compared only `X.Y.Z` before, so it
  would have let a candidate open a vault its own release had opened.
  `release.ps1` takes the same two forms.

So `.allowed_signers` and `release.ps1` are no longer Porch's byte for byte:
the key's line in `.allowed_signers` names the namespace as well, and
`release.ps1` signs for it. The key and the identity are unchanged.

Nothing published was signed for `file`: every dry run's draft was deleted
unpublished.

## Amendment, 16 December 2026: the tag and the list, checked the same way everywhere

The same review found the steps around the signature looser than the
signature:

- `release.ps1` skipped list lines it could not read and trimmed names, so
  it would have signed a list that left `install.sh` out, or named a file
  with a space after it.
- The comparison, the one step that rebuilds the bytes being signed, was
  optional and off by default.
- `release.ps1` also accepted a build script from the default branch, not
  only the tag's.
- Nothing checked that a release tag was signed, or on the default branch.
  Anyone able to push could tag any commit and have the workflow stage a
  draft.

Now two scripts hold these checks, each tested by its own test in CI, and
every step that builds, signs or reproduces runs them:

- `scripts/check-release-tag.sh`: a release name, an annotated tag carrying
  that same name (a signed tag cannot be pushed again under another), a
  signature by a key in the default branch's `.github/commit-signers`, and
  a commit on the default branch. `build-release.yml` and `reproduce.yml`
  run the default branch's copy of it: a tag must not bring the script that
  decides whether it is trusted. Since
  [ADR 0108](0108-the-signing-machine-runs-only-the-tag.md) they run it in a
  job of its own that holds no token, and `release.ps1` runs the tag's own
  copy, so nothing of the default branch runs where the key is. On a tag push the workflow
  itself is the tag's, so there it catches mistakes and records what was
  checked; the tag ruleset is what stops anybody else.
- `scripts/check-release-list.sh`: every line in sha256sum's own form,
  nothing listed twice, the release's own files named, every other name
  carrying the release's version, nothing in the folder off the list, every
  file there with its hash. `release.ps1` runs it on the draft, and
  `reproduce.yml` on every published file, not only the list.

`release.ps1` needs the tag checked out with nothing changed or added
(ADR 0108), takes the
build script only from the tag, always rebuilds and compares (`-Compare` is
accepted and changes nothing), and stops if `.allowed_signers` is missing.

The install lines compare the list's names as plain text with `awk`, each
exactly once, instead of by a regular expression in which a version's dots
match any character. That came from the same finding's work on Porch, as did
the install-lines test of a list that names only the key file the lines
write themselves.

Two repository settings back this up. They were turned on the same day, at
the owner's word: only an administrator can create a `v*` tag, and a
published release is immutable. The creation rule is a ruleset of its own,
beside the one that forbids everyone to move or delete a release tag: a
bypass applies to every rule in its ruleset, so the administrators' bypass
in a shared one would let them move release tags too.

The dry run on `v0.1.0-rc6`, the same day, was the first under these
checks, and passed: both the workflow and `release.ps1` accepted the tag,
the list held exactly the draft's 16 files, the rebuild matched, and
GitHub's record of the tag push shows only the creation rule needing the
administrator's bypass.
