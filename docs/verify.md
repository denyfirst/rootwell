# Verifying a release

This is how every Rootwell release is checked, from the first one, `v0.1.0`. It
is the same procedure as Porch's (ADR 0094), with the same key.

Two questions are worth asking about a binary or an image you are about to
run, and they are different questions.

**Did this come from the maintainer?** Answered by the signature.

**Does it correspond to the source you can read?** Answered by rebuilding it,
or by trusting the workflow in this repository that rebuilds every release on
a machine the maintainer does not control.

Neither question is answered by downloading over HTTPS. TLS tells you the file
came from GitHub, and GitHub is not the party you need to trust.

---

## Check the signature

Every release carries `SHA256SUMS`, listing the SHA-256 of each file, and
`SHA256SUMS.sig`, an OpenSSH signature over that list. Only the list is
signed: one verification then covers every file, and the list itself is the
record of what was released.

`ssh-keygen` ships with OpenSSH, so nothing needs installing.

```sh
# The release you are checking, as its tag. Every command below reads it.
V=v0.1.0

# The public key that signs releases, written out rather than fetched: a key
# fetched from GitHub comes from the same place as the release.
echo 'releases@denyfirst.dev ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR' > allowed_signers

# The list and its signature, from the release.
curl -fsSLO "https://github.com/denyfirst/rootwell/releases/download/${V}/SHA256SUMS"
curl -fsSLO "https://github.com/denyfirst/rootwell/releases/download/${V}/SHA256SUMS.sig"

ssh-keygen -Y verify \
  -f allowed_signers \
  -I releases@denyfirst.dev \
  -n rootwell-release@denyfirst.dev \
  -s SHA256SUMS.sig \
  < SHA256SUMS
```

A pass prints:

```
Good "rootwell-release@denyfirst.dev" signature for releases@denyfirst.dev with ED25519 key SHA256:ut6bginhZ4lZINMSXNDv3vJ6fyvmDHhtnoBJH0/Nr9Y
```

Anything else means stop. A missing signature, a key that does not match, or a
modified list are all the same answer.

Every Rootwell release is signed for `rootwell-release@denyfirst.dev`. No
release was ever published signed for `file`, the namespace Denyfirst's
products once shared, so there is no older release to check another way.

### About the key

It is Denyfirst's release key, the one that signs Porch's releases too. Each
product signs for itself: Rootwell's lists are signed for
`rootwell-release@denyfirst.dev` alone, so a signature over another
product's list never passes the check above. The same key is in
`.allowed_signers` in this repository.

The key above and this page come from the same place. Before the first time you
rely on them, compare the `SHA256:` fingerprint a pass prints with the one on
<https://denyfirst.dev>, which GitHub does not serve. If the two differ,
trust neither, and install nothing.

The signing key is not the key used to push to GitHub. They are separate so
that losing one does not cost the other, and so that compromising the GitHub
account does not yield the ability to sign a release.

That separation is the reason this signature is worth checking. If the key
lived in GitHub's secrets, anyone who took the account could sign whatever
they liked, and the signature would confirm only that the attacker had access.

---

## Check a file against the list

```sh
curl -fsSLO "https://github.com/denyfirst/rootwell/releases/download/${V}/rootwell_${V}_linux_amd64"

sha256sum --ignore-missing -c SHA256SUMS
```

On macOS, `shasum -a 256 --ignore-missing -c SHA256SUMS`. Every file it
prints must say `OK`; a file it does not print was not downloaded.

**A server needs two files from the release:** `install.sh`, which installs
and upgrades it, and `docker-compose.yml`, which names the release's
container image by its digest. Docker fetches the image from
`ghcr.io/denyfirst/rootwell` by that digest, and a digest is the image's own
SHA-256: Docker refuses any bytes that do not hash to it, so a registry
cannot hand over anything else under that name. The install lines in
[`install.md`](install.md) check both against the list, as above, before
root runs either.

`rootwell-image_<version>.tar` in the release is the same image, for a
machine that should not reach a registry: `docker load -i
rootwell-image_<version>.tar` puts it where the compose file finds it by
digest. Docker has to keep its images in containerd's store for that, which
[`install.md`](install.md#the-store-docker-keeps-images-in) describes. The
reproduction workflow rebuilds the archive from the tagged
source, compares it, and then reads the image back from `ghcr.io`
anonymously and fails unless every byte is the one the release signed.

On Windows:

```powershell
$V = "v0.1.0"
(Get-FileHash -Algorithm SHA256 ".\rootwell_${V}_windows_amd64.exe").Hash.ToLower()
```

and compare that line against `SHA256SUMS` by eye.

---

## Rebuild it yourself

The signature says the maintainer produced the file. Rebuilding says the file
is what the source produces, which is the question that matters if you are
worried about the maintainer's account rather than about a download being
tampered with in transit.

Builds are reproducible. `-trimpath` removes local paths, `CGO_ENABLED=0`
removes the host C toolchain, `-buildvcs=false` keeps the embedded version
stamp from varying with how the tree was fetched, and the image is written
byte by byte with every time fixed.

**Run the release's own build script rather than a command copied off this
page.** The flags are part of what the hash covers, and a second copy of them
in a document is free to drift away from the one that made the release:
Porch's page once carried such a copy, and it produced a different hash from
the release, on the correct source, with the correct compiler, for everyone
who followed it. There is one copy of the build command, in
`scripts/build.sh`, used by the release workflow, by the reproduction
workflow, by the signing script and by the instructions below. CI fails if a
second one appears.

```sh
git clone https://github.com/denyfirst/rootwell
cd rootwell
git checkout "${V}"

# BUILD, from the release, records what produced it: the Go version and the
# SHA-256 of the build script that ran. A different compiler produces
# different bytes from identical source, and so does a different script.
# Check both before concluding anything from a mismatch.
cat /path/to/downloaded/BUILD

go version                      # Go fetches the toolchain go.mod names
sha256sum scripts/build.sh      # must match the buildscript line

# Through bash rather than as a program. Builds every file in the release,
# which is what the workflow does.
bash scripts/build.sh "${V}" dist

sha256sum dist/*
```

Every hash should match its line in `SHA256SUMS`. Pass the tag exactly as it
is written on the release: the version is linked into each program, so
building `v0.1.0` as `0.1.0` produces different bytes, correctly. If a hash
does not match, and both the toolchain and the script hash do, that is worth
reporting through the process in `SECURITY.md`.

On Windows, use the bash that ships with Git for Windows. Its installer puts
`cmd\` on PATH and not `bin\`, so `bash` is usually at
`C:\Program Files\Git\bin\bash.exe`. Do not translate the script into
PowerShell — a translation is a second copy of the command.

`BUILD` is itself listed inside `SHA256SUMS`, so the signature checked above
covers it. While the provenance record sat outside the signed list, anyone
able to replace a release asset could also write the explanation for why it
no longer matched.

The `Reproduce` workflow in this repository does this automatically after
every release, on a GitHub runner. Its result is public, so the check exists
whether or not anyone runs it by hand.

---

## Ask a program what it is

```sh
./rootwell --version
```

```
rootwell v0.1.0
```

`rootwelld --version`, `rootwell-probe --version` and `rootwell-deliver --version`
answer the same way, and with `--licences` each of the four prints the licence of Rootwell and those of what it
is built from. A
program that says `development` was built some other way — most likely by
`go build` from a checkout, which is a perfectly good thing to be, and is not
a release.

The version is linked into the program rather than read from the file name,
so it is covered by the hash in `SHA256SUMS`. Renaming the file does not
change what it says about itself.

---

## What none of this covers

Verification confirms the files match the source. It does not confirm the
source is correct: a signed, reproducible build of a subtly wrong check is
still wrong. [`SECURITY-INVARIANTS.md`](SECURITY-INVARIANTS.md) states what
Rootwell guarantees and which test protects each guarantee.
[`AUDIT-2026-12-16.md`](AUDIT-2026-12-16.md) says what the review before the
first release found, what came after it, and what nobody looked at. AI reviewers
did it; no person has audited Rootwell. Those are the parts worth reading if you
intend to rely on it.
