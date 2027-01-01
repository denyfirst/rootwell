# Rootwell upgrades, rollback and release preparation

**Status:** the first release, `v0.1.0`, was published on 29 December 2026. The independent review a release needs
ran from 16 to 22 December 2026, and its findings are fixed or recorded
([`AUDIT-2026-12-16.md`](AUDIT-2026-12-16.md)). An AI review is not a guarantee:
a specialist's review still comes before Rootwell holds keys that matter
([`ENGINEERING.md`](ENGINEERING.md)).

The install and backup commands are in
[`CONTAINER-RECOVERY.md`](CONTAINER-RECOVERY.md). Releases are made as
[`releasing.md`](releasing.md) says, the same as Porch's (ADR 0094).

## Evidence CI produces today

- **Container volumes:**
  - HTTPS whose sign-in page verifies against Rootwell's own authority, over
    TLS 1.3;
  - a restart;
  - refusal of a busy writer;
  - offline maintenance with no network;
  - secret output kept out of Docker logs, and a setup code kept out of the
    server's log.
- **Upgrade drill:** the test binary of the protected base commit creates a
  synthetic volume; the candidate opens it and serves it. This proves
  compatibility between those two commits only. It does not restore a
  backup; `rootwelld restore` has its own tests.
- **Reproducible build:** two separate checkouts and build caches run the
  release's own `scripts/build.sh` on the same commit. Every file a release
  carries must match byte for byte: the offline tools, `rootwelld`, `rootwell-deliver`,
  the container image and its compose file. A changed or missing output fails
  the check.

None of this is a cross-version upgrade on a real host, a live CA or
Cloudflare test, or an independent audit.

## Dry runs and tests on a real host

[`STATUS.md`](STATUS.md) records each one. In short:

- **Fifteen dry runs of the release procedure**, on the tags `v0.1.0-rc1` to
  `v0.1.0-rc15`, which are not releases. Each time the workflow built the
  files and pushed the image, which read back anonymously from `ghcr.io` by
  its digest; the maintainer's rebuild on Windows made the same files, and
  only then was `SHA256SUMS` signed. The draft was deleted; the tag stays.
  `v0.1.0-rc6` was the first under the release checks the review of
  16 December added, `v0.1.0-rc7` the first with the signing script and the
  installer as that review left them, `v0.1.0-rc8` the first with the signing
  and build scripts as ADR 0122 left them, and `v0.1.0-rc9`, `v0.1.0-rc10` and
  `v0.1.0-rc15` the first with the signing script as ADR 0124, ADR 0125 and ADR
  0133 left it; `v0.1.0-rc11` to `v0.1.0-rc14` were made for the owner's test on a
  rented server. Since `v0.1.0` the build, the check of the list and the installer
  have changed, for `rootwell-deliver` belongs to a release now. A dry run with them,
  `v0.2.0-rc1`, is still to come.
- **Install, upgrade, going back and removal**, on a new Ubuntu machine on
  30 November 2026, from release builds signed with a throwaway key: the
  upgrade kept everything, going back restored the copy it made, Rootwell
  came back after a reboot, and removal left the machine clean. On the same
  machine, the install lines with the real release key then started
  `v0.1.0-rc1`, then `v0.1.0-rc2`, from the dry runs' signed files.
- **An upgrade from `v0.1.0-rc5` to `v0.1.0-rc7`** on the owner's test machine
  on 25 December, also cut half way, and left waiting for an image. All of it
  held. Going back did not work, and is fixed; CI now installs, upgrades and
  goes back on a real Docker with every change (ADR 0122).
- **The owner's own tests**, from zero on a clean machine, on `v0.1.0-rc2`
  to `v0.1.0-rc5`, using the pages as a new user would.
- **The owner's test on a rented server** with Debian 13 and its own Docker, on 27
  and 28 December, from `v0.1.0-rc10` to `v0.1.0-rc14`, with the guide's lines: the
  install, four upgrades, going back and up again, a reboot, removal, and a second
  install from nothing. The account and the certificate authority stayed the same
  through every upgrade, the way back and the reboot.

None of these is a backup restored after a real failure, or an upgrade
between two releases years apart.

## Before an upgrade

1. Record the running source commit and the binary or image ID. Keep the old
   image and its Compose file. A mutable `latest` tag is not a way back.
2. Download a backup from the Installation page, then sign out and stop the
   daemon ([`RECOVERY.md`](RECOVERY.md#backup)). Keep the key file and its
   recovery code; the backup carries neither.
3. Leave the live data directory untouched. Restore the backup into another
   empty directory with `rootwelld restore` and try the candidate there
   first.

## Checks on the restored candidate

| Page | Expected |
|---|---|
| HTTPS | The start prints the same authority fingerprint, and the browser shows no warning |
| Sign-in and Account | The account's password and a phone code sign in; a key download asks for a fresh code; sign-out works |
| Certificates | The same fingerprints, key status, bundles and notes |
| Expiry | Dates computed from the server's current clock |
| Inspect, Convert, Request | A synthetic file inspects and converts correctly, and a request is made |
| Backup | A new backup from the candidate's Installation page restores into another empty directory |

When every check passes, repeat on the original installation:

1. Download a new backup.
2. Stop the daemon.
3. Start the candidate.

## Rolling back

The safe way back has three parts:

- the old binary or image;
- the backup taken before the upgrade;
- **another empty data directory**.

Never give a volume the new version has written to the old binary.

Returning to a backup does not bring back anything done after it: imports,
notes, keys, and ACME or DNS results. Work already done at the CA or the DNS
provider is not undone by a disk rollback. Reconcile it with the provider
before acting again.

## Handing a candidate to an auditor

- the exact commit, its signature and every CI run for it;
- [`ENGINEERING.md`](ENGINEERING.md) and the threat models, including
  [`THREAT-MODEL.md`](THREAT-MODEL.md);
- [`SECURITY-INVARIANTS.md`](SECURITY-INVARIANTS.md);
- the sabotage, refusal, fuzz, race, reproducible-build and restore results;
- the known limits: one account, Linux only, HTTPS from Rootwell's own
  certificate authority on loopback and named LAN addresses, sessions of at
  most 8 hours, and no rollback detection.

Never include secrets, real backups, tokens, passwords, codes or private keys.
A release is not called audited while a material finding is open.
