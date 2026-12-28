# ADR 0105: SSH forwarding for one account, and a restore that opens every record

## Status

Accepted on 18 December 2026, for findings E-F6 and A-F5 of the independent
review of 16 December, and for the parts of A-F1, A-F6 and reviewer A's
notes on the documents that the recovery guides answer. It amends the
install script of [ADR 0094](0094-releases-the-porch-way.md) and the backup
and restore of [ADR 0088](0088-keybash-foundation.md).
[ADR 0120](0120-a-check-waits-in-line-and-the-ssh-help-has-no-gaps.md) adds what
`install.sh` says where SSH does not answer or takes no files of its own.

**Note, 27 December 2026.** [ADR 0125](0125-what-the-second-read-before-the-release-found.md):
where one of SSH's rules may go by where a connection comes from, the lines hold for that
connection alone. [ADR 0126](0126-one-wrong-key-does-not-end-an-install.md): `install.sh`
writes the file itself after the person types `yes`, and takes it back if SSH does not
take it.

## Context

- People reach Rootwell through SSH forwarding to port 4180 of the server's
  loopback. On a server whose SSH refuses forwarding, `install.sh` printed a
  file for `/etc/ssh/sshd_config.d` with `AllowTcpForwarding local` and
  `PermitOpen 127.0.0.1:4180`. Read first, it applied to every account on
  the server, not the one person installing Rootwell. `install.sh` also
  looked only at `AllowTcpForwarding no`, so a server that refuses with
  `DisableForwarding yes`, `AllowTcpForwarding remote`, a `PermitOpen` list
  or a `Match` block got no lines at all.
- `restore` kept a backup when the vault opened with the key: that checks
  the key, not each record. A damaged or changed record would show only
  when a page first read it.
- The recovery guides did not say:
  - that rotation protects nothing a copy already taken holds;
  - that a restore brings back recovery codes used since, and the phone of
    that time;
  - that a backup shows its shape without the key;
  - that the backup directory `install.sh` makes is on the same disk as the
    data.

## Decision

- **Ask sshd itself.** `install.sh` runs `sshd -T -C` for the person's
  account: the one sudo was run from, else the terminal's login, else root.
  It gives sshd the client and server addresses of the SSH connection it
  runs in, so `Match` blocks apply as for that connection. Forwarding to
  Rootwell's port is allowed when `DisableForwarding` is off,
  `AllowTcpForwarding` allows local forwarding, and `PermitOpen` allows
  `127.0.0.1:4180`.
- **Lines for one account.** Otherwise `install.sh` prints a `Match User`
  block for that account in its own file, named to be read first,
  `/etc/ssh/sshd_config.d/00-0-rootwell-<account>.conf`:
  - when nothing could be forwarded, local forwarding to `127.0.0.1:4180`
    only;
  - when only remote forwarding could be, that stays and this address joins
    it;
  - when other addresses could be reached, they stay and this one joins
    them;
  - under `DisableForwarding yes`, agent, X11 and socket forwarding are set
    off for the account, as they were.
  Every other account stays as it was. An account name that is not a plain
  name goes into no line; `install.sh` then points to `docs/install.md`.
- **Restore opens every record.** The vault gains `Check`, which opens every
  record and refuses anything Rootwell never writes: a bucket or a kind it
  does not name, an ID it does not make, a bucket inside a kind. `restore`
  runs it before it keeps a backup, and removes the backup when it fails.
- **Restore says what comes back.** `restore` says that recovery codes used
  since the backup, and the phone of that time, work again, and what to do
  on the Account page.
- **The guides say the rest.** `docs/RECOVERY.md`, `CONTAINER-RECOVERY.md`
  and `install.md` cover:
  - what a backup shows without the key;
  - that the upgrade copy and older backups still open with the old key
    after a rotation;
  - what to replace when a copy may have been taken: the instance key, the
    authority, the saved keys and their certificates, the alert secrets,
    and the password, phone and recovery codes;
  - that backups on the server's own disk do not survive the disk.

## Consequences

- A person who installs Rootwell gets the lines for their own account. If
  someone else also needs to reach Rootwell, they run `install.sh` again
  from their own account, or write the same lines for it, as
  `docs/install.md` shows.
- A restore reads the whole backup once more. A vault of tens of MiB takes
  a moment.
- A backup with a single damaged record cannot be restored. A person
  restores an older one, as with any backup that does not open.

## Rejected alternatives

- **Keep the global lines and say they apply to every account.** The
  safest choice is that only the person installing gets forwarding.
- **Read `sshd_config` with a script.** Only sshd knows how its `Include`,
  `Match` and first-value rules combine; `sshd -T -C` asks it.
- **Write the SSH settings from `install.sh`.** An install that changes how
  people sign in to the server could lock them out. Printing the lines lets
  a person read them, and `sshd -t` checks them before the reload.
- **Restore what opens and skip a damaged record.** A partial vault looks
  whole on the pages; the person must know, and choose another backup.

## Verified by

- `scripts/test-ssh-rule.sh` runs in throwaway Ubuntu 24.04 and Debian 13
  containers with OpenSSH from their own archives. It covers servers that
  refuse in each way: `AllowTcpForwarding no` or `remote`,
  `DisableForwarding yes`, a `PermitOpen` list and a `Match` block for the
  account. In each case `install.sh`'s own functions ask sshd, and the
  lines they print are run as a person pastes them. Then:
  - they pass `sshd -t`;
  - the account reaches Rootwell's port over a real SSH connection, and
    nothing it could not reach before;
  - nothing else changes in its effective settings;
  - nothing changes for another account;
  - run again, `install.sh` says nothing.
  A refusal for other client addresses gives no lines, and one for this
  address does.
- `scripts/test-install-script.sh` checks that `install.sh` asks sshd for the
  account and connection that ran it, and prints that account's lines.
- `TestCheckOpensEveryRecordAndRefusesWhatRootwellNeverWrites` and
  `TestLinuxRestoreChecksEveryRecordAndSaysWhatComesBack`.
