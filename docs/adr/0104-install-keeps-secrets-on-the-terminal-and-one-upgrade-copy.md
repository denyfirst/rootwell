# ADR 0104: install.sh keeps secrets on the terminal, the key apart, and one upgrade copy

## Status

Accepted on 18 December 2026, for findings A-F1 (its install part), A-F3,
A-F4 and E-F5 of the independent review of 16 December. It amends the
install script of [ADR 0094](0094-releases-the-porch-way.md)
and the key placement of [ADR 0088](0088-keybash-foundation.md).
[ADR 0109](0109-the-installer-reads-what-compose-reads.md) says how the
script reads its settings and keeps the files it checked.

## Context

- A first install shows the instance key's recovery code once, and the
  setup link last. `install.sh` checked only that its input was a terminal,
  so `sudo sh install.sh ... | tee install.log` wrote both into a file.
- The key directory must stay outside the data directory, so a copy of the
  data never carries the key. `rootwelld` checked the paths as written; in
  the container they are always `/data` and `/key`, whatever host
  directories are mounted there. A link on the host, or `ROOTWELL_KEY_DIR`
  inside the data or the backup directory, went through unseen.
- `install.sh` judged a start by the authority's fingerprint line in the
  container's log. A container keeps its log across a stop, so a start that
  failed was taken as good from the line of the start before.
- An upgrade stopped Rootwell, then copied the vault. A copy that failed,
  such as on a full disk, ended the script with Rootwell stopped.
- Each upgrade's copy, `rootwell-before-V.db`, stayed for good: a raw copy
  of the vault holding every key it held then, also keys deleted later
  (ADR 0103 rewrites the live file, not copies).
- A first install stopped after the vault was made, such as by a lost SSH
  connection, gave no setup link when run again: it found the vault and said
  the release ran already.

## Decision

- A first install needs a terminal for its input and its output, before
  anything is changed. When `install.sh` makes a setup link for an
  installation run again, it shows it on a terminal only; otherwise it
  prints the line that makes one.
- `install.sh` resolves the data, key and backup directories with
  `realpath -m`, through every link and for parts not made yet, and refuses
  a key directory that is, holds or lies inside the data or the backup
  directory, before anything is changed.
- `rootwelld` keeps its check of the paths as written, and then looks
  through the data directory for the key file or its directory by what they
  are: the same file or directory reached another way, such as by a bind
  mount, a hard link of the key file, or a link to either. A data directory
  with more than 1,000 entries is refused: it holds Rootwell's own few
  files.
- A start counts only by lines written after it began: `install.sh` notes
  the time, to the nanosecond, before each start and reads the log from
  then on.
- A copy that cannot be made is removed, nothing else is changed, and the
  release that ran starts again; the script says so.
- After an upgrade has started the new release, `install.sh` removes the
  copies earlier upgrades made, named `rootwell-before-` and a release, as
  plain files only: no link, no other file. It keeps this upgrade's copy,
  the one going back starts from, and says to remove it once the new
  release runs well.
- Run with the release a server runs, `install.sh` stops and starts it, so
  `.env` and an override apply and the start is checked by its own lines.
  If the service then says it has no account, `install.sh` prints the steps
  and the setup link as a first install does.

## Consequences

- A first install cannot be logged with `tee` or a redirection. A person who
  wants a record of it writes the steps down; the code belongs on paper.
- Running `install.sh` again with the same release restarts Rootwell, for a
  few seconds.
- Going back reaches one release: the one the last upgrade left. Going
  further back needs a backup from the Installation page, which a person
  keeps anyway.
- A data directory shared with other files is refused at every start.
- The host may still keep both directories in one backup, such as of the
  whole disk, or in `etckeeper`'s history of `/etc`. That is the host's;
  `docs/install.md` says so.

## Rejected alternatives

- **Keep every upgrade copy.** Each holds keys deleted since, for good, in
  a directory people copy off the server.
- **Remove the copy at once after the upgrade.** Going back needs it, and a
  failure may show only later.
- **Make the upgrade copy a backup of the Installation page.** Going back
  would need the older release to read the newer one's backup.
- **Refuse a key directory under `/etc` when `etckeeper` is there.** The
  default directory is under `/etc`; the host's own history is the host's
  to keep.

## Verified by

`scripts/test-install-script.sh`, which runs `install.sh` as root against a
stand-in Docker in throwaway containers: a first install on a terminal, its
output in a file or a pipe, no terminal, a key directory linked into the
data, a data directory linked around the key, an installation whose key
directory lies in the data or the backups, a start that writes nothing new,
the release a server runs started again with and without an account, with
and without a terminal, an upgrade that keeps only its own copy, one whose
release does not start, and a full backup directory. Also
`TestTheKeyStaysOutOfTheDataHoweverItIsReached` and
`TestInitRefusesAKeyDirectoryThatLeadsIntoTheData`.
