# ADR 0109: The installer reads what Compose reads, and uses what it checked

## Status

Accepted on 19 December 2026, for findings RE-B3, RE-B4 and RE-B5 of the
fresh re-review of the fixes made for the independent review of 16 December.
It amends the install script of [ADR 0094](0094-releases-the-porch-way.md)
and [ADR 0104](0104-install-keeps-secrets-on-the-terminal-and-one-upgrade-copy.md).
[ADR 0115](0115-what-the-second-re-review-changed.md) amends points 1, 2, 5 and
7: a directory counts only in its shortest form, each service has exactly its
directories and the release's image, also once Docker is installed where it was
missing, the image says which release it is, and the check of the compose files
knows the directories.

## Context

- **Two readers of one file (RE-B4, Low).** `install.sh` finds the vault
  through the three directories in `/etc/rootwell/.env`, and took them with
  one `sed` line. Docker Compose mounts the vault from the same file, but
  accepts many forms of a line: a comment or spaces after the value, quotes,
  also over several lines, `export`, a colon, another setting in the value.
  Compared with Docker Compose itself, ten of sixteen forms gave two
  different directories. `install.sh` then saw no vault where there was one.
  With the key file in view it said that an earlier init had stopped half
  way, and to remove that key file: the one file that opens the vault. With a
  comment after each directory, and Rootwell stopped, it saw neither. It put
  the new release's compose file in place as a first install does, then
  failed to make a vault where one was. The next start ran the new release on
  the vault, and no copy from before was there to go back to.
- **What else decides the mounts.** An override file may mount other
  directories, `COMPOSE_FILE` in `.env` names other compose files, and the
  environment of the one who runs the script wins over `.env`.
- **An unknown running release (RE-B4).** Without `/etc/rootwell/release`,
  the check that refuses an older release was left out. The file could also
  be wrong: an upgrade stopped after the new compose file was in place, and
  before the release was written, left the release before in it for good.
- **Checked, then read again (RE-B5, Low).** The release's files lie in the
  folder the person downloaded them into. `install.sh` checked the compose
  file and the image file there, installed Docker and fetched the image,
  which can take minutes, and then read both again. A program that runs as
  that person could change them in between, and root would use the change.
  The same holds for the script itself: `sh` reads a script piece by piece
  while it runs, so a later piece, changed in place, ran as root.
- **A check that looks for known settings (RE-B3, Low).**
  `scripts/check-container-config.mjs` holds both compose files to the
  container's boundary. It looked for the settings it knew, so it accepted
  `privileged`, added capabilities, devices, the host's processes, another
  user, another image, a mount of the whole host, and a third service.

## Decision

1. **`.env` counts only in the form both read the same.** Each of the three
   directories stands on one line of its own, once, as `NAME=/path`, with
   letters, digits and `/ . _ -` only, and nothing after it. Every other
   line is empty, a comment, or `NAME=value` without quotes; quotes are what
   lets a value run over lines. `COMPOSE_FILE` is refused. Anything else
   stops `install.sh` before it changes anything, and it says which line.
   `install.sh` writes this form itself, and so do the lines in the
   documents.
2. **Compose's own account is asked too.** Where Docker and an installation
   are there, `install.sh` reads `docker compose config` and goes on only if
   `/data`, `/key` and `/backup` are mounted from the directories it read,
   in both services. An override may change the command, as
   `docs/install.md` shows, but not where the vault lies.
3. **The environment does not count.** `install.sh` drops the names Rootwell
   and Compose would take from it, so the script does what `sudo docker
   compose` does afterwards.
4. **A vault that is missing is not a first install.** A key file without a
   vault is kept: `install.sh` says to mount the data directory again or to
   restore, and speaks of removing the key only for an init that stopped
   half way. A server with a Rootwell container and neither file is refused
   the same way.
5. **The running release is known, or nothing is upgraded.** Without a
   release in `/etc/rootwell/release`, an upgrade is refused and the line
   that writes it is given. Run again with the release the server runs,
   `install.sh` corrects the file: the compose file names the image by its
   digest, and each release has its own.
6. **What is checked is what is used.** Before any check, `install.sh`
   copies the compose file and the image file into a new folder in
   `/var/tmp` that only root opens. It checks and uses the copies, and
   removes the folder when it ends, also on a signal. The script is one
   group, from `{` to `}`, which `sh` reads whole before it runs any of it.
7. **The container's settings are a list of what may be there.** The check
   names every setting the two services may have, with its value, and
   refuses any other setting, service, volume or network, known to it or
   not. A build is allowed only for the development image.

## Consequences

- A person who wrote a comment or quotes into `.env` is stopped once, with
  the line's number, and nothing is changed.
- A directory whose path has a space or another character is refused. A
  link with a plain name leads to it.
- A new setting in a compose file has to be added to the check in the same
  change, which is the review it needs.
- The image file takes its size once more in `/var/tmp` while it is loaded.
- The last moment stays open: a program that runs as the person can change
  `install.sh` after the lines checked it and before `sudo` starts it, and
  can as well change what that person types next. `docs/install.md` says to
  install from an account nothing else runs in.

## Rejected alternatives

- **Read `.env` as Compose does.** That is a second parser of a format that
  Compose changes; the two would differ again, on a form nobody tried.
- **Take the directories from `docker compose config` alone.** There may be
  no Docker when the script starts, and a wrong value in `.env` would go
  unseen until a person's next command.
- **Lock the download folder, or check its owner.** It is the person's, and
  so are its rights.
- **Check the signed list again as root.** The key and the list would come
  through the same folder; the lines in `docs/install.md` are the check.
- **Add the missing settings to the old check.** The next one Docker adds
  would pass again.

## Verified by

- `scripts/test-install-settings.sh` holds `install.sh`'s reading against
  Docker Compose itself, in CI: 28 forms of the settings and four overrides.
- `scripts/test-install-script.sh` runs fourteen such forms as an
  upgrade and compares every file of the installation before and after. It
  also covers an override that moves the vault, settings in the
  environment, a missing vault with and without its key, a missing and a
  wrong release file, and a signal. Files are changed while the script
  runs: the compose file, the image file and the script itself.
- On 19 December 2026, in throwaway Ubuntu 24.04 containers with their own
  Docker 29.1.3, Compose 2.40.3, dash and mawk, from the image files of two
  builds of this change: a first install stopped before `SAVED` and run
  again, an upgrade with its copy of the vault, and the same release again.
  A comment after a directory, an override that moves the vault, a missing
  vault, a missing release file and an older release were refused. The
  script before this change, with Rootwell stopped and a comment after each
  directory, left the new release running on the vault without a copy.
- `scripts/test-container-config.mjs` adds each of 38 settings to each
  service, and changes or removes those the services have.

On the code before this change, the cases of the second script and of
`test-container-config.mjs` fail, and the first script has nothing to read
with.
