# ADR 0120: A person's check waits in line, and the SSH help has no gaps

## Status

Accepted on 24 December 2026. It closes the last two points that were open from
the [review of 16 December](../AUDIT-2026-12-16.md): RE-B7, the SSH help, and the
note on Website check's turns. It amends
[ADR 0101](0101-alert-channels-fit-and-stay-with-their-server.md) and
[ADR 0105](0105-forwarding-for-one-account-and-a-restore-that-opens-every-record.md).
[ADR 0124](0124-what-the-read-before-the-release-found.md) makes point 2 hold for a stop
signal and for an answer that nobody takes, and gives no lines for SSH where a rule goes
by where a connection comes from.

## Context

**Website check.** One check runs at a time, and checks begin at least five
seconds apart; people's checks and those of watched websites share that slot. A
watched check waited for it. A person's own check did not: where the slot was
taken, it was refused with "Try again in a few seconds". Watched websites are
checked one after another, so while many are watched a person could press Check
for minutes and be refused each time.

**The SSH help.** `install.sh` asks the server's SSH whether the person's account
may forward to Rootwell's port, and prints the lines that allow it if not
(ADR 0105). It left a person without help in four places:

- when SSH gave no answer, it said nothing, as when all is well;
- the lines reload the service `ssh`. That is its name on Debian and Ubuntu;
  Fedora, Red Hat's systems, SUSE and Arch call it `sshd`;
- the lines write a file into `/etc/ssh/sshd_config.d`. A server whose
  `sshd_config` does not include that directory never reads it. OpenSSH before 8.2
  cannot include files at all;
- a key can have limits of its own in `authorized_keys`, which SSH's settings do
  not show.

Nothing was ever allowed that should not be.

## Decision

1. **A person's check waits for its turn.** One of a person's and one watched check
   may be in line. While both are, the one that did not have the last turn goes
   first, so neither keeps the other from its own. A second check of a person's
   beside one in line is refused, as before. There is still one check at a time,
   and still five seconds between two.
2. **The wait has an end.** At most one check that runs and one watched check come
   before a person's, each with its limit of 16 seconds. A person's check waits up
   to 35 seconds, which is longer than both. A check leaves the line when its
   session ends, when the page is left, or when Rootwell stops, and then connects
   to nothing.
3. **The answer has a time limit of its own.** Rootwell gives every answer
   15 seconds. This one gets the longest wait, the longest check and five seconds
   more. The page waits a minute, and after six seconds says that the check still
   runs and may be waiting for its turn.
4. **No answer from SSH is said.** Where `sshd` does not answer, answers something
   `install.sh` does not know, or is not there although the person came over SSH,
   `install.sh` says that it does not know, what the window would show if
   forwarding is refused, and where the lines are. It prints no line to run: nothing
   is known to be wrong.
5. **The service has the name it has there.** The line reloads `ssh` where the
   system has a service of that name, and `sshd` elsewhere.
6. **Where SSH takes no files, the lines go into `sshd_config`,** and the person
   puts them there. `install.sh` looks for one thing in that file: an `Include` of
   the directory above the first `Match` line. Without it, it prints the block, says
   to put it above the first `Match` line, or at the end if there is none, and to
   stay connected until a new connection works. Above the first `Match` line the
   block comes before any other for that account, and takes nothing out of the
   general settings.
7. **Lines that are in place and change nothing are not given again.** Then a
   `Match` block in a file that SSH reads earlier decides, and `install.sh` says so.
8. **A key's own limits are in the guide.** [`install.md`](../install.md) says what
   to look for in `authorized_keys`, and what lets a key reach Rootwell and nothing
   else.

## What was not chosen

- **Watched checks step aside whenever a person waits.** Someone who checks without
  pause would then keep them from their turn, which ADR 0101 ended.
- **A longer line.** One page asks for one check at a time. More places would only
  hold more requests open.
- **`install.sh` edits `sshd_config`.** A mistake there can lock everyone out of the
  server. ADR 0105 has `install.sh` change no SSH settings, and that stays.
  (Since [ADR 0126](0126-one-wrong-key-does-not-end-an-install.md) it writes one file
  of its own after a `yes`; `sshd_config` itself it still never changes.)
- **`install.sh` reads `authorized_keys`.** It cannot know which of the keys the
  person signed in with, so it would warn about a key that has nothing to do with
  Rootwell, or stay silent about the one that has.
- **`install.sh` works out from `sshd_config` what holds for the account.** Only
  `sshd` knows, as ADR 0105 says. The one line it reads now decides where the lines
  go. If it reads that wrong, the person is told to put the block into
  `sshd_config`, where it works too.

## Verified by

- `cmd/rootwelld/website_turn_test.go`, with a clock of its own: the order of the
  turns, the longest line there is, a check that leaves the line, the end of a
  session in it, and an answer that comes later than others over HTTP/1.1 and
  HTTP/2. `TestLinuxPeopleAndARunOfWatchedChecksShareTheSlot` runs five watched
  checks beside a person who never stops, and `scripts/test-website-check.mjs`
  reads the page.
- `scripts/test-ssh-rule.sh`, against OpenSSH itself on Ubuntu 24.04 and Debian 13:
  servers that include no files, that include them below a `Match` line, include
  others or have no such directory, a service of another name, an SSH that does not
  answer, a file read earlier, and each limit of a key that the guide names. The
  block, put where `install.sh` says, passes `sshd -t`, lets the account reach
  Rootwell's port and nothing new, and changes nothing for another account.
- `scripts/test-install-script.sh`, for what `install.sh` prints in each case.
- Bent on purpose in 47 ways, 24 in the server, 5 in its page and 18 in
  `install.sh`, each was noticed by one of these.
- A trial on 24 December with Rootwell's own service and Microsoft Edge. Three
  watched websites took a connection and never answered, so each check of them ran
  for ten seconds. Before the change a person pressed Check eight times during the
  run and was refused eight times. With it they pressed three times and had three
  answers, after 9, 15 and 15 seconds, and the page said why it took long.
