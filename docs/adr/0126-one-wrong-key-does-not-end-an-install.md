# ADR 0126: One wrong key does not end an install, and SSH is opened after one yes

## Status

Accepted on 27 December 2026. It amends
[ADR 0094](0094-releases-the-porch-way.md) for what an install says at its end, and
[ADR 0105](0105-forwarding-for-one-account-and-a-restore-that-opens-every-record.md), which
had `install.sh` change nothing of SSH and only print lines.

## Context

Before the first release, the owner put `v0.1.0-rc10` on a rented server, as a new user
would, with the guide alone, and did some things wrong on purpose. The install worked:
it refused what it should, said that the server's SSH lets nothing through to Rootwell,
and gave the right lines for it. But a person had to know too much:

1. **Enter instead of `SAVED` ended the install.** So did `saved` in small letters.
   Nothing was made, which is safe, but the next run shows another recovery code, and
   nothing said that the first one, by then perhaps on paper, opens nothing.
2. **"Run the same command again" did not say which.** The whole block was pasted again,
   in the folder the first paste had made. That works, but in a folder inside that one.
3. **The `ssh` line had no port.** The server's SSH answers on another one than 22, so
   the line that opens Rootwell reached nothing.
4. **Two codes were one too many.** The recovery code, the setup code and the link that
   holds it again all came in one install, and it was not plain which is which.
5. **What to do next was lost** among what the installation says on its way.
6. **Two more lines were to be pasted for SSH**, one of them long, before anything
   opened. To the owner that was one step too many, and a hard one.

## Decision

1. **`SAVED` is asked for until it is typed**, in capitals or not. Any other answer is
   asked about again, with the same code on the screen. One that begins like the code is
   told that the code is to be kept, not typed. `key-rotate` asks the same way.
   Without an answer, after Ctrl+C or a lost connection, nothing is made, as before, and
   it says that the code it showed opens nothing.
2. **`install.sh` names the one line to run again**, with its options. The guide's block
   begins in the home directory, so that it can be pasted again anywhere.
3. **The `ssh` line has the port** that the person's connection reached the server at,
   where it is not 22. The guide says what to do where something in between passes
   another port on, and how to add Rootwell to a line of one's own.
4. **The setup code is shown in its link alone.** At another address the same link works
   with that address in it, so the code on its own had no use left. The recovery code
   stands under a heading that names it, and the guide compares the two in a table.
5. **What is left to do stands under a heading, in numbered steps**, each beginning with
   where it is done: on this server, on your own computer, in your browser. The lines
   that let SSH through are the first of them, and only where they are needed. The long
   line that makes another link is left to the setup page and the guide, unless no link
   was made. The headings are bold on a terminal that has it. Nothing depends on that:
   there is none without a terminal or with `NO_COLOR`.
6. **Where SSH does not let the person through, `install.sh` asks whether to allow it,
   and does it after a yes.** It is the file that ADR 0105 has a person paste: for one
   account, for Rootwell's port. It shows the file before it asks.
   - Only a typed `yes` or `y` counts. Enter alone is asked about again, and `no`, a
     lost connection or no terminal changes nothing: the lines are printed, as before.
   - It writes a file of its own and never changes one that is there. Where SSH takes no
     files of their own, the lines go into `sshd_config`, and a person puts them there.
   - `sshd -t` checks the file before SSH is told to read it. Where that fails, or SSH
     does not run after its reload, the file goes and SSH reads again what it had.
   - Then it asks `sshd` again whether the account is let through, and says so only then.
7. **The same goes for the line run again once Rootwell has its account.** The guide
   sends people there who sign in from another place or with another account, and
   `install.sh` said nothing of SSH to them.

ADR 0105 rejected writing SSH's settings from `install.sh`, because an install that
changes how people sign in could lock them out. That stays the reason for the limits
above. The file holds no word about signing in, it names one account, and what is wrong
with it is found before SSH reads it. Pasting the same two lines never was safer: few
read them, and nothing took them back when the second one failed.

## Alternatives rejected

- **Allow it without asking.** Somebody closed forwarding on that server, perhaps on
  purpose. Opening it, even for one port, is for a person to say.
- **Show the code and go on without asking.** The code is the key file's only backup.
  A question that takes a moment is what keeps it from scrolling by.
- **Ask for a part of the code instead of a word.** It proves more, that the code was
  really written down. It also has people type a secret at a prompt, which is the habit
  that a page asking for the recovery code would use.
- **Read SSH's port from its settings.** A server can listen on several, and the one the
  person came in at is the one known to work.
- **One short line that downloads and runs the script.** Easier to paste, but a changed
  download would run as root before anything is checked.

## Consequences

`install.sh` waits for as long as the terminal is there. One that waits in a terminal
nobody sees any more is ended as before, by the line that the next run gives.

## Checks

- `TestSavedIsAskedForUntilItIsTyped`, `TestLinuxInitNeedsSAVEDAndLeavesAWorkingSetupCode`,
  `TestLinuxKeyRotationNeedsSAVEDAndLeavesOnlyTheNewKey` and
  `TestSetupCodeDisplayFailureDoesNotReturnTheCode`.
- `scripts/test-install-script.sh`: the steps, their order and their places, with SSH that
  lets everything through and SSH that does not; the port, and values that are none; the
  line to run again; plain text without a terminal, on a dumb one and with `NO_COLOR`;
  every answer to the question about SSH, what fails after a yes, and where it does not ask.
- `scripts/test-ssh-rule.sh`, with OpenSSH on Ubuntu 24.04 and Debian 13: the change made
  by `install.sh` itself opens Rootwell's port to that account and nothing else, an open
  connection stays open, and one that SSH does not take leaves everything as it was.
- `scripts/install-lines-test.sh` pastes the guide's lines twice.
