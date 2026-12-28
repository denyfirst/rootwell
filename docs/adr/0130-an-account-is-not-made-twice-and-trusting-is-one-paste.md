# ADR 0130: An account is not made twice, and trusting Rootwell is one paste

## Status

Accepted on 28 December 2026. It adds to
[ADR 0126](0126-one-wrong-key-does-not-end-an-install.md), which had the install end with
steps, and to [ADR 0129](0129-the-engine-comes-when-it-is-needed.md). For everybody who
reaches the server by SSH, [ADR 0131](0131-the-browsers-warning-ends-with-one-line.md) takes
the place of point 4.

## Context

The owner went on using `v0.1.0-rc12` on a rented server with a browser of their own, and
met two things.

1. **After a restart of the server, Rootwell seemed empty.** The browser had kept `/setup`
   from the day of the install and opened it again. The page said "Create your account" and
   asked for a setup code, although the account was there. Only `/login` looked whether
   there is one. Somebody who believes the page takes their certificates for lost. The line
   the page gave for a new code would not have helped either: once there is an account,
   `setup-code` refuses to go without its name.
2. **The step that trusts Rootwell's certificate authority was left out.** The guide asked
   for it, gave an `openssl` line for the fingerprint, and said to trust the file "in the
   operating system's trusted root certificates". On Windows that is a search on the web.
   The link to the authority was on the sign-in page, but before the first account every
   page leads to `/setup`, which had none. The price of leaving it out was a warning on
   every visit, and pages that stood still (ADR 0129).

## Decision

1. **The server tells the setup page whether there is an account.** With one, the page says
   **Already set up** and leads to signing in. The server puts it into the page's tag, so
   nothing shows first and changes then. Where the vault cannot say, an account counts as
   made, as on `/login`.
2. **Only a link that names the account opens the form then.** Its code is in the fragment,
   which no server is sent, so the page decides that itself. The first account's link,
   opened again, leads to signing in too. What a code may do is decided by the server, as
   before.
3. **Under "Can't sign in?" is the line for the server that works**: with the account's
   name in it, once it is typed. Only what can be a name goes into the line, so nothing else
   can be pasted into a shell with it. The sign-in page links there.
4. **The guide has lines to paste for Windows and for macOS.** They ask for the fingerprint
   that `install.sh` printed on the server, look among the downloads for the file that has
   it, and trust that one alone, for this person and not for the whole computer. A person no
   longer compares 64 digits by eye, or not at all. On Linux every browser keeps its own
   list, so there the lines find the right file, and the guide says where to import it.
5. **The authority is downloaded from its own address**, which works before there is an
   account, and the setup page links it as well.

That there is an account was public already: `/login` leads to `/setup` until there is one.

## Alternatives rejected

- **Send `/setup` on to `/login` once there is an account.** A link that lets somebody in
  again opens `/setup`, and the server cannot see that a link did.
- **Let the page ask the server.** The wrong page would show until the answer is there.
- **Let `setup-code` take the one account by itself.** It replaces how that account signs
  in. A line that somebody pastes for a first account should not do that by the way.
- **Have `install.sh` print the lines.** They are long, for two systems, and what to do
  next was lost in its output before (ADR 0126). It prints the fingerprint and where the
  lines are.
- **Show the fingerprint on a page.** A page that came over the connection in question
  proves nothing. It has to come from the server, by SSH.
- **Download the file with `curl` in the lines.** One step less, but the TLS of Windows 10
  has no TLS 1.3, and Rootwell speaks nothing older.

## Consequences

The lines read what is in the downloads folder under Rootwell's name, and import by their
own command, after Windows or macOS has asked once more. Without the fingerprint from the
server they do nothing.

## Checks

- `TestTheSetupPageSaysThatThereIsAnAccount`: before the first account, while one is being
  made, after it, with a link waiting, and with a vault that does not answer.
- `scripts/test-rootwelld-auth.mjs`: which link opens the form, and that no name but a real
  one gets into the line.
- `scripts/test-trust-lines.mjs` runs the guide's own lines, with a stand-in for the command
  that trusts: right, wrong, cut short, nothing typed, a pattern, a broken file, an older
  server's file and none. CI runs it on Windows and on Linux.
- The whole way in a real browser against the real service: the first account, its link
  once more, a lost password, a new link.
- **Not tried on a Mac**: there the comparison is tested with a stand-in for `security`.
- Each of these behaviours was broken on purpose, and the tests failed.
