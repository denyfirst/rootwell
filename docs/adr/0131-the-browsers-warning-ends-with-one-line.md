# ADR 0131: The browser's warning ends with one line, and a setup link works in an open page

## Status

Accepted on 28 December 2026. It takes the place of point 4 of
[ADR 0130](0130-an-account-is-not-made-twice-and-trusting-is-one-paste.md) for everybody who
reaches the server by SSH, and adds to
[ADR 0126](0126-one-wrong-key-does-not-end-an-install.md), which had the install end with
steps.

## Context

The owner installed `v0.1.0-rc13` anew on a rented server, as somebody who has never seen it,
and met three things.

1. **The step that ends the browser's warning was too much.** Its five parts were: open an
   address, go past the very warning in question, find the page of the guide, paste lines,
   paste a fingerprint. Nothing said why. The owner asked whether a user really has to do all
   that, and whether the connection is not encrypted without it. It is.
2. **The setup link filled nothing in.** The page was open already, from an address opened
   before. A link that differs from the open address only after the `#` loads nothing, and
   the page read what stands there only while it loads. The field stayed empty, and it did
   not say that the code is in the link.
3. **What matters did not stand out.** The recovery code, the setup link and the `ssh` line
   were in the terminal in the same grey as everything around them.

## Decision

1. **One line for Windows and one for macOS, printed by `install.sh`** with the server's
   address in it. It takes the certificate authority from a file on the server over SSH and
   trusts it for this person alone. SSH has proved already which server it is, so there is
   nothing to download past a warning and nothing to compare. If SSH fails, the file it
   would have written is empty, and nothing is trusted, not even an older server's file from
   before.
2. **The step says first what it is for**: what a person does in Rootwell is encrypted
   already, and the line ends the warning. So does the guide, which also says what the
   warning means afterwards, and that over a LAN address without SSH the step comes before
   the first sign-in. The pages of Rootwell do not say "you are safe, go on": a false page
   would say the same.
3. **The file comes out of the vault.** `rootwelld authority` writes the certificate, which
   is public, and nothing else. It runs with the service stopped, as the other commands do.
   `install.sh` puts it at `/etc/rootwell/rootwell-ca.pem`, root's and readable by all, at
   every install, upgrade, way back and repeated line. It takes one whole certificate or
   nothing. Where there is none, the step gives the guide's page in place of a line that
   would take nothing, and the install goes on.
4. **The way without SSH stays**, with the fingerprint, in the guide.
5. **A setup link opened where the page is open already loads the page again**, so the server
   also says again whether there is an account. Once the phone's key or the recovery codes
   are on the screen, which show only once, the link only leaves the address.
6. **The field takes the whole link**, which is what a person sees and copies, and says where
   the code is in it.
7. **Colours on a terminal**: what is to be kept stands on yellow, what is to be run or opened
   is green, the code inside the link and the fingerprint are bold. Only a terminal gets
   them, and none with `NO_COLOR` or `TERM=dumb`. The words say the same without them.

## Alternatives rejected

- **`install.sh` asks the running Rootwell for the file.** While Rootwell is down, any account
  of the server can answer on port 4180. The vault cannot be answered for.
- **The certificate inside the line.** Nothing to fetch, but the line is 900 characters of
  letters that nobody can check by eye.
- **`curl` over the SSH tunnel in the line.** The TLS of Windows 10 has no TLS 1.3, and
  Rootwell speaks nothing older.
- **A certificate of a public authority for everybody.** It needs a DNS name and a way for
  that authority to reach it. Who has one can use it (ADR 0128).
- **Fill the code in without loading the page.** The page may be older than the account.

## Consequences

Whoever is root on the server decides what the line trusts, as they decide everything else
there. The authority can sign only for Rootwell's own names (C112), so it opens no other
website. `serving-names` makes a new authority; the guide writes the file again there, in the
line after it. A release from before this one has no `rootwelld authority`: going back to it
leaves no file.

## Checks

- `TestAuthorityIsWrittenAsTheServiceShowsIt`: the same certificate as `/rootwell-ca.pem`,
  alone, and nothing before the first start, beside the running service, with another key or
  with other arguments.
- `scripts/test-trust-lines.mjs` runs the two lines `install.sh` prints and the guide's, in
  Windows PowerShell and in `sh`, with stand-ins for `ssh` and for the command that trusts:
  the right file, a greeting before it, SSH that fails at once or half way, and no file. A
  file of an older server lies there each time.
- `scripts/test-install-script.sh`: the file, whose it is and who can read it; what it does
  with eight answers that are no certificate alone; and that a terminal without colours and a
  file get none.
- `scripts/test-install-on-docker.sh`: on a real Docker the file is what Rootwell shows, after
  an install, an upgrade, new names and two ways back.
- `scripts/test-rootwelld-auth.mjs`, and the whole way in a real browser against the real
  service: a link opened in an open page before the account, while the phone's key shows and
  after the account.
- The real `Import-Certificate` of Windows was tried by hand with throwaway certificates in a
  store of its own: it takes the file SSH brings, and refuses an empty one and half of one.
- **Not tried on a Mac**: `security` is a stand-in there.
- Each of these behaviours was broken on purpose, and the tests failed.
