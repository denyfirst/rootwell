# Rootwell — current status

29 December 2026. The first release, `v0.1.0`, is out since that day. No person has audited Rootwell:
until a specialist has read how it keeps keys, give it only certificates and
keys you can replace. The plan is [`PRODUCT-PLAN.md`](PRODUCT-PLAN.md); the
review behind it is [`AUDIT-2026-11-22.md`](AUDIT-2026-11-22.md).

Phase 3a of the plan is done: the vault and the instance key, the
Certificates page on them, accounts with phone codes and short sessions, and
HTTPS with Rootwell's own certificate authority. Passkeys followed, then
Phase 3b: backups from the new Installation page, and restore, instance key
rotation and key export on the server. A first internal review of Phase 3
followed, and its findings are fixed. On 27 November 2026 renewal by hand
landed: a request keeps its new key in Rootwell, and the certificate that
comes back takes the old one's place. Alerts by e-mail and Telegram
followed the same day, then downloads named by the server and watched
websites, checked every six hours. On 29 November the release procedure
landed, the same as Porch's (ADR 0094). On 30 November one block of lines
installed a release build on a new machine, Docker included, and upgraded,
went back and removed it ([`install.md`](install.md)). From then on the owner
installed each release candidate from zero on a clean machine and used it as
a new user would; what they ran into is fixed, and on 14 December the
retests of `v0.1.0-rc4` and `v0.1.0-rc5` passed. A dry run on `v0.1.0-rc6`
followed on 16 December, and one on `v0.1.0-rc7` on 25 December. The files of
that one upgraded the owner's installation, and showed that the way back failed
on a real Docker. It is fixed (ADR 0122), and a dry run with the fixed scripts,
on `v0.1.0-rc8`, passed the same day.

The independent review that a release needs (Phase 4) ran from 16 to
22 December, in three rounds of five AI reviewers and two more readers of the
last fixes. Every finding of high and medium severity in it is fixed.
[`AUDIT-2026-12-16.md`](AUDIT-2026-12-16.md) has all of them, what stays on
purpose, and what nobody looked at. No person has audited Rootwell. The last
finding of weight from the first review of 22 November that stood before a
release, the session cookie on the name `localhost` (RW-02), is fixed since
24 December: the cookie alone opens nothing (ADR 0119).

Since 24 December every pinned version is compared with the newest once a week
(ADR 0117). The first look found the public roots of the images out of date;
they are Mozilla's own list now (ADR 0118).

Since 25 December a check that is red on `main` opens an issue, and no release is
tagged while one is (ADR 0123). Fuzzing had been red on 18 nights since September
and nobody was told. None of them was a fault of Rootwell's: twelve were Go's own
time limit, four a test that was wrong and is fixed since 5 October, two a network
that did not answer.

On 26 December three AI readers read what was changed since the 24th. They found
nothing of high severity and one point of medium; all twenty points are closed since 27
December (ADR 0124). The dry run with the signing script as they left it, on
`v0.1.0-rc9`, passed the same day. Two more then read that work. They found nothing of
high severity, one point of medium, in the guide, and fifteen smaller ones, closed the
same day. One more read what closed those, and found six small points, closed too
(ADR 0125). The dry run with the signing script as they left it, on `v0.1.0-rc10`, passed
the same day.

The first install on a rented server, by the owner as a new user, worked, and showed
where a person is left alone: one wrong key ended it, the `ssh` line had no port, SSH had
to be opened by hand, and what to do next was hard to find. All of it is changed since 27
December (ADR 0126). Through SSH the pages were hardly usable: a released image had the
browser download the whole engine, 9.8 MB, on every page. It keeps it now, and going from
one page to the next takes some kilobytes (ADR 0127).

The owner went on with it there until 28 December, from `v0.1.0-rc10` to `v0.1.0-rc14`:
upgrades, going back, a reboot, removal and a second install from nothing all worked.
What was hard on the way is changed. The engine comes only when a page needs it (ADR
0129). The setup page says when there is an account already (ADR 0130). A setup link works
in a page that is open already, and one line over SSH ends the browser's warning (ADR
0131). Rootwell can also show a certificate of the operator's own (ADR 0128); that was not
tried there.

On 28 December four AI readers read everything merged since the 27th. They found nothing of
high severity, six points of medium and about twenty smaller ones, closed the same day
(ADR 0132).

Since 29 December the look at `main` before a release's tag reads CodeQL as well, and a run
that was cancelled before it began no longer passes for green. Every program carries the
licences of what it is built from (ADR 0133).

`v0.1.0` was published on 29 December. GitHub's rebuild made the same files, and the guide's
lines were tried with the published ones on a real Docker: a first install, one without a
registry, and over `v0.1.0-rc14`. The library that locks private keys moved to a new version
after it, which the next release brings (ADR 0134).

Renewals with nobody signed in, and certificates put in their place on Rootwell's own
server, are on the pages since 1 January 2027. They come out as `v0.2.0`, after a test on a
real domain (ADR 0135); until then `v0.1.0` is the version to install.

## What exists

**Pages**
- Ten pages in the menu, in the graphite design, light and dark:
  Certificates (the home page), Renewals, Website check, Watched sites, Inspect,
  Convert, Request, Alerts, Account and Installation. Sign-in and setup wear the same design.
- No demo files, demo links or sample websites ship with the pages; the tests
  generate their own material.
- Motion is calm and short: a page and what loads into it rise into place, a
  sheet slides in, a dialog grows from its middle, a lifetime bar fills up
  to today, and a small ring turns beside work under way. With reduced
  motion asked for, nothing moves.

**Tools (offline)**
- They run in the browser through the Go core compiled to WebAssembly, and as
  the `rootwell` command.
- Selected files stay in the browser; the command makes no network requests.
- What they do:
  - **Inspect** a certificate or a chain: who it is for, who issued it, how
    long it lasts, whether the chain is complete, its public key (the pin to
    copy and the key as a PEM file, ADR 0097) and whether a private key
    belongs to it. A certificate request shows the names it asks for and its
    key.
  - **Convert** a certificate, key or PFX into PEM files, a single
    certificate, a new PFX, or a key in PEM, DER or the older RSA and EC forms.
  - **Request** a CSR. A new key is made and kept by `rootwelld`, which
    puts it with the certificate when that is added; a key you already have
    stays in the browser, and only the request comes out.
  - Each page says so: a key used on Inspect, Convert or Request stays in the
    browser and is forgotten; only Certificates keeps keys, sealed.
  - Under the drop zone, Inspect and Convert say in four tiles what they show
    or make, until a file is open.
- They read files as other tools write them, by content, not name
  ([ADR 0089](adr/0089-real-world-file-formats.md)):
  - PFX files from Windows, .NET, OpenSSL (old and new) and Java, with or
    without a password;
  - P7B bundles;
  - one PEM with the certificate, key and chain, also `openssl pkcs12
    -nodes` output;
  - Notepad's byte order mark, an EC key after its `EC PARAMETERS`, and old
    OpenSSL encrypted keys.
- Convert also makes a PFX for Windows Server 2016 and older (TripleDES);
  AES-256 stays the default.
  - **Verify** a server chain against a chosen root and hostname, with the
    `rootwell verify` command.
- `rootwell-probe` is a separate command that checks the TLS certificate one
  IP and port serve, against a pinned root.

**Certificates (Linux only)**
- `rootwelld` keeps certificates, bundles and private keys in a vault,
  `rootwell.db` in the data directory. Each record is sealed under its own
  key, and record names do not show the domains.
- An **instance key**, in its own file outside the data directory, opens the
  vault. `rootwelld init` shows its recovery code once. The account's
  password only signs in; it unlocks no data.
- A private key is opened only for a download; listing never opens one.
- What the owner deletes or replaces, such as a key, a password or the mail
  password, is gone from `rootwell.db` when the page says it is done: the
  vault rewrites its file without it. Backups and copies made before keep
  what they held (ADR 0103).
- One process holds the vault at a time, also while it rewrites its file, and
  a damaged vault file or backup is named as damaged before anything reads
  it (ADR 0111).
- The list holds up to 500 certificates, with no limit on how often it
  changes.
- What a user can do:
  - see what needs them first: above the list, **Needs your attention**
    names a certificate that has ended or ends within 30 days, alerts that
    are off or whose last send failed, and a watched website with a
    problem, worst first, each with its step: Renew, Add certificate when a
    renewal waits, Set up alerts, Watched sites. With nothing to do, one
    line says so and names the next certificate to end;
  - add certificates, a bundle, a key or a PFX, several files at once; a
    certificate authority is kept without its key, and the page says so:
    its row and its sheet say the key is never kept, with no Add the key
    ([ADR 0096](adr/0096-authority-keys-are-refused-by-name.md));
  - add a key later to a certificate saved without one;
  - renew one by hand: Renew makes a request for the same names with a new
    key Rootwell keeps; the certificate that comes back finds its key and
    takes the old one's place, keeping where it is used and its owner. The
    old one shows under Replaced;
  - note where it is used and who is responsible;
  - see how long each one has left, who issued it (by organization), its key
    type and its chain up to the root saved with it;
  - find one by name, address, issuer, place or owner; names in other
    scripts show in their own letters;
  - download it for the server: **for nginx and Apache**, a ZIP with
    `fullchain.pem`, `cert.pem`, `chain.pem`, `privkey.pem` and
    `HOW-TO-INSTALL.txt`, which says how each server reads the locked key;
    **for Windows and IIS**, one PFX with the certificate, its intermediates
    and its key, AES-256 by default or TripleDES for Windows Server 2016 and
    older; or the certificate or the full chain alone;
  - download the key locked with a password, made by Generate or typed
    twice. A key never leaves unlocked; Convert can unlock a downloaded
    key in the browser.
- Downloading a key, deleting a certificate that has one, or giving up a
  request with its new key, needs a code
  from the phone, or a passkey, in the last ten minutes; the page asks for it
  when needed.
- **Alerts** go by e-mail, Telegram or both, 30, 14 and 7 days before a
  certificate ends and on the day it ends, once each; a replaced certificate
  gets none. E-mail goes over TLS only, to the person's mail server, checked
  against the public roots, or only the one authority from Certificates the
  owner chose for it on Alerts (ADR 0102); Telegram through a bot. The page shows what was sent and why a channel failed, and
  sends a test. The mail password and the bot token are sealed apart and
  never shown; saving or turning off a channel needs a phone code.
- **Watched websites:** after a check, Website check offers to watch the
  site; the Watched sites page lists them, adds one by name and stops
  watching one. It also offers the names in the certificates kept here that
  are not watched yet, the soonest to end first; a press watches one. Rootwell checks each watched site every six hours, as a
  person's check, and writes through the alert channels when it serves
  another certificate or has a problem it did not have, once per change
  (ADR 0114). Up to 50 sites; stopping needs a phone code.
- `rootwelld` runs only on Linux, in practice in its container.

**Website check (Linux only)**
- Connects to a website or internal server (any name or private address, any
  port; never this machine, link-local or metadata addresses) and explains its
  chain: missing or wrong intermediates, older chains for old devices, roots,
  dates and names, each naming its certificate.
- Says whether the site sends the certificate you keep in Certificates, one
  you have replaced, or another one than you keep for its name, and which
  ends later (ADR 0097).
- Under the field, **Your sites** lists the watched sites, then the names in
  the certificates kept here, the soonest to end first; a press checks one.
  Until the first check, four tiles say what a check shows.
- Trusts public roots and the roots saved in Certificates.
- When a check fails, says why in its own words: among others too many
  certificates, one that cannot be read, and a server that takes the old RSA key
  exchange and nothing current that Rootwell offers (ADR 0121, ADR 0124, ADR 0125).
- One check runs at a time. A check pressed while another runs, one of a watched
  website say, waits for its turn, and the page says so when it takes long
  (ADR 0120).
- Does not check revocation.

**Renewals (Linux only, in no release yet)**
- Rootwell gets certificates from Let's Encrypt and renews them with nobody signed in
  (Phase 3c, ADR 0135): one a person keeps already, or a new one from its names alone.
- The **Renewals** page sets it up in four steps: the names, the terms of Let's
  Encrypt, the DNS, and turning it on. It looks where the DNS of each name is, and shows
  the lines that make a key which can write the proofs and nothing else, with nothing to
  fill in. Where a DNS can make no such key, one `CNAME` leads the proofs to a small
  domain at deSEC. Turning it on proves the names at once, so what is missing is
  told that day and not two months later.
- It writes to deSEC, Amazon Route 53, Azure DNS, or a DNS server of one's own (BIND,
  Knot). Amazon and Azure themselves have not been tried, only stand-ins for them; the
  page says so.
- The page shows each renewal with its next step, what went wrong in plain words, and
  whether it needs a person. Alerts tell it too, and remind until the new certificate is
  in use where the old one was.
- After a stolen server or backup a person presses one button: each certificate comes anew
  with a new key. An old one is revoked once the person says that the new one is installed
  everywhere, or at once when they say so; Rootwell revokes none by itself. The recovery
  guide has the order of all steps.
- A renewed certificate goes to the websites on Rootwell's own server by itself (Phase
  3d, ADR 0136): `rootwell-deliver`, which `install.sh` puts there, writes the files root
  allowed, has the web server read them, and looks whether the website shows them. On
  other servers a person installs each one.
- Tried from the page alone on 1 January 2027, with Let's Encrypt's own test
  authority and a real nginx: a first certificate was shown by the website, and the next one
  took its place there with nobody doing anything. So did one in which Rootwell was killed
  34 times. Not tried yet: a real domain at the real Let's Encrypt.
- Five AI reviewers read all of it anew on 1 January 2027, and what they found is fixed.
  The program on the server was then tried again with nginx, Apache, and nginx in
  Docker's containers. No person has audited it.

**HTTPS (Linux only)**
- `rootwelld` answers only over HTTPS, with TLS 1.3, on port 4180. Plain HTTP
  gets nothing usable.
- Its first start makes Rootwell's own certificate authority, kept in the
  vault. It signs a 90-day server certificate, which the running server
  replaces 30 days before it ends.
- A browser trusts the authority once, and until then it warns, although the
  connection is encrypted. `install.sh` prints one line for Windows and one for
  macOS that take the authority from the server over SSH and trust it (ADR 0131,
  C128). Without SSH, the guide's lines trust the download of `/rootwell-ca.pem`
  only if its fingerprint is the one `rootwelld` prints at every start (ADR
  0130, C127).
- It answers on this host's own names: `localhost`, `127.0.0.1` and `::1`.
  `rootwelld serving-names` adds LAN or VPN names and makes a new authority
  for them; `serve --listen <address>` then answers on such an address too.
- At one more DNS name it can show a certificate of the operator's own, chosen
  on the Installation page among those kept in Rootwell. It follows a renewal by
  itself; `localhost` keeps Rootwell's own certificate (ADR 0128, C125).

**Installation and backups (Linux only)**
- The Installation page shows the names Rootwell answers to on port 4180,
  its authority's fingerprint with a link to `/rootwell-ca.pem`, when the
  server certificate ends, and how many certificates are saved. A certificate of
  the operator's own is chosen there (ADR 0128).
- It downloads a backup while Rootwell runs, after a code from the phone, or
  a passkey, in the last ten minutes: a consistent copy of the whole vault,
  all sealed, up to 64 MiB. It never holds the instance key, and opens only
  with the key the vault had when it was made. A larger vault is copied on
  the server with the service stopped.
- With the service stopped, on the server:
  - `rootwelld restore` puts a backup into an empty data directory, with the
    key file or, if it is lost, its recovery code;
  - `rootwelld key-rotate` moves the vault to a new instance key and shows
    the new recovery code. Backups made before still open with the old key
    only;
  - `rootwelld key-export` shows the key's recovery code again.
- How-to: [`RECOVERY.md`](RECOVERY.md) and
  [`CONTAINER-RECOVERY.md`](CONTAINER-RECOVERY.md).

**Access and recovery**
- One account, kept in the vault. The installer prints a setup link last;
  before the first account every page leads to the setup page, which takes
  the link's code with a name and a password, adds an authenticator app
  on the phone, and shows ten recovery codes once.
  A code that does not work, or has run out, points to the line under
  "No link, or it ran out?", which makes a new link on the server; the
  Account page shows the same line with the account's name.
- Sign-in on `https://localhost:4180`, or on a name added for the LAN: the
  name and password, then a six-digit code from the phone or a recovery code.
  After a recovery code, the page says how many are left and offers to make
  new ones; the fresh-code dialog does the same.
- The six-digit code goes in six boxes, on sign-in, in the fresh-code dialog
  and when a phone is set up. They are one real field, so pasting, the
  browser's one-time-code autofill and screen readers work as in any field.
  The sixth digit sends the code. On sign-in and in the dialog a letter, or
  **Use a recovery code** under the boxes, turns them into one plain field.
  A code short of six digits is not sent, so it spends no try.
- **Passkeys**, optional: a passkey added on the Account page signs in in
  place of the phone code, with the device's fingerprint, face or PIN, and
  answers the fresh-code dialog too. It works only on the name it was added
  on, such as `localhost` or a LAN name, never on an IP address. The phone
  stays mandatory and is the way back.
- Sessions live in memory: they end after 15 minutes without use, after
  8 hours from the sign-in at most, whatever changes meanwhile, and when the
  service restarts. Sign-ins that stop at the password never end a signed-in
  session. A session needs its cookie and a page key the browser keeps for
  Rootwell's own address, so another program on `localhost` that is sent the
  cookie gets nothing with it. A browser that keeps no site data for the
  address cannot sign in, and the page says so.
- Every try that does not end in a complete sign-in counts, a right password
  without a code too, per account name and per address, or per browser that
  signed in before, with a wait that grows from one minute to fifteen. Every
  address on the server itself counts as one. A flood of failures from many
  addresses never starts a name's count again and never lets a name go
  uncounted, and nothing holds back a setup code from the server (ADR 0112).
- The Account page changes the password, moves to a new phone, makes new
  recovery codes, and adds or removes passkeys, up to ten. Beside those
  cards, How you sign in sums up the password, the phone code, the passkeys
  and the recovery codes left; with two or fewer codes left it asks for new
  ones, and with none it says so first.
- `rootwelld setup-code` with the account's name replaces a lost password, or
  a lost phone and recovery codes, and removes the account's passkeys.
  `rootwelld key-restore` rebuilds a lost instance key file from its recovery
  code.
- A Docker Compose development profile
  ([`CONTAINER-RECOVERY.md`](CONTAINER-RECOVERY.md)).

**Engineering**
- Every page, setup and sign-in included, was tested end to end in a real
  browser on a Linux machine installed fresh from
  [`CONTAINER-RECOVERY.md`](CONTAINER-RECOVERY.md), on 24 November 2026.
- On a Linux test machine running the container, with its LAN address added
  by `serving-names` and `--listen` set in `compose.override.yaml`, another
  machine's connection to `https://<address>:4180` verified against
  Rootwell's authority over TLS 1.3, and failed without it.
- Passkeys were tested in a real browser on the Linux test machine, with
  Edge's virtual authenticator: a passkey added on Account, a sign-in with
  the password and the passkey, and the passkey removed with that sign-in as
  the fresh code; 71 checks passed.
- The code boxes were tested in headless Edge against a throwaway build
  on the Linux test machine, on 15 December 2026: setup, sign-in
  typed and pasted, a wrong code, five digits, a recovery code typed and by
  the switch, the fresh-code dialog and a move to a new phone, with each
  digit inside its box at 1440, 390 and 320 pixels; 56 checks passed.
- The Needs your attention card was tested in headless Edge against a
  throwaway build on the Linux test machine, on 15 December 2026, with the
  ended, ending and good certificates of the test kit: alerts off, a renewal
  made from the card, an e-mail channel whose test could not be sent, a
  watched website that gave no answer at its first background check, and,
  with all of that cleared, the one calm line; at 1440, 390 and 320 pixels,
  light and dark, and with motion reduced; 53 checks passed.
- The calm motion was tested in headless Edge against a throwaway build on
  the Linux test machine, on 15 December 2026: a page, the blocks that load
  into it, the sheet, the Add and phone-code dialogs and the lifetime bar
  each moved and ended in place, centred or at the edge and fully shown; a
  sheet opened from a link stood still while its page rose; the ring turned
  while saving and while a website check ran, and went after; at 390 pixels;
  and with reduced motion nothing moved; 40 checks passed.
- The two-column Account page was tested in headless Edge against a
  throwaway build on the Linux test machine, on 16 December 2026: How you
  sign in stood beside the cards at 1440, 1280 and 1024 pixels and above
  them at 390, stayed in sight while the cards scrolled, and fit the
  screen each time; with ten recovery codes it said All set, with two it
  asked for new ones and its button moved to Make new codes without making
  any, with none it said so first, and new codes turned it back; a passkey
  from a virtual authenticator showed in its row and in the phone row, and
  went again when removed; light and dark, and with motion reduced; 48
  checks passed.
- Backups were tested on the same Linux test machine. A backup downloaded
  from the Installation page in a real browser was restored through the
  maintenance container into an empty data directory; the browser test then
  signed in and found the four certificates, their places, owner and saved
  key. Then `key-rotate`, confirmed with `SAVED` in a real terminal, moved
  the vault to a new key, `key-export` printed exactly the new code, and the
  browser test signed in and found everything again. Ten deliberate
  breakages of the code were each caught by their own test.
- Signed commits only, checked against the base branch's signer list.
- **Releases**, the same procedure as Porch's, with the same Denyfirst
  release key ([`releasing.md`](releasing.md), [`verify.md`](verify.md),
  ADR 0094):
  - `scripts/build.sh` makes every release file: `rootwell` and
    `rootwell-probe` for Linux, macOS and Windows, `rootwelld` and
    `rootwell-deliver` for Linux on amd64 and arm64, the container image and the compose file that starts
    it by digest;
  - a workflow builds from the signed tag and cannot sign; the maintainer
    rebuilds, compares and signs `SHA256SUMS`; another workflow rebuilds
    after publication and checks the signature;
  - since the review of 16 December 2026, nothing is built or signed for a
    tag that is not signed by the maintainer, on the default branch and
    named as it was made; the list is read line by line against the
    release's files; the comparison always runs; only an administrator can
    create a release tag, and a published release cannot change;
  - since the re-review of 18 December 2026, `release.ps1` runs only the
    tag's own files, from a checkout with nothing changed or added; the
    workflows check the tag in a job of its own that holds no token; and the
    publish block publishes a draft only while it is still exactly what was
    signed (ADR 0108);
  - since 25 December 2026, `release.ps1` also sees a changed file that git
    was told not to look at, `build.sh` takes no Go setting of the machine's
    that says what is built or whether it is checked, and a release tag is
    pushed only once CI has passed its commit on `main` (ADR 0122);
  - since the same day, no release tag is made while anything that runs on
    `main` by itself is not green on that commit: CI, known vulnerabilities, the
    public roots and every fuzz target (ADR 0123);
  - since 27 December 2026, those answers are of the last day, the tag goes on the
    commit that was asked about, only an administrator can create a tag of any
    name, and `release.ps1` reads no replaced git object (ADR 0124), no graft and no
    commit-graph (ADR 0125);
  - on 29 November 2026 a build on Windows and two on Linux, one with a
    fetched and one with an installed Go, made the same 14 files to the
    byte; `install.sh` makes 15 since;
  - the dry run, on 30 November 2026, on the tag `v0.1.0-rc1`, which is
    not a release: the workflow built it and pushed the image to `ghcr.io`,
    where it read back anonymously; the maintainer's Windows rebuild made
    the same 15 files and signed `SHA256SUMS` with the release key. The
    first rebuild had stopped on leftover development files in the
    maintainer's checkout, which `build.sh` now leaves out; the
    reproducible-build check builds once beside such files;
  - a second dry run, the same day on `v0.1.0-rc2`, because `build.sh`
    had changed: the workflow built it, and the maintainer's first rebuild
    made the same 15 files and signed;
  - three more, to give the owner's tests signed files with the fixes: on
    2 December on `v0.1.0-rc3`, and on 14 December on `v0.1.0-rc4` and
    `v0.1.0-rc5`, built with Go 1.27.5. Each time the maintainer's rebuild
    made the same 15 files and signed, and the image read back anonymously
    from `ghcr.io` by its digest. Each draft was deleted; the tags stay;
  - one on 16 December on `v0.1.0-rc6`, because the release checks had
    changed, and the first under them: the workflow and `release.ps1` each
    found the tag signed by the maintainer, named as it was made and on the
    default branch; the list named 16 files, each once and each matching,
    with nothing unlisted; the rebuild on Windows made the same 15 files,
    with no `-Compare` asked for; and the signature verified for
    `rootwell-release@denyfirst.dev` and not for `file`. GitHub's record
    of the tag push shows the creation rule refusing it and only the
    administrator's bypass letting it through, while the rule against
    moving or deleting a tag needed no bypass. The draft was deleted; the
    tag stays;
  - one on 25 December on `v0.1.0-rc7`, with the signing script and the
    installer as the review left them: the same 15 files from the workflow, the
    maintainer's rebuild and a build made before the tag; and a signature good
    for `rootwell-release@denyfirst.dev`, but not for `file`, for another
    product or over a changed list. The draft was deleted; the tag stays;
  - one the same day on `v0.1.0-rc8`, because `release.ps1` and `build.sh` had
    changed (ADR 0122): the same 15 files in all three builds again, and the
    signature good for Rootwell alone. Its signed `rootwelld` restores without a
    terminal where the key file is there, as going back needs, and refuses, with
    nothing made, where it is not. The draft was deleted; the tag stays;
  - one on 27 December on `v0.1.0-rc9`, because `release.ps1` had changed
    (ADR 0124): the workflow first refused to build, since a pull request was open
    against `main`. The maintainer started the build by hand, which skips that
    question alone. The same 15 files in all three builds, and the signature good
    for Rootwell alone. The draft was deleted; the tag stays. The statement that
    pushes a tag asks for open pull requests by itself since then;
  - one the same day on `v0.1.0-rc10`, because `release.ps1` had changed again
    (ADR 0125): the same 15 files in all three builds, and the signature good for
    Rootwell alone. The draft was deleted; the tag stays;
  - four more on 27 and 28 December, on `v0.1.0-rc11` to `v0.1.0-rc14`, with the
    same signing and build scripts, for the owner's test on a rented server: each
    time the same 15 files in all three builds, the signature good for Rootwell
    alone, and the image read back anonymously. Each one's signed files then went
    over the one before on a real Docker, by the guide's own lines, back again,
    over it once more, and were removed. The drafts were deleted; the tags stay;
  - one on 29 December on `v0.1.0-rc15`, because `release.ps1` had changed (ADR
    0133): the same 15 files in all three builds, the signature good for Rootwell
    alone, and the image read back anonymously. Its files went over those of
    `v0.1.0-rc14` on a real Docker, back, and over them once more. The draft was
    deleted; the tag stays.
- **Install from a release** ([`install.md`](install.md)): one block of
  lines checks the signed list, `install.sh` and the compose file, then
  root runs `install.sh`. It installs Docker from the system's packages if
  it is missing, makes the vault in a real terminal (`SAVED`), and starts
  Rootwell; the same lines with a newer version upgrade it.
  - On 30 November 2026, on a new Ubuntu 24.04.5 machine with nothing
    installed, from a release build served locally and signed with a
    throwaway key: the lines without a registry installed Docker 29.1.3
    from Ubuntu and Rootwell in one go. The browser test then set up the
    account with a phone code and ten recovery codes, saved certificates,
    a PFX and a key, survived a restart, used Website check, Inspect and
    Convert, and downloaded a backup.
  - The LAN lines made a new authority for 192.168.81.20, and TLS 1.3 to
    that address verified with it. An upgrade copied the vault, kept the
    LAN setting and removed the old image; everything was still there.
    Going back restored the copy into a new directory; everything was there
    again. Rootwell came back after a reboot. Removal left no container, no
    image and no directory, and a new install after it worked.
  - The script refused, and changed nothing: the same release again (it
    only checks it runs), an older one, an image file of another release,
    a right image named as another version, the repository's template, an
    image from elsewhere, two images, a build line, no root, no version and
    an unknown option.
  - `scripts/install-lines-test.sh` runs the documented lines on every
    pull request. A good release hands root exactly its checked files; a
    changed compose file, script or image, another key, no signature,
    another release's list, or a missing file stops them. Four deliberate
    breakages of the lines were each caught.
  - Since the review of 16 December, the lines take only a list signed for
    Rootwell releases that names `install.sh`, the compose file and the
    release's image line for line. Before, a list the same key had signed
    for another Denyfirst product, served with a script of somebody else's,
    would have handed root that script; the test now serves exactly that,
    and lists that leave out any of the three files, and each stops.
  - Since the re-review of 18 December, the lines remove a download that
    did not verify by its exact names, never a pattern, and the test runs
    them in bash with `failglob` too, and in zsh where it is installed.
    Before, the offline lines left an unchecked `install.sh` for root in
    such a shell (ADR 0108).
  - Since the same re-review, `install.sh` takes the directories in `.env`
    only in the form Docker Compose reads the same, asks Compose where it
    mounts them, refuses a server whose vault or running release it does
    not know, and uses its own copies of the files it checked (ADR 0109).
    Before, ten of sixteen forms Compose takes were read as another
    directory; with a comment after each and Rootwell stopped, an upgrade
    left the new release running on the vault with no copy from before.
  - Since 19 December, `install.sh` refuses an image file before any change
    where Docker keeps images in its older store, which cannot load one:
    Debian 13's own Docker, Docker 25 to 28, and one upgraded from those.
    `install.md` has the setting that changes the store (ADR 0110). Before,
    Docker's own error stopped the install, with nothing of Rootwell's
    changed and no way on. An upgrade now removes only images no container
    uses. Docker's own clean-up, on 25 and 26 with the newer store, also took
    the one Rootwell runs. Installed, upgraded and started again on Debian 13
    with its own Docker, with and without a registry.
  - Since 22 December, `install.sh --back` returns to the release before the
    last upgrade, on the vault from before it, in a directory of its own.
    `/etc/rootwell/last-step` says what was begun, so a run stopped anywhere
    is finished by the same line, and a line that would do something else is
    refused. Its test kills it before every step of a first install, of an
    upgrade and of going back (ADR 0115).
  - On 25 December the signed files of `v0.1.0-rc7` were tried on the owner's
    installation of `v0.1.0-rc5`. The guide's lines upgraded it in 8 seconds;
    an upgrade whose connection was cut half way was finished by the same
    line; one that waited for an image without a network was ended by the line
    `install.sh` gives, and then finished. Each time the account, the
    certificates and the certificate authority were the same. Then
    `v0.1.0-rc5` was put back from a copy and upgraded once more, and is left
    so. Going back failed: `restore` asked for a terminal it did not need.
    Since then it asks for one only to type the recovery code, and CI
    installs, upgrades and goes back on a real Docker (ADR 0122).
  - With each dry run's signed files, on the same machine: the install
    lines as they are, with the real release key, only the download
    address pointed at the files, verified the signature, pulled the image
    from `ghcr.io` anonymously by its digest and started `rootwelld
    v0.1.0-rc1`, then `v0.1.0-rc2`; the browser test passed both times, and
    the removal lines left the machine clean.
  - The owner's own tests, from zero on a clean Ubuntu machine: the
    install lines checked and installed a release candidate's signed files,
    copied to the machine rather than downloaded, and the owner then used the
    pages as a new user would:
    - on `v0.1.0-rc2`, from 30 November: the setup code was hard to find,
      the sign-in page showed before any account existed, a file with two
      unrelated certificates asked for a choice that saving then refused,
      and watched websites and Request needed their own explanation. Since
      then the install ends with a setup link that fills in the code,
      sign-in leads to setup until the first account exists, separate
      certificates are named (ADR 0095), watched websites have their own
      page, and Certificates and Request say what they are for;
    - on `v0.1.0-rc3`, on 14 December: a certificate authority's key was
      refused without saying why (ADR 0096), the lifetime bar covered the
      days-left label, a typed password showed in clear and was not asked
      twice, the key panel opened out of view, and a saved field showed no
      sign of it. All fixed, and on the owner's questions Website check
      now says whether the website sends the certificate kept in Rootwell,
      and Inspect shows the public key (ADR 0097);
    - on `v0.1.0-rc4`, the same day: the fixes above passed. Three small
      things were left: which of the codes at the end of the install goes
      in the browser, an authority's sheet that offered to add a key, and,
      in a narrow window, the menu bar over the sheet. All fixed; the next
      release candidate carries them;
    - on `v0.1.0-rc5`, the same day: those three passed. The install now
      ends with the setup link, under "Open this link in your browser", a
      certificate authority's sheet says its key is never kept, and in a
      narrow window the sheet and dialogs stay above the menu bar.
- Fourteen CI checks:
  - Linux race tests;
  - vet on Linux, macOS and Windows;
  - pinned staticcheck, gosec and govulncheck;
  - fuzzing;
  - a reproducible-build check: scripts/build.sh twice, every release file
    the same to the byte;
  - one build command, and a release script that parses;
  - a container volume drill: seed, reopen, serve over HTTPS, refusals and
    restart; the release image's roots; both compose files held to a list
    of every setting they may have; `install.sh` against a stand-in Docker,
    and on a real one with a release's own files, and its reading of the
    settings against Docker Compose itself.
- Every night, govulncheck reads main and, once there is one, the latest
  published release, for Linux and for the pages' WebAssembly engine. A
  release build reads the tagged source for both too.
- The recovery guide's lines for a release server, as written, ran on a
  throwaway installation shaped as `install.sh` makes one, with the
  `v0.1.0-rc6` image, on 18 December 2026: a copy made on the host, a
  restore into a new directory, a restore refused with `.env` unchanged,
  and a lost key directory and key file rebuilt; 18 of 18 checks passed.
  The lines the guide gave before failed there.

## What does not exist yet

- A release with renewals, and with delivery to Rootwell's own server: `v0.2.0`.
- Delivery to other servers.
- An audit by a person.
- More than one account.

Each one has a phase in the plan.
