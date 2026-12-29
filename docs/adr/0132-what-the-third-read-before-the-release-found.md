# ADR 0132: What the third read before the release found

## Status

Accepted on 28 December 2026. It amends
[ADR 0126](0126-one-wrong-key-does-not-end-an-install.md),
[ADR 0128](0128-a-certificate-of-the-operators-own.md),
[ADR 0129](0129-the-engine-comes-when-it-is-needed.md),
[ADR 0130](0130-an-account-is-not-made-twice-and-trusting-is-one-paste.md) and
[ADR 0131](0131-the-browsers-warning-ends-with-one-line.md).

## Context

Six changes were merged after the second read (ADR 0125): they came from the owner's install
of the release candidates on a rented server. Four AI readers that had not seen them written
read them, each a part: the installer, the server, the pages and the documents. Everything
they found was tried again before it was taken.

They found nothing of high severity, six points of medium and about twenty smaller ones. Two of
the readers found the first one below, each on its own.

## The installer and the guide

1. **The file with the authority was from before** after `serving-names` or a restore
   (medium). The line for browsers then trusted an authority that Rootwell no longer has, and
   after a stolen backup one whose key somebody else may hold. The guide writes the file
   anew in the step after each, and `serving-names` says so itself.
2. **Nothing said how to move to another server** (medium). Whoever followed the pages for a
   restore on a new machine met a new instance key that does not open the old copy. The guide
   has the lines now, tried on a real Docker with a release candidate.
3. **On a server behind its provider's address translation, the lines had an address that
   leads nowhere** (medium): the server knows itself by a private one. The step says so first
   where that is likely, and to put in the one the person connects to.
4. **A recovery code could be crossed out while it was needed.** When the setup stopped after
   the vault was made, which is rare, the installer said that the code opens nothing. Whoever
   believed it could have lost the vault for good. It looks now at what is there: with a
   vault and its key, the code is to be kept.
5. **The line for Windows could trust an older file**, where `ssh` is missing and a file of
   that name lay there from another server. It makes a file of its own each time, and uses no
   command that a Windows PowerShell opened from PowerShell 7 lacks.
6. **A question answered with yes and then interrupted left the rule for SSH there**, unchecked.
   The rule goes again. A run that is killed outright, or a server that loses its power in
   that second, still leaves it: `/etc/ssh/sshd_config.d/00-0-rootwell-` and the account's name.
   `sudo sshd -t` says whether SSH takes it.
7. Smaller: `NO_COLOR` counts though `sudo` drops it; the question says that SSH reads all its
   settings then; the refusal of `setup-code` names the account, which somebody who forgot it
   finds nowhere else.

## The pages

8. **Request signed with a key file that was no longer the chosen one** (medium). While the
   engine was on its way, for seconds since ADR 0129, the form stays open. A file, a name or a
   kind of key changed then did not count, and nothing said which key was used. What counts
   now is what the form shows when the engine is there. With a key that Rootwell makes chosen
   meanwhile, nothing is made until the person asks again.
9. **"Add the key" and Inspect went on after they were left.** The key of one certificate could
   be sent for checking while another one was open, though never saved with it, and Inspect
   opened a file on a page that was hidden. Both end their wait. Inspect says so.
10. **A setup whose last answer was lost said that it did not go through**, and then offered a
    line that the server refuses: the account was there. The page asks the server and leads to
    signing in, which says that the recovery codes were not shown.
11. Smaller: after five wrong codes the setup begins again with its code still filled in;
    Inspect says that it forgot the certificate, not that a key file is missing; "Stop using
    it" stays where there is no other certificate to choose.

## The operator's own certificate

12. **A name with Rootwell's own certificate could be given a second one** (medium). Once
    that one ended, browsers that knew Rootwell by its authority at that name were refused, and
    alerts linked there. Each name has one certificate now: the page refuses a name that
    `serving-names` gave, and `serving-names` the name chosen on the page.
13. **The certificate in use could end with no reminder** (medium). When a newer one took its
    place in Certificates and did not fit, Rootwell rightly stayed with the old one, and
    reminded only of the new one. It reminds of the one in use, and the Installation page says
    why the newer one is not shown.
14. **A renewal saved without its issuers' certificates took over at once**, and browsers that
    opened Rootwell the day before refused it. While the one in use is valid, such a one
    waits; once it has ended, the new one is shown, since it can only be better.
15. **After a restart, a newer certificate that cannot be opened hid a good one.** The one before
    it is shown.
16. The start says that a certificate has ended or is gone, not that browsers get it.

## Alternatives rejected

- **Show the operator's certificate at a name of `serving-names`, and Rootwell's own again once
  it has ended.** No name has to be given up first. But a certificate that those computers do
  not trust shuts them out at once, and which one a browser meets would depend on the day.
- **Give a renewal the issuers of the one before it.** It works until that one is deleted, which
  is what people do with an old certificate, and then stops without a word.
- **Keep the form of Request closed while the engine comes.** On a slow line that is minutes in
  which a wrong name cannot be put right.
- **Ask what address the server has from outside.** Rootwell and its installer ask nobody on the
  internet about the server they are on.

## Consequences

Moving a name from Rootwell's own certificate to one of the operator's takes one more command on
the server. The guide says which.

A certificate kept here without its issuers' certificates cannot be completed later. The page
says that it lacks them, and the guide gives the way around it.

These stay as they are. After **Stop using it**, Rootwell listens on the server's address until
its next start. An account that gets a new password and phone, and whose last answer is lost,
is not told apart from a setup that failed; the line for a new link works then.

## Checks

- `TestLinuxANameOfRootwellsKeepsItsOwnCertificate`,
  `TestLinuxARenewalWithoutItsIssuersWaits`,
  `TestLinuxADamagedNewerCertificateLeavesTheOneBefore`, `TestLinuxTheNewestThatFitsIsShown` and
  `TestLinuxTheStartAndTheRegularLookFindTheOwnCertificate`, which covers what the service does at
  its start and every six hours: no test had called that before. The reminder is in
  `TestLinuxANewerCertificateTakesTheShownOnesPlaceByItself`.
- `scripts/test-request.mjs`, `scripts/test-inspect.mjs`, `scripts/test-certificates.mjs` and
  `scripts/test-rootwelld-auth.mjs` leave or change each page while it waits. A file in them
  notices when it is read before the engine is there; only Convert had such a one.
- `scripts/test-install-script.sh` for the installer, `scripts/test-trust-lines.mjs` for a computer
  without `ssh`, and the guide's lines for a move and a restore by hand on a real Docker.
- The real `Import-Certificate` of Windows took what the new line brings, in a store of its own
  that is gone again. **Still not tried on a Mac.**
- The changed pages in a real browser against the real service.
- The code was broken on purpose in more than fifty places. Two went unnoticed at first and have
  a check since; every other one failed its test. Without a test of their own are a choice that
  cannot be written down and a certificate that changes between two reads.
- No person has audited these changes either.
