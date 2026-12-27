# ADR 0128: Rootwell can be shown with a certificate of the operator's own

## Status

Accepted on 27 December 2026. It adds to [ADR 0088](0088-keybash-foundation.md), which gave
Rootwell its own certificate authority, and takes nothing of it away.

## Context

Rootwell keeps certificates for other servers, and could not use one itself. Whoever opened
it from several computers had to trust Rootwell's own authority on each. A company with an
authority of its own, or with a public certificate for its domain, has browsers that trust
its certificates already. The owner asked for it, set from inside Rootwell.

## Decision

1. **The certificate is chosen among those kept in Rootwell**, on the Installation page. It
   is one with its matching key. There is no second upload: the key has one place, the
   reminders before it ends are the ones every certificate has, and one made with Request
   has a key that never left Rootwell.
2. **It is shown at one DNS name, and at that name alone.** The client says in its first
   message which name it wants. `localhost`, the addresses and the names of `serving-names`
   keep the certificate of Rootwell's authority. So a wrong choice, or an ended certificate,
   shuts nobody out: `https://localhost:4180` opens as before.
3. **From then on Rootwell answers to that name too**, with `:4180`, exactly. The person
   types the name for a certificate with a wildcard; the page suggests `rootwell.` below it.
4. **The server decides what fits.** The certificate covers the name, is valid now, is not
   an authority's, may identify a server, and has a key browsers take from a website: RSA of
   2,048 bits or more, P-256 or P-384. Ed25519 and P-521 are fine to keep here, and no
   browser would open a page with them.
5. **Choosing and going back need a fresh code** (C111), and take effect at once, with no
   restart. Neither can be done from the name it would take away.
6. **A renewal is followed.** When a newer certificate takes the chosen one's place in
   Certificates and fits, Rootwell shows that one and keeps it as the choice. It looks when a
   certificate or a key is saved, at every start and every six hours.
7. **The certificate in use is not deleted**: the page says to choose another one first. One
   that ended is still shown at its name, so that the browser and the page say what is wrong.
   Alerts then link to a name that opens.
8. **`--listen` takes any address of the server's once a certificate is chosen**, as the name
   may lead to any. An address that no name leads to is no longer a reason not to start:
   Rootwell says so and does not listen there. Otherwise going back on the page would keep
   Rootwell from starting at the next reboot. An address that is no such address, or every
   address, still refuses the start.

## Consequences

**The key of the certificate in use stays open in the memory of the server** for as long as it
is used, as the key of any website does. Every other key stays sealed until it is asked for.
The guide says to take a certificate for Rootwell's name alone, where there is a choice: then
whoever took this key could stand in for Rootwell, and for no other server.

A name shared with a website is a bad one for another reason. Browsers use only HTTPS for a
name that Rootwell has answered at, on every port, for a year (C112). The page asks for a name
of Rootwell's own.

Browsers keep the engine when they trust the certificate (ADR 0127), so pages are quick from
the first computer on, with nothing to install there.

A person signs in anew at the new name, and a passkey works only at the name it was added at
(C113). Opening the name from other computers still takes two steps outside Rootwell: the name
has to lead to the server, and the server has to listen on its address. The page says when it
does not.

## Alternatives rejected

- **Replace Rootwell's certificate at every name.** A certificate for a DNS name fits neither
  `localhost` nor an address, and an ended one would shut everybody out, the person who could
  change it first of all.
- **Give the files on the command line.** The key would lie in a file beside the vault, and
  each renewal would be work on the server.
- **Get the certificate from an authority by itself (ACME).** That comes with renewal in
  Phase 3c. What it gets will be a certificate kept here, and then this shows it.
- **Listen on every address once a name is chosen.** Rootwell never does that (C112).

## Checks

- `TestLinuxACertificateOfTheOperatorsIsShownAtItsNameAlone`,
  `TestLinuxACertificateThatDoesNotFitIsNotChosen`,
  `TestLinuxANewerCertificateTakesTheShownOnesPlaceByItself` and
  `TestLinuxAnEndedMissingOrUnreadableChoiceShutsNobodyOut` ask a running server over TLS.
- `TestANameOfTheOperatorsIsADNSNameBrowsersCanOpen`,
  `TestOnlyACertificateBrowsersTakeFromAWebsiteIsShown`,
  `TestTheChoiceOfACertificateIsKeptApartFromTheAuthority` and
  `TestListenTakesOnlyCoveredHostAddresses`.
- `scripts/test-rootwelld-auth.mjs` for the card on the Installation page.
