# ADR 0135: Certificates that renew themselves

## Status

Accepted on 30 December 2026. This is the plan of Phase 3c, and of the release that carries it.
It takes Cloudflare out of that phase and puts deSEC in its place, with three more ways beside
it. It amends
[ADR 0066](0066-retry-and-cloudflare-protocol-foundations.md),
[ADR 0081](0081-fixed-acme-environments-and-production-receipt-trust.md) and
[ADR 0092](0092-alerts-by-email-and-telegram.md).

## Context

A person renews every certificate in Rootwell by hand (ADR 0091). That still works with
certificates that last a year. It will not for long: Let's Encrypt goes from 90 days to 64 on
10 February 2027 and to 45 on 16 February 2028, and no public authority may give more than
100 days from 15 March 2027 and 47 from 15 March 2029.

To get one, somebody has to prove that the name is theirs. Rootwell listens on no public
address, so an authority cannot ask it anything. What is left is a record in the DNS, and so
Rootwell needs the right to write one. That right is the dangerous part of this phase:

- **A token of most providers opens the whole domain.** Cloudflare's documents name no limit
  below a zone. Whoever took such a token could lead the website and the mail elsewhere, which
  is worse than anything a certificate allows.
- **deSEC can limit a token to one record,** by zone, name and type, and to the addresses it
  works from. It costs nothing. Borte chose it for the same reason and has used it with
  Let's Encrypt on real servers.
- **A way without any token is coming, and is not here.** With `dns-persist-01` one record is
  written once, by hand. On 11 December 2026 Let's Encrypt said that the work on it is paused,
  and named no date.

The protocol code kept since November speaks only to Let's Encrypt's staging service and to
Cloudflare. Nothing in the service calls it.

## Decision

### What a person does

1. **Once: Let's Encrypt.** On a new page, Renewals, the person opens Let's Encrypt's
   agreement and agrees. Rootwell makes an account there, with a key of its own and no e-mail
   address.
2. **Once: the DNS.** The person says where the domain's DNS is, and gives the key for it. The
   page prints the lines that make a narrow one, ready to paste on their own computer, with
   nothing left to fill in.
3. **Once for each name, and only where that DNS cannot give a narrow key: one record.** The
   page gives one `CNAME` to add there. It never changes again.
4. **On the certificate: "Renew by itself".** Rootwell proves the names at once, and says that
   it works or what is missing. Nobody finds out two months later.

A new certificate can be had the same way, from its names alone.

### Where the DNS is

| The domain's DNS is at | What Rootwell writes to | Another account needed |
|---|---|---|
| deSEC | that one record | no |
| Amazon Route 53, Azure DNS | that one record: both can limit a key to it | no |
| a DNS server of one's own | that one record, by RFC 2136 with a key the server limits to it | no |
| anywhere else, Cloudflare and Google included | a small zone at deSEC, reached by one `CNAME` | yes, a free one |

So deSEC is one way and no condition. It comes first because it alone serves everybody, a
provider without any interface for programs included. Only who needs it is asked for it.

### The key opens one small zone, or one record, and nothing else

`_acme-challenge.shop.example.com` leads to `shop.example.com.<zone>`, where the zone holds
nothing but such proofs: a free name under `dedyn.io`, or a small zone of the person's own.
One token is enough for every name, and the real domains stay out of its reach. A name whose
own domain is at deSEC can do without the `CNAME`, with a token for that one record.

The same measure holds for the other three: a key that can do more than write the proofs is
refused where the provider lets Rootwell see it, and where it does not, the page says so.

Rootwell refuses a token that

- can manage other tokens, or
- may write anything by default, or
- may write anything but `TXT`, or
- may write a whole zone that holds something else than proofs.

It says which, and how to make the right one. The token is sealed in the vault, goes only to
deSEC, and is never shown again. The page says how to tie it to the server's address.

### One renewal

1. **When.** Let's Encrypt says when it wants a certificate renewed (RFC 9773), and Rootwell
   takes a random moment in that time. Without an answer it is two thirds of the certificate's
   life. No number of days stands in the code.
2. **A new key each time,** made in Rootwell, of the kind the old one had where Let's Encrypt
   takes it, otherwise ECDSA P-256. It is sealed in the vault before anything is asked for it.
3. **The proof.** Rootwell writes the `TXT` record and waits until every name server of the zone
   shows it, and five minutes more: deSEC has copies in many places, and Borte's first real
   order failed without that wait. Where port 53 is closed to the outside, it waits ten minutes.
4. **The certificate** is taken only when its key is the one just made, its names are exactly
   those asked for, its dates are sound, and its chain leads to a public root Rootwell already
   carries (ADR 0118). Until then the old one stays as it is.
5. **It takes the old one's place** as a renewal by hand does (ADR 0091), and the record goes.

Every step is written into the vault before it is taken. After a crash Rootwell goes on with
the same order: it does not begin a second one, and it removes a record it left behind. One
order runs at a time.

### A renewed certificate is not an installed one

A renewal ends in the vault. Delivery (Phase 3d) then puts the certificate on the server Rootwell
runs on; on every other server a person still does it. So the most dangerous mistake here would be silence: Rootwell renews, says
that all is well, and the website ends with the old certificate. Today an alert forgets a
certificate the moment a newer one takes its place.

- **The old one's reminders go on** until the new one is in use: at the renewal, and 14 and
  7 days before the old one ends, and on that day. They say what to do and until when.
- **Rootwell sees it by itself** where it can: once every watched website that served the old
  one serves the new one. Elsewhere the person presses "It is installed".
- **The certificate Rootwell itself is opened with** (ADR 0128) needs nobody. It is the first
  that renews from end to end.

### When it does not work

- **It tries again** after an hour, then two, up to once a day, and does not hurry after a
  restart. "Try now" works fifteen minutes after the last try.
- **What only a person can mend is told at once:** the token was refused, the `CNAME` is
  missing, a `CAA` record forbids it, the agreement changed. Rootwell never agrees to a new one.
- **What passes by itself is told after a day.**
- **The 30-day alert is not sent** for a certificate that renews itself, or it would go out
  before every single renewal. Those at 14 and 7 days and at the end stay.

The words are Rootwell's own. What Let's Encrypt or deSEC wrote is not shown.

### What needs a fresh code

Agreeing, the token, turning renewal on or off, getting a new certificate, a new account key,
saying that one is installed, since that ends its reminders, and going on after a restore
(C111). A session somebody took is not enough for any of them.

### After a restore

Nothing goes out until a person says "Go on with renewals". A backup may be opened for a trial,
or beside a server that still runs, and two Rootwells would work at the same names. Renewals and
alerts say that they wait, and the ordinary reminders at 30, 14 and 7 days count meanwhile.

### What goes

All the protocol code of November, and not only Cloudflare's: it was made for single steps that
a signed-in person takes against the staging service, and for two pinned roots. Three small
packages take its place, one for each place Rootwell speaks to: `letsencrypt`, `desec` and
`dnslook`, the last two after Borte's. What counts when to renew (`renewalpolicy`) stays. The
architecture tests that name files deleted in November go too.

There is one authority, at one address, and both are part of the code. No page, file or variable
can name another. The tests have an authority of their own, and an architecture test holds every
program to the real one.

An ended certificate that Rootwell renewed itself is deleted with its key 30 days after its end.
With 45 days there would be twelve more keys a year for each name. One that a person added stays.

## What somebody gains who takes

| What | With it | Without |
|---|---|---|
| a signed-in session | sees names and dates | cannot change renewals: that needs a fresh code |
| the deSEC token | may write proofs, so could get certificates for those names | reaches no website, no mail, no other record |
| a backup, without the recovery code | nothing: the token, the account key and the keys are sealed | |
| a backup and the recovery code, or the server | the token, the account and every key kept here | |

Against the token alone one more line helps, which the page offers: a `CAA` record that names
Rootwell's account. With it Let's Encrypt gives nothing to any other account, and where it is
the only such record, no other authority gives anything. After a stolen server or backup the guide
says, in this order: delete the token at deSEC, give Rootwell a new account key, renew every
certificate.

**Every name in a public certificate is public,** in logs that anybody can read. The page says
so before the first one, since names of inner servers tell something. A wildcard tells less.

## What it does not do

- Put a certificate on another server than its own.
- Other authorities, names that are not in the public DNS, IP addresses, client certificates.
- More than 25 names in one certificate, or go through a proxy.
- Revoke a certificate.
- Tell Let's Encrypt which certificate is replaced (`replaces`, RFC 9773): Go's library cannot
  send it. A renewal with the same names is free of the limits that matter without it. Five
  certificates a week for the same names remain, and Rootwell stops at three.

## Alternatives rejected

- **Cloudflare first, as planned.** Its code is here, but the token would open whole domains, and
  a page can warn and not protect. Whoever has a domain there adds the one `CNAME`, and never
  gives Rootwell that token.
- **A plug-in for each provider.** Each one is code that holds a key to somebody's domain. The
  `CNAME` serves them all. A provider gets code of its own only where it can limit a key to the
  proofs, and where many companies already are.
- **deSEC alone.** Some companies take no account at a further place. Who already has a DNS that
  can give a narrow key should need nothing else.
- **Wait for `dns-persist-01`.** Nobody knows when. How a name is proven is kept apart from the
  rest, so it can become the simplest way later.
- **Try it with the staging service first.** Staging has other accounts, so a domain whose `CAA`
  record names the real one would refuse the trial. Rootwell proves the names at the real service
  instead and stops before the certificate. That uses up none of the week's certificates and
  writes nothing into the public logs.
- **A server on port 80.** Rootwell would have to be open to the internet.
- **Certbot or lego inside.** Many more modules and providers, for a small part of them.
- **A process of its own for all this,** as Borte has. The token and the keys lie in one vault that
  `rootwelld` has open, so a second process would keep little from it.
- **Release it in pieces,** renewals first and delivery later. The owner decided on 30 December
  2026 that the next version comes out when all of it is ready: a renewal that still needs a
  hand on the server is half a renewal.

## The work

Seven pull requests, each finished by itself, and one release at the end, `v0.2.0`. Until then
`v0.1.0` stays the version people install. Nothing of this work is reachable before the sixth, so
until then a fix for `v0.1.0` can go out from `main` on any day.

1. **The connectors:** Let's Encrypt, deSEC, and a reader for the DNS, after Borte's, which real
   servers have tried. The old protocol code and its fences go. Tried against Pebble, Let's
   Encrypt's own test authority, and a stand-in for deSEC.
2. **The engine.** The records in the vault, the steps, the waits, and going on after a crash,
   stopped on purpose between every two steps.
3. **More places to write:** Amazon Route 53, Azure DNS, and a DNS server of one's own.
4. **The reminders,** the watched websites, and Rootwell's own certificate.
5. **Delivery** to the server Rootwell runs on (Phase 3d), after a decision record of its own.
6. **The pages** for all of it, designed as one: Renewals, the switch on a certificate, the proof
   at once, a certificate from names alone, where it is delivered.
7. **The way back.** Restore, a stolen backup, the guide and the threat model. Then a real domain,
   a real renewal with nobody signed in, a dry run, and the release.

It is done when a certificate for a real name renews and is served with nobody signed in, when
the same works after the server was switched off in the middle, and when a person who was not
told anything sets it up from the page alone.

## What the engine settled

The second part is `internal/renewal`. It holds to the plan above. What the plan left open is
decided so:

- **Nothing it needs is in memory.** At each turn it reads the vault and does the one thing that
  comes next. A stop is therefore no special case, and a step that is taken twice does no harm.
- **Only the order itself can be asked for twice,** when Rootwell stops before the answer is kept.
  Let's Encrypt gives the same order again while that one waits for its proofs, and another costs
  nothing.
- **A certificate whose answer was lost is asked for again** in the same order, with the same key,
  for a day. It may have been made, and a second one would count against the week. Meanwhile other
  certificates renew, but for one with the same names: Let's Encrypt could give it this very order.
- **Every name is looked at before anything is written,** so a person hears of all the names that
  lead nowhere at once, and not of one a day.
- **A proof is on the list of what has to go before it is written.** What no order needs is taken
  out of the DNS, and off the list only then. That a DNS service is out of reach delays no
  certificate.
- **Ten minutes are enough only when nobody disagrees.** A name server that answers and lacks the
  proof is waited for. After an hour the try has failed, and Let's Encrypt was not sent to look.
- **A wait is as long as Let's Encrypt or deSEC asks,** and at most a week and an hour. A later time
  was written by a clock that was wrong, and is not waited for.
- **A person's hand counts more.** A certificate they put in the old one's place is the one that
  renews from then on, and its names are proven again when they are others. Whoever deletes the
  certificate, or puts one there that Let's Encrypt cannot give, ends the renewal. An order that
  runs ends with it.
- **"Try now" repeats what failed.** After a proof that failed it proves again, and costs no
  certificate. On a renewal that is well it gets the next certificate early, as after a stolen key.
- **One damaged record stops all renewals,** and the server's log says so. What was changed by
  somebody else is not passed over.

It was switched off on purpose before and after everything that goes out and after every write into
the vault: against a stand-in for the outside, and again, through the real connectors, against
Pebble. Each time one new certificate came, and no proof, key or order was left. The same was done
with every write failing, every request failing, every answer lost, and a person coming in between.

## Tried, and still to be tried

- Go's own resolver reads the `TXT` record at a name server of our choice. It does not tell a
  `CNAME` that leads to a name without records yet, which is what the first look at a name
  finds. So Rootwell gets a small reader for that one question, as Borte has.
- Still open: how long deSEC takes today with 25 names in one order. It takes 300 changes a day for a zone.

## Sources

Read on 30 December 2026: Let's Encrypt on
[64-day certificates](https://letsencrypt.org/2026/10/07/64-day-certs.html),
[profiles](https://letsencrypt.org/docs/profiles/),
[limits](https://letsencrypt.org/docs/rate-limits/),
[chains](https://letsencrypt.org/certificates/),
[CAA](https://letsencrypt.org/docs/caa/) and
[the state of `dns-persist-01`](https://community.letsencrypt.org/t/is-there-a-current-timeline-for-dns-persist-01-in-production/254629);
[RFC 9773](https://www.rfc-editor.org/rfc/rfc9773.html); deSEC on
[tokens](https://desec.readthedocs.io/en/latest/auth/tokens.html) and
[limits](https://desec.readthedocs.io/en/latest/rate-limits.html); Cloudflare on
[token permissions](https://developers.cloudflare.com/fundamentals/api/reference/permissions/).
