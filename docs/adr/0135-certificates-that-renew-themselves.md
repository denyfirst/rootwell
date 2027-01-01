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

The same measure holds for the other three. They do not say what a key may do, so Rootwell finds
out by asking (see "What the places settled").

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
  before every single renewal. Those at 7 days and at the end stay, and the one at 14 days when
  its renewal fails.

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
says, in this order: delete the token at deSEC, give Rootwell a new account key, and have every
certificate replaced and the old ones revoked (see "What the way back settled").

**Every name in a public certificate is public,** in logs that anybody can read. The page says
so before the first one, since names of inner servers tell something. A wildcard tells less.

## What it does not do

- Put a certificate on another server than its own.
- Other authorities, names that are not in the public DNS, IP addresses, client certificates.
- More than 25 names in one certificate, or go through a proxy.
- Revoke a certificate on its own. A person says that somebody else may have its key.
- Tell Let's Encrypt which certificate is replaced (`replaces`, RFC 9773): Go's library cannot
  send it. A renewal with the same names is free of the limits that matter without it. Five
  certificates a week for the same names remain, and Rootwell stops at three. Only to replace a key
  somebody else may have it asks for all five.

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
5. **Delivery** to the server Rootwell runs on (Phase 3d), after a decision record of its own:
   [ADR 0136](0136-a-certificate-is-put-in-its-place-on-the-server.md).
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

## What the places settled

The third part adds `route53`, `azuredns` and `dnsupdate` (RFC 2136, for a DNS server of one's
own). What all places share, deSEC with them, is in `dnsplace`.

**A key is asked for something that changes nothing.** Amazon, Azure and a DNS server look at the
rights of a key first, and only then at what it asks for. So Rootwell asks to take away a record that
is not there, under a name nobody has. A refusal says that the key has no right to it; "it is not
there" says that it has one. A key is refused when it may change

- a `TXT` record at a name that is not for proofs,
- an address at such a name, or
- an address at the very name of a proof.

Only a plain refusal counts as one. Any other answer is no answer, and the key is not used. This is
asked when a key is given and again each time it is used, since a person may widen it later. A key
that is too wide writes nothing any more, but what Rootwell wrote with it is still taken out.

**What this does not see** is a right to one more name or one more type, which a person gave on
purpose: Rootwell would have to guess it. Whoever reads the log of the place finds the questions
there, as refused requests with `rootwell-check` in them.

**A zone whose own name begins with `_acme-challenge`** holds nothing but proofs, so a key for all of
it is as narrow as one can be. That is the way for a server that gives a key a whole zone or nothing,
as PowerDNS does without a script of its own.

**The rights a key needs:**

| Place | Rights | For |
|---|---|---|
| Route 53 | `GetHostedZone`, `ListResourceRecordSets` | the hosted zone |
| Route 53 | `ChangeResourceRecordSets` | the hosted zone, with conditions: these names, type `TXT` |
| Azure DNS | `Microsoft.Network/dnszones/TXT/read` and `write` | each record set by itself |
| BIND | `grant <key> name <record> TXT;` in `update-policy` | each record |
| Knot DNS | an `acl` with the key, `update-type: TXT` and the names, matched as equal | the zone |

**No value of anybody else is lost.** A DNS update names single values. Amazon and Azure keep all
values of a record as one set, and change it as a whole. Rootwell names the set it read when it puts
another in its place, and both refuse that when somebody changed it meanwhile. Then it reads again.
A set at Amazon that answers by weight, place or alias is left as it is.

**At Azure an empty set stays** when the last proof goes, and the DNS does not show it. Azure ties a
role to the record set, and says nothing about what becomes of it when the set is deleted.

**An answer from a DNS server counts only with the key's signature.** Without one it can refuse and
nothing else. Knot DNS says the same, unsigned, of a key it does not know and of one without a right,
so a key is first asked to change nothing at all: every key the server knows may do that, and gets a
signed answer.

**A clock that is wrong is told by itself:** Amazon and a DNS server refuse a good key then, and it
would look like a wrong one. PowerDNS says only that it refuses.

**A DNS server of one's own** may stand in the network Rootwell is in. It is not asked on Rootwell's
own machine, nor where a cloud keeps its secrets, whatever its name leads to.

Tried with BIND 9.18, Knot DNS 3.2 and PowerDNS 4.7, each with a narrow key, keys that are too wide,
an unknown one, a wrong secret and a clock an hour behind; and from an order to the certificate with
BIND as the DNS of the name and Pebble as the authority. Those tests run where the servers are
installed, which CI does not do. **Amazon and Azure themselves were not tried:** there was no account
to try them with. Their connectors are held to what the two document by strict stand-ins, and the
signature for Amazon to the examples Amazon publishes. The page has to say so until somebody has tried
them.

## What the reminders settled

The fourth part is in `renewal` and `alerts`. In the same write in which a new certificate comes,
the one before it goes on a list of those whose newer one is not installed yet. Everything here hangs
on that list, and not on the renewal: turning the renewal off installs nothing.

**Rootwell takes a certificate for installed only when all it knows agrees:**

- a website it watches serves the new one, or Rootwell's own pages show it,
- none of them still shows an older one, and
- the certificate names no more places where it is used than Rootwell sees.

A website that does not answer counts with what it served last. One that is used in three places
while one website is watched waits for a person's word. This asks once too often now and then. The
other mistake would be silence about a server that everybody forgot.

**A person's word ends it for good,** also for the ones before. So does a certificate they put in its
place by hand: they know of it. A new certificate that is deleted brings the ordinary reminders of the
old one back.

**A person hears of a new certificate an hour after it came,** once, with what to do and until when.
What Rootwell can do with it by itself is done by then. The reminders at 14 and 7 days follow, and the
one on the last day, always about the old certificate. One that would come within three days of the
first message is left out. When a second renewal comes before the first was installed, both are one
thing to do and are said once.

**Rootwell's own certificate** needs no rule of its own. Rootwell looks for the newer one as soon as it
is in the vault, and at every start, for a crash can come in between. Its pages count as a website that
is watched. When that certificate is also for other names, the message says that its own pages have it,
and that the other servers do not.

**A failure is told once for as long as it lasts,** and again when the reason changes, or when it comes
back after things went well. What passes by itself is told after a day, as planned. The reminder at 14
days needs a failure too: a certificate of 45 days renews 15 days before its end, and one hour of delay
would send that reminder for nothing.

**When the renewals cannot be read** from the vault, every certificate that is the newest of its kind
is reminded of at 30, 14 and 7 days, as if none renewed itself, and the message says why.

What alerts say and remember of certificates that have nothing to do with renewals stays as it was,
to the letter. Tried over months of a clock made for it, with a person who installs what they are told
to and with one who never does; and with the real pages of Rootwell for its own certificate.

## What the pages settled

The sixth part is the page Renewals, one button on a certificate, what `install.sh` puts on the
server, and what the packages before it lacked for that. It holds to the plan. What was open is
settled here; what concerns the server is in
[ADR 0136](0136-a-certificate-is-put-in-its-place-on-the-server.md).

**Four steps, and each is asked for only while it is open:** the names, the terms, the DNS, turning it
on. Whoever has an account and a key that fits sees two of them. The page finds out by itself what is
missing, from the names.

**Where the DNS is, Rootwell looks up and does not ask.** The name servers of a zone tell it for deSEC,
Amazon and Azure. Only where all of them belong to one of these is it taken for that. Elsewhere the page
shows five choices, and one of them, "Anywhere else", is right for everybody.

**The lines for Amazon and Azure run in the shell each has on its own website.** So nobody installs
anything or signs in on a further computer. They end with one line, which goes back into Rootwell as it
is. Names and IDs in them are checked letter by letter when the lines are made, for a person runs them with
all their rights. What is there is kept: a user of that name gets one more record to write, and no second
key. At Azure each record gets its role by itself, and for that it has to be there, so an empty one is
made. We have run them with programs that answer as those of Amazon and Azure do, and never with the real
ones. The page says so beside them.

**deSEC has no such shell,** and making a token there is a few small steps on its website. Rootwell
could do them with the person's password, or with a token that manages tokens. Both would put the whole
account into its hands for a minute, so a person does them, once, and Rootwell looks at the result
before it keeps the token. A token without its first, empty policy is refused, for deSEC then lets it write
everything.

**A key that may do too much is not repaired.** The page shows how to make another one. A key that is for the
zone and lacks a record is widened by that record alone, and keeps its secret.

**What is seen in use is never shown as waiting.** The engine looks after its list every few
minutes, and a page that is opened in between would ask a person to do what is done. Nor is a certificate
shown as waiting while Rootwell puts it on its own server.

**The page looks again by itself** while an order runs, every few seconds, and stops with it. That is
not counted as use of the session: a page left open signs nobody in for longer.

**The link to the terms is only shown when it leads to letsencrypt.org.** The address comes from
the authority, and a person is to read what they agree to at the place it says it is from.

**One question at a time leaves Rootwell for a person,** with a minute to answer. Ten open pages do not
make ten requests to a DNS service, whose limits are counted for the whole account.

**A certificate on a watched website that is one of Rootwell's own newest** is told of as that, and no
longer as "another certificate".

On 1 January 2027 the whole way was walked from the page alone, in a browser, with Let's Encrypt's
own test authority, a stand-in for deSEC and a real nginx. A wrong secret was refused. The first
certificate was there after 20 seconds and then on the website. The next one took its place there by
itself. That walk found two things, both mended: the page asked to install what was on its way, and what
was already in place.

## What the way back settled

The seventh part is what a person does after a server or a backup was stolen. The plan above said
that Rootwell revokes nothing. That was wrong, and is changed. Let's Encrypt says on its page about
revoking that its agreement asks for it: whoever knows that somebody else has the key of a certificate has to
have it revoked. A guide that sends people to another program for that would be half a guide.

**One thing to press, and not four.** A person says that somebody may have the key, for one
certificate or for all of them. The rest is Rootwell's:

1. A new certificate comes at once, with a new key. An order that runs already made its key, so
   somebody may have that one too. It goes on, for it may be the only one that works, and what comes of
   it is replaced again.
2. The old one goes on a list, as a whole certificate. It is revoked from there even when somebody
   deletes it meanwhile. What the old one replaced is on that list too, until it ends.
3. It is revoked once the person says that the new one is installed everywhere, and nothing is seen to
   use the old one: no watched website, no place on this server, and not Rootwell's own pages. What
   cannot be read counts as in use. (At first it was revoked without that word, as soon as nothing was
   seen to use it. See "What a fresh reading changed".)

**Revoking first would shut the visitors out.** A browser that looks refuses the website from then on, and
only the person knows whether that is worse than what somebody does with the key. So there is a button,
"Revoke now", and it says so before it does it.

**How it is asked for.** With the key of the account, and the reason that the key is known. The
account that got a certificate may always do so, also once the key is gone from the vault. A new
account key does not change that: it is the same account. Let's Encrypt says "it is revoked already" to
a second request, which is what was wanted, so a lost answer does no harm. Whoever has the old key of the
account may be faster and change it, which shuts Rootwell out. Then a person agrees to the terms again. That
makes another account, and by Let's Encrypt's page it may revoke the same certificates once it has proven their
names. What fails is tried again after an hour, then ever more seldom, and holds up no renewal.

**Only what Rootwell got itself.** For a certificate a person brought, the page and the guide say that
whoever issued it has to revoke it.

**After a restore it waits like everything else.** The server the backup is from may still run and use
what would be revoked.

**What it does not reach.** Browsers learn of a revoked certificate from lists, hours later, and some
do not look at all. So a new key, and a `CAA` record with the account's address, are worth more than
revoking. And what was deleted before is on no list; it ends by itself.

Tried with Let's Encrypt's own test authority: the account that got a certificate has it revoked, with
the right reason, and another account does not. And it was switched off at every point between a person's
word and the last of it.

On 1 January 2027 the whole of it was walked once more, with the real service, the same test authority, a
stand-in for deSEC and a real nginx:

- **A renewal in which Rootwell was killed 34 times,** once before and once after each kind of request,
  with nobody signed in. After 22 seconds the website showed the new certificate. One was made, and no proof
  was left in the DNS. The order was placed twice, for its first answer was lost.
- **A backup of that moment, restored.** Nothing went out, though a renewal was due.
- **Then the three steps for a stolen copy, from the page alone.** Ten seconds after "Go on with renewals" the
  website showed a certificate with a new key, and a few seconds later both certificates before it were revoked.
  Since the fresh reading, a person says first that the new one is installed.

That walk found one thing, which is mended: the page did not follow a revocation that was about to
happen, and showed the old state until somebody loaded it again.

## What a fresh reading changed

After the seven parts, everything since `v0.1.0` was read once more by readers who had not written it. What
they found is mended. This is what it changed in what was decided above:

- **Nothing is revoked without a person's word.** Rootwell had an old certificate revoked as soon as one
  watched website or one place showed the new one. A second server with the same certificate, which Rootwell
  knows nothing of, would have shut its visitors out, for good. What Rootwell sees can hold a revocation back,
  and never allow one. The word is "It is installed", or "Revoke now", and both say what follows.
- **The order after a copy was taken is another.** The password and the phone come right after the new
  instance key, for whoever can sign in could take the new keys too. And the `CAA` record belongs to the
  steps, and is no longer only an offer: with an old DNS key somebody may have proven the names for an account of
  their own, which then needs no DNS key for a while.
- **An account somebody took is followed by one with a new key.** Agreeing again used the key that was there,
  which is the one they have.
- **A name that a wildcard beside it speaks for is left out,** for Let's Encrypt refuses both in one order.
  Where a person types both, the page says so.
- **A `CNAME` that a wildcard gives is none for the proof.** It is gone at the moment the proof is written at
  that name.
- **A key that replaces another has to be good for all of it.** Rootwell keeps the one before until then. One
  token at deSEC may serve several domains, and the page lists them together.
- **At deSEC a value of another program can be lost,** when that program writes at the same name in the moment
  between Rootwell's look and its change. deSEC knows no "only if it is as it was". Borte and Rootwell on
  one record would be such a case. Names of their own avoid it.
- **A clock that is wrong has its own reason.** A certificate that is not valid yet by the server's clock was
  called a mistake of Let's Encrypt, and the next order would have brought another. When the clock is far
  ahead, nothing that goes by it is deleted.
- **A list that is full is found before the order,** and not after a certificate was made that has no room.
- **When the account was taken, one press leads on.** "Make a new key" said that the terms have to be agreed to, and
  the page had no way to do that. Now it opens that step.

## One more module

The reader for the DNS takes questions and answers apart with `dns/dnsmessage` of `golang.org/x/net`, the seventh
module a release is built with. This record was missing until the fresh reading.

- **Whose it is:** the Go project's, under Go's own licence, and moved along with every version of Go. Go's
  standard library carries a copy of this package and uses it for every name it looks up, but does not offer it to
  programs. Rootwell needs it to ask one name server of its choice, and to see a `CNAME` that leads nowhere.
- **How much of it:** this one package. It imports nothing but two packages of the standard library, and brings no
  other module. One file of Rootwell uses it, which `internal/architecture/dependencies_test.go` holds.
- **Its faults:** the Go project lists 39 for the whole module on 1 January 2027, nearly all in its readers for
  HTML and HTTP/2, which no release contains. One is in this package: an answer with a broken `SVCB` or `HTTPS` record ended
  the program (GO-2026-5942). It is mended since `v0.56.0`, and Rootwell has `v0.65.0`. `govulncheck` reads it on every
  change, and every night.
- **Its limits:** an answer is at most 64 KiB, and is read with a time limit. `FuzzDNSAnswer` holds that no answer ends
  Rootwell.
- **Instead of it** there would be a reader of our own for what anybody on the way can send. Borte made the same choice.

## Tried, and still to be tried

- Go's own resolver reads the `TXT` record at a name server of our choice. It does not tell a
  `CNAME` that leads to a name without records yet, which is what the first look at a name
  finds. So Rootwell gets a small reader for that one question, as Borte has.
- deSEC takes 300 changes a day for a zone, and 50 questions a minute for an account. Rootwell asks for all proofs
  of a zone at once and writes them at once, so 25 names need a few requests. This is held by a test, and was not
  tried with deSEC itself.

## Sources

Read on 30 December 2026: Let's Encrypt on
[64-day certificates](https://letsencrypt.org/2026/10/07/64-day-certs.html),
[profiles](https://letsencrypt.org/docs/profiles/),
[limits](https://letsencrypt.org/docs/rate-limits/),
[chains](https://letsencrypt.org/certificates/),
[CAA](https://letsencrypt.org/docs/caa/) and
[the state of `dns-persist-01`](https://community.letsencrypt.org/t/is-there-a-current-timeline-for-dns-persist-01-in-production/254629);
[RFC 9773](https://www.rfc-editor.org/rfc/rfc9773.html); on 1 January 2027 on
[revoking](https://letsencrypt.org/docs/revoking/); deSEC on
[tokens](https://desec.readthedocs.io/en/latest/auth/tokens.html) and
[limits](https://desec.readthedocs.io/en/latest/rate-limits.html); Cloudflare on
[token permissions](https://developers.cloudflare.com/fundamentals/api/reference/permissions/).

For the places, on the same day: Amazon on
[changing record sets](https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html),
[limits by name and type](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/specifying-conditions-route53.html) and
[signatures](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html);
Azure on [record sets](https://learn.microsoft.com/en-us/rest/api/dns/record-sets/create-or-update) and
[roles for one of them](https://learn.microsoft.com/en-us/azure/dns/dns-protect-zones-recordsets);
[RFC 2136](https://www.rfc-editor.org/rfc/rfc2136.html) and
[RFC 8945](https://www.rfc-editor.org/rfc/rfc8945.html); and the guides of
[BIND](https://bind9.readthedocs.io/en/latest/reference.html),
[Knot DNS](https://www.knot-dns.cz/docs/latest/html/reference.html) and
[PowerDNS](https://doc.powerdns.com/authoritative/dnsupdate.html).
