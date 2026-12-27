# ADR 0125: What the second read before the release found

## Status

Accepted on 27 December 2026. It amends
[ADR 0105](0105-forwarding-for-one-account-and-a-restore-that-opens-every-record.md)
and [ADR 0124](0124-what-the-read-before-the-release-found.md).

## Context

ADR 0124 changed how a browser is known, what a page says of its session, the limit on
headers, the lines for SSH, the release path and Website check. Two readers that had not
seen that written read it, each a part, and tried what they suspected. Everything they
found was tried again before it was taken.

They found nothing of high severity, one point of medium, three of low and twelve
notes. The medium one is in the guide, not in the program.

A third reader then read what closed them. It found three points of low severity and
three notes, all in what was new; they are closed too, and in the list below.

## The session

1. **A sign-out does not keep two servers apart** (medium). The guide said to sign out of
   one server before the tunnel goes to another. To the browser both are one site, so a
   second server that somebody took over can leave a script there, a service worker,
   that sees every later request to the first, the password and the phone's code
   included. In Microsoft Edge it got both, after a sign-out. Nothing that the first
   server sends can stop that. The guide says now to use a browser profile for each
   server.
2. **A connection has at most thirty requests open.** ADR 0124 lets each request bring
   64 KiB of headers. HTTP/2 packs them so well that 650 KB, sent over forty connections
   of 250 requests, held 800 MB, where it had been 260 before. With thirty requests it
   is 130.
3. **The dialog for a code leaves no page.** Where the session had ended while it was
   open, the sixth digit went to the sign-in page, though such a page stays since
   ADR 0124. The dialog closes, and the page says that the session has ended, whether a
   code or a passkey was asked for.
4. **Two sentences blamed the wrong thing.** A key's password of more than 256 bytes was
   told that the person may be signed out, and a file that could not be made after the
   session ended, that the key may not belong to its certificate.

## The lines for SSH

5. **A rule that `install.sh` cannot read is no longer passed over.** It looked for rules that
   go by where a connection comes from in what `sshd` says that it reads. It missed one
   with a word in quotes, and one so long that `sshd` cuts the line, as a list of sixty
   addresses is. It then gave lines for the whole account, which opened Rootwell's port
   to every place and took from one place what it had. It asks the other way round now:
   whether every rule goes by the account alone, in words that it knows.
6. **Where one goes by the place too, the lines are for that connection alone**: this
   account, from this address, to this address and port, in a file named for all of
   them. That is exactly what `sshd` was asked about, so nothing opens or closes for any
   other connection. Where a rule goes by something that `sshd` was not asked about, or
   that `install.sh` cannot read, there are no lines. Before, the guide told people
   what to write. For three of the four ways in which a server can refuse, its lines took
   something away or did not help, and its way for a place opened the port to every
   account from there.

## The release path

7. **`release.ps1` reads past replaced objects from its first question on.** It asked
   first which commit the tag is on, so another tag in the place of the real one was
   followed, and that commit's own check ran on the machine that signs. Nothing would
   have been signed. A list of grafts, git's older way to the same end, is not read
   either, nor is the commit-graph, git's own list of which commit comes after which: git
   believes it without a look at the commits.
8. **`check-release-workflows.mjs` takes a job's name only as plain letters on one
   line**, since a name in quotes, or continued on the next line, is the same name to
   GitHub. And it holds every line of the job that may write issues, not only the lines
   it had thought of.

## Website check

9. **What is known of the first address outlasts the second.** When the second address
   took the rest of the 15 seconds, the page said only that the check did not finish.
10. **A key of a kind that Rootwell does not know is named as one reason** why a certificate
    cannot be read. It is not damaged then.
11. **Nothing more goes out in a stop.** The alerts that are due came after the watched
    websites also when Rootwell was stopping. One sent then could not be written down,
    and would have been sent again. What a check under way finds is written down, and said
    after the start.
12. **The page asks for five seconds whether the session ended**, not without end, and
    says that it did only when the server says so.
13. **A long name keeps its sentence.** The page showed no answer of 300 characters or
    more, and a name can have 253.

## What was not chosen

- **`Clear-Site-Data`, or a service worker of Rootwell's own**, against the second server's.
  The second server is asked last, and leaves its own whatever the first one said.
- **Another port for each server.** Rootwell answers only under the names and the port it
  was set up with. That check keeps other sites out, and an exception for this is not
  worth its price.
- **A smaller limit on headers.** Fifteen large cookies of other programs at `localhost`
  are to fit, as ADR 0124 says.
- **Lines for SSH that are for a whole network.** Only the person knows which places a rule
  is for. `install.sh`, run from another place, gives the lines for that one.

## What it does not do

- **A server that somebody took over still gets what is typed into its own pages.** A
  browser profile keeps only the other servers out of its reach.
- **The number of connections has no limit.** Rootwell listens on the server's own
  loopback, or on the addresses that the person names. Who reaches the port can still
  fill memory with many connections, at the price it had before ADR 0124.
- **`install.sh` gives no lines** where a rule goes by a routing domain, by a name that SSH
  looks up, or in words that it cannot read, or where it is not run over SSH: what `sshd`
  says to its question may then differ from what it does with the connection.

## Verified by

- `scripts/test-ssh-rule.sh`, on OpenSSH itself on Ubuntu 24.04 and Debian 13: twelve
  servers with a rule for a place, each in what the lines open and in what stays for six other connections,
  letter by letter; `scripts/test-install-script.sh`; `scripts/test-release-script.sh`.
- `cmd/rootwelld/https_test.go`, over HTTP/1.1 and HTTP/2, and `website_turn_test.go`;
  `internal/websiteprobe/faults_test.go`; `scripts/test-session.mjs`,
  `scripts/test-rootwelld-auth.mjs`, `scripts/test-request.mjs`,
  `scripts/test-convert.mjs` and `scripts/test-website-check.mjs`.
- Bent on purpose in 71 ways, 13 in the lines for SSH, 14 in the release path, 18 in the
  server and 26 in the pages, each was noticed by one of these.
- Microsoft Edge, with Rootwell's own service. A second server at the same address, after a
  sign-out from the first, held the password and the code typed into the first one
  later. On three pages, a code typed after the session had ended closed the dialog, and
  the page stayed and said so.
- Memory, with a trial of its own: forty connections, each with as many requests as it may
  have open and as many headers as Rootwell takes.
