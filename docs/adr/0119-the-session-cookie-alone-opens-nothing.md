# ADR 0119: The session cookie alone opens nothing

## Status

Accepted on 24 December 2026. It closes RW-02, the last finding of the audit of
22 November 2026 that had to close before the first release. It amends
[ADR 0088](0088-keybash-foundation.md) and
[ADR 0112](0112-no-try-goes-uncounted.md).
[ADR 0124](0124-what-the-read-before-the-release-found.md) changes points 4 and 5 and the
second and third points of what it does not do, and adds one: two servers opened at
one address.

## Context

Browsers do not keep cookies apart by port, and they send Secure cookies to
`http://localhost` as well. Most people reach Rootwell at
`https://localhost:4180`, over an SSH tunnel or on the server itself. Any other
program they open at `localhost` in the same browser, on any port, receives
Rootwell's cookies.

This was tried on 24 December 2026 with Rootwell's own service, built from main,
in Microsoft Edge 159. A person signed in, then opened a plain web server on
another port of `localhost`. That server received both cookies, and from its own
process:

- it was signed in: it read the saved certificates and the installation;
- it was given a new phone key for the account, as a sign-in counts as a fresh
  code for ten minutes. With it, it could have moved the account to a phone of
  its own;
- with the cookie of a known browser it tried five wrong passwords, and the
  person's own browser then had to wait before it could sign in.

A name of Rootwell's own (ADR 0088) only narrows this: a program on another port
of that name receives the cookies too.

What a page keeps in its own storage is different. Browsers keep that apart by
scheme, name and port. In the same trial the other program's page saw none of it.

## Decision

1. **Two secrets, kept in two places.** The browser makes a page key once, 32
   random bytes, and keeps it in the storage of Rootwell's own address. Rootwell's
   pages send it with every request, in the header `X-Rootwell-Page-Key`. A session
   belongs to the page key its sign-in or setup came with. Rootwell keeps only the
   key's SHA-256, in memory, with the session.
2. **The API answers only to both.** A request with the right cookie and no page
   key, a wrong one, two, or one of another shape counts as not signed in. It ends
   nothing, spends no code and does not count as use, so whoever holds the cookie
   alone cannot sign the person out or keep an old session alive either.
3. **The cookie still opens the pages.** A browser cannot send a header when it
   follows a link. The pages and their scripts are the same public code for
   everyone and hold nothing of the person's.
4. **A known browser is its cookie and its page key together.** The account keeps
   one digest over both. The device cookie alone leaves its failures with the name
   and the address, like anyone's.
5. **The page says that it is in use.** Loading a page no longer counts, since
   only the cookie vouches for it. Every page with Sign out sends
   `POST /api/session/use` when it opens, with both secrets. If the answer is that
   nobody is signed in, the page goes to the sign-in page.
6. **The sign-in page asks who is signed in.** The server cannot tell from the
   cookie alone, so `/login` and `/setup` no longer redirect by themselves; their
   script asks and goes on to Certificates. A browser that lost its page key
   therefore meets the sign-in form, not a circle of redirects.

Nothing changes in how a person signs in. A browser that keeps no site data for
Rootwell's address cannot stay signed in, and the sign-in page says so before a
password is sent.

## Why the browser makes the key

The server could make it and hand it out with each new cookie. Then every answer
that moves a session to a new token would carry one, and a tab that closed before
it kept the key, or a second tab asking in between, would be signed out. A key the
page makes has no such moment: all tabs of the address read the same one, and the
server never sends it back.

It stays the same after a sign-out, because it is half of what makes the browser a
known one. That is why it must never be enough: alone it opens nothing at all, and
the cookie beside it is new at every sign-in, at every step of it and at every
fresh code, and scripts cannot read it.

## What was not chosen

- **Only a token in the page's storage, no cookie.** It would close this finding,
  but a flaw that let a stranger's script run in the page could then carry the
  whole sign-in away. The cookie stays out of any script's reach.
- **Storage of one tab** (`sessionStorage`). Every new tab would ask for a new
  sign-in and end the last one.
- **Another name for the browser**, such as `rootwell.localhost`. Its cookies are
  shared by every port as well, and a page can open that name on its own port.
- **A cookie path or name.** Neither is a border between programs.

## What it does not do

- A program that can read the browser's own files, or its memory, has both
  secrets. It runs as the person, and nothing a website does keeps it out.
- The other program can still overwrite or delete the cookies of `localhost`. That
  signs the person out of the browser, and lets nobody in: a cookie put in place
  of theirs does not match their page key.
- It can still use up the tries for the account's name and the shared loopback
  address, as anyone could before. A browser that signed in before does not wait
  for those (ADR 0112).
- Browsers known before this change count as new ones once, until their next
  sign-in.

## Verified by

- `cmd/rootwelld/page_key_test.go`, `scripts/test-session.mjs` and
  `scripts/test-rootwelld-auth.mjs`. Bent on purpose in 54 ways, 28 in the server
  and 26 in the pages, each was noticed by a test.
- The trial above, run again with the fix on the same machine and browser. The
  other program still received both cookies. With the cookie alone, with an empty
  page key and with a made-up one it read nothing, was given no phone key and
  could not sign the person out; five wrong passwords left the person's own
  browser free to sign in. A second tab, a fresh code and a browser that had lost
  its page key all worked as described here.
