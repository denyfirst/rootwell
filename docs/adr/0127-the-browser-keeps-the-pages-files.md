# ADR 0127: The browser keeps the pages' files, and every code sends itself

## Status

Accepted on 27 December 2026. It replaces what the audit's finding RW-21 was closed with
([the audit](../AUDIT-2026-11-22.md)), and changes what setting up a phone did with its
sixth digit.

## Context

The owner used `v0.1.0-rc10` on a rented server, through SSH, and could hardly go from
one page to the next: each took long, and the browser seemed to stand still.

1. **Every page downloaded the engine again, all 9.8 MB of it.** The first audit had
   found the same (RW-21), and the engine has been sent since with `Cache-Control:
   no-cache` and the time of its file, for the browser to ask with. But a released image
   records no times, so that the same source makes the same image: each file in it is of
   1 January 1970. Go's file server takes that for no time at all. It sends none, so the
   browser has nothing to ask with. The fix worked wherever it was tried from a folder,
   and never in a release.
2. **It was sent as it is**, though it compresses to a quarter.
3. **It had 15 seconds to arrive**, as every answer. A line that takes longer never gets
   the engine, and the page says that it could not start.

On a quick network none of it shows, and every test was on one. Measured with the
released settings over a line of 40 ms each way, from page to page:

| Line | Before | Now |
| --- | --- | --- |
| 20 Mbit/s | 4.3 s, 10 MB a page | 0.3 s, 5 to 14 KB |
| 4 Mbit/s | 20 s, 10 MB a page | 0.3 s, 5 to 14 KB |

The first page after an install takes 1.8 s and 6.2 s, with 2.8 MB.

Two more things came up while setting up the account:

4. **The code that confirms a phone waited for its button**, though the same boxes send
   the code by themselves on sign-in.
5. **The ten recovery codes broke at their dashes**, in two columns too narrow for them.

## Decision

1. **A file is known by what it holds.** `rootwelld` sends the SHA-256 of each of the
   pages' files as its `ETag`, and answers 304 to a browser that names it. Nothing
   depends on a file's time.
2. **That goes for all of them:** scripts, styles, icon, typeface and engine. They are
   public code, the same for everybody. The browser asks at every use (`no-cache`), so a
   new release shows at once, and what needs a session needs it for a 304 too.
3. **A page itself stays `no-store`**, and so does every answer of the API: after a
   sign-out, Back shows nothing.
4. **They are sent compressed** to a browser that takes gzip. None holds a secret or
   anything from a request, so their size tells nothing. No answer of the API is
   compressed.
5. **The engine and a backup have five minutes to arrive.** Both go only to somebody
   signed in.
6. **The sixth digit confirms a phone too**, on setup and on the Account page. The button
   stays, for a code that was corrected.
7. **A recovery code stays whole on its line.** A second column comes only where two fit, and
   on a phone the codes make neither page wider than the screen.

## Consequences

**A browser that does not trust Rootwell's certificate authority keeps no engine.** Edge
was tried with this server: after a click through the warning it asked for the 2.7 MB
anew on every page, and with the certificate trusted it got 304. Chromium holds nothing on
disk that came over a connection it could not check, so that what somebody else put there
once does not stay. That is right, and it is left as it is. Every page then takes what the
first one does. The guide says so where it has people trust the authority. (Since
[ADR 0129](0129-the-engine-comes-when-it-is-needed.md) a page takes the engine only once it is
needed.)

## Alternatives rejected

- **Have the page keep the engine itself**, in the storage a script can use, so that it is
  kept without a trusted certificate too. That would undo what the browser guards against,
  unless every page checked it against the server's digest, to help only those who skip
  a step they need for more than speed.
- **Give the files in the image a time.** The time of the commit would do, but the image
  has to be the same whoever builds it (ADR 0094), and a file with the same time and other
  content would be taken for the same.
- **Names with the hash in them, kept for a year.** One question less for each file, but
  every page and worker would need its names rewritten in each release. The questions go
  out together and cost one round trip.
- **Compress when the image is built.** It saves half a second once, at the first page
  after a start, and gives the build one more thing that has to come out the same.

## Checks

- `TestABrowserKeepsThePagesFilesThoughAnImageRecordsNoTimes` gives every file the time it
  has in an image. `TestAFileIsSentAsItIsCompressedOrNot` and
  `TestTheEngineAndABackupHaveTimeToArrive`.
- `scripts/test-install-on-docker.sh` asks an installed release twice for one file, and
  the second answer has to be 304.
- `scripts/test-rootwelld-auth.mjs` for the sixth digit and the codes.
