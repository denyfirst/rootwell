# ADR 0129: The engine comes when it is needed

## Status

Accepted on 28 December 2026. It adds to
[ADR 0127](0127-the-browser-keeps-the-pages-files.md), whose rules for what a browser keeps
stay as they are.

## Context

With `v0.1.0-rc11` the owner found the pages quicker, and still saw them stand still, above
all on the way to Convert.

Certificates, Convert, Inspect and Request each fetched the engine as they opened: 2.7 MB,
used or not. ADR 0127 has the browser keep it. A browser that only passed over the warning
about Rootwell's certificate keeps nothing, so there every one of these pages fetched it anew.

Leaving a page does not take back what is on its way. Through an SSH tunnel all of
Rootwell's connections are one, and what the server has already handed to it is delivered
first: the next page waits behind an engine that nobody wants any more.

Measured in Edge over one shared line of 4.5 Mbit/s, 90 ms there and back, as the owner's
was, from page to page, each opened a second after the one before:

| Browser | Before | Now |
| --- | --- | --- |
| Passed over the warning | 5.4 to 5.5 s, 2.6 MB a page | 0.4 to 0.5 s, 5 to 16 KB |
| Trusts the certificate, first such page | 1.4 s | 0.5 s |
| Trusts the certificate, later pages | 0.4 to 0.5 s | 0.4 to 0.5 s |

## Decision

1. **Opening a page fetches no engine.** `wasm-loader.js` offers one function,
   `rootwellEngine()`. Its first call fetches the engine, and later ones get the same.
2. **It is fetched as soon as somebody is about to need it**, so that it comes while they
   choose: when a file field is opened, when a file is dragged onto the drop zone, when Add or "Add
   the key" is opened, and when Request is told to use the person's own key.
3. **A wait is said.** When the engine is not there within 0.3 s, the page says that it is
   getting ready, and that a slow connection takes a few seconds. Other files chosen
   meanwhile take the place of the first, and a page or panel that was left says nothing
   afterwards.
4. **An engine that did not come is fetched anew at the next try**, with no reload. The page
   says to check the connection and the sign-in. An engine that is refused, because it offers
   a page what only a worker may hold (ADR 0106), is refused at every try.
5. **Nothing private is taken before the engine is there.** A key file is not read, and a
   password stays in its field: had the engine not come, it would have to be typed again.
6. **What went wrong stands right under the drop zone.** On Convert and Inspect it stood below
   the tiles, out of sight on most screens, whatever it was about.

## Consequences

**The first file a person opens waits for the engine.** Over the line above it was open 4.3 s
after it was chosen when the file window had been open for 3 s, and 6.4 s after it was dropped
at once. Before, that time had passed while the page was read, if the person stayed on it.
The wait comes once for each browser that trusts the certificate, and once for each page
opened in one that does not.

A person who only looks at the list, checks a website or makes a request with a new key never
fetches the engine.

Trusting Rootwell's authority is still the way: the browser then keeps the engine, and nobody
else can stand in for the server.

## Alternatives rejected

- **Fetch it when the page is idle.** That is what fills the line for the next page.
- **Fetch it when the pointer comes near the drop zone.** The drop zone is most of the page:
  a person on the way to somewhere else would cross it.
- **Stop the download when the page is left.** The browser does. What is already in the
  tunnel still comes first.
- **Have the page keep the engine itself**: rejected in ADR 0127, for the same reason still.
- **A smaller engine.** Leaving out what debuggers read saves 2%. The rest is Go's runtime
  and the reading of certificates.

## Checks

- `scripts/test-engine-loader.mjs`, with the real engine: nothing is fetched at opening, one
  engine for all who ask, a new try after one that failed, and the refusal of one that offers
  too much.
- `scripts/test-convert.mjs`, `scripts/test-inspect.mjs`, `scripts/test-request.mjs` and
  `scripts/test-certificates.mjs`: when each page asks for the engine, what it says meanwhile
  and when it fails, and that a wait that was left does nothing more.
- Each of these behaviours was broken on purpose, and the tests failed.
