# ADR 0106: The page's engine holds no key function

## Status

Accepted on 18 December 2026, for findings D-F3 and D-F4 of the independent
review of 16 December, and for audit RW-20 of 22 November. It amends the
browser engine of [ADR 0087](0087-pfx-import-in-certificate-library.md) and
the reading of chosen files that Inspect, Convert and Certificates share.

## Context

- The browser engine is the Go core compiled to WebAssembly. Every copy of
  it registered every function: the page's copy held the private-key, PFX,
  request and key-match functions that only the one-shot workers call
  (RW-20).
- The page's copy also did work that touches private keys:
  - `rootwellReadFile` split every chosen file, and so decoded the key in a
    combined PEM or a key file;
  - `rootwellUnlockKey` opened an old-style locked PEM key with its
    password.

  The page's engine lives as long as the page. What Go allocates while it
  parses or decrypts a key stays in that engine's memory until it happens to
  be reused. The threat model said private keys are handled only in a fresh
  worker for each operation, and that was not true for these two.
- Clearing a parsed key set each `big.Int` to zero with `SetInt64(0)`. That
  only shortens the value: its words stay in the array. A parsed ECDSA key
  was not cleared at all.
- The worker that prepares a PFX for Certificates did not check that a
  message came from the page's own dedicated-worker channel, as the other
  workers do.

## Decision

- Every copy of the engine offers only the functions of its role.
  - A page offers only the public functions: inspect, explore, analyze,
    compare, the public exports and the verifications.
  - A worker names its role in `rootwellRole` before its engine starts:
    `file`, `private-key`, `pfx`, `certificate-pfx` or `csr`. It gets only
    that role's functions.
  - A window is always a page, whatever it names. A role the engine does not
    know is a page too.
- A new one-shot worker, `file-worker.js`, with its client
  `file-worker-client.js`, does the two jobs the page did:
  - it reads up to nine chosen files, at most 16 MiB together, and returns
    the engine's answer for each;
  - it opens an old-style locked key of at most 64 KiB with a password of at
    most 256 bytes.

  It works like the other workers:
  - a fresh worker for each operation;
  - the files go only after the worker is ready, as copies;
  - a 30-second deadline, and cancellation when the page moves on;
  - only answers of exactly the engine's shape are taken;
  - every buffer is cleared.

  Inspect, Convert and Certificates read files and open keys only through
  it. Choosing again, closing the Add dialog or the key sheet, or leaving
  the page stops the read. The Add dialog now also stops its PFX preparation
  when it closes.
- `wasm-loader.js` does not start the page if the page's engine offers any
  worker function, and it hands the page no file or key function.
- Clearing a parsed key zeroes every word of each exported value before
  setting it to zero, and clears the ECDSA private scalar. It stays best
  effort: copies inside the Go standard library cannot be reached. That is
  why the browser parses keys only in a worker whose whole memory goes with
  it.
- The PFX preparation worker refuses a message with an origin or a source
  before its engine starts.

## Consequences

- No function in a page parses a private key, a PFX or a request. Script
  injected into a page would still see the files the person chooses there.
  But it cannot ask the page's engine to do key work, and no key material
  waits in that engine's memory for a later read.
- Reading a file now starts a worker, which takes about a tenth of a second
  more.
- Each worker carries the whole engine, as before. Its own role decides what
  it offers, not what it contains.
- The served-file lists, the build context, the image's assets and the CI
  syntax checks gain the two file worker scripts.

## Rejected alternatives

- **Detect keys in the page and send only those files to a worker.** Telling
  a key from a certificate means reading the file. That is the work this
  decision moves out of the page, and two paths would be harder to keep
  equal than one.
- **Build separate engines per role.** It would make the worker binaries
  smaller, but it would add several WebAssembly builds to sign and
  reproduce for one release. A role switch gives the same functions
  boundary with one build.
- **A test-only role that registers everything.** The tests instead start
  one copy per role, as the browser does. No production path offers every
  function.

## Verified by

- `scripts/test-browser-wasm.mjs`: on the real engine, a page's copy offers
  only the public functions, each worker role only its own, and a window or
  an unknown role is a page.
- `scripts/test-workbench-file-worker.mjs`: the file worker and its client.
  It covers:
  - ready-first transfer, the deadline and cancellation;
  - exact answers, cleared buffers and one use;
  - the requests it refuses, and foreign messages.
- `TestPagesHoldNoKeyFunctionAndEachWorkerNamesItsRole`: the loader refuses
  a worker function in a page; pages read files only through the file
  worker; each worker names its role once, before its engine loads.
- `scripts/test-certificates.mjs`, `scripts/test-inspect.mjs`,
  `scripts/test-convert.mjs` and `scripts/test-request.mjs`: on the page's
  copy and each worker's copy of the real engine, as the browser starts
  them.
- `scripts/test-certificate-pfx-worker.mjs` and the private-key, PFX and
  request worker tests: each worker names its role before its engine starts.
  The PFX preparation worker refuses foreign messages.
- `TestDestroyPrivateKeyClearsSupportedValues`: the words of the RSA values
  and of the ECDSA scalar are zero after clearing.
