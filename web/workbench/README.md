# Rootwell pages

This directory holds the pages `rootwelld` serves after sign-in, their scripts,
the browser workers and the one stylesheet every page uses. The pages are
plain HTML and JavaScript with no dependencies. The browser engine is the Go
core compiled to WebAssembly (`rootwell.wasm`), built from the same code as
the `rootwell` command.

## The pages

The menu has ten pages. `/` leads to Certificates.

| Page | Route | Files | What it does |
|---|---|---|---|
| Certificates | `/certificates` | `certificates.html`, `certificates.js`, and `certificate-pfx.js` with `certificate-pfx-worker.js` from `cmd/rootwelld/auth` | Lists the saved certificates with the days each has left, where it is used and whether its key is kept; above them, what needs attention (ended or ending certificates, alerts off or failing, watched websites with a problem), each with its step, read once from `/api/alerts` and `/api/watch`; opens one in a side sheet; adds certificates, bundles, keys and PFX files; renews one, lists the requests waiting for their certificate, and shows what was replaced |
| Renewals | `/renewals` | `renewals.html`, `renewals.js` in `cmd/rootwelld/auth`, and `fresh.js` | Gets certificates from Let's Encrypt and renews them: leads through the names, the terms, the DNS and turning it on; shows how each renewal is doing, what a person has to install, what goes to a place on this server, and the DNS keys; has keys that somebody else may have replaced and the old certificates revoked (ADR 0135, ADR 0136) |
| Website check | `/website-check` | `website-check.html`, `website-check.js` in `cmd/rootwelld/auth` | Asks this server to read what an HTTPS website or internal server sends, explains the chain, and watches chosen sites every six hours through `/api/watch`; under the field, the watched sites and the names in kept certificates to check with a press, and four tiles on what a check shows until the first one |
| Watched sites | `/watched` | `watched.html`, `watched.js` in `cmd/rootwelld/auth` | Lists the watched sites with what the last look found, adds one by name and stops watching one |
| Inspect | `/inspect` | `inspect.html`, `inspect.js` | Shows who a certificate is for, who issued it, how long it lasts, whether its chain is complete, and whether a private key belongs to it; four tiles under the drop zone say so until a file is open |
| Convert | `/convert` | `convert.html`, `convert.js` | Turns a certificate, key or PFX into the format a server needs; four tiles under the drop zone name the common formats until a file is open |
| Request | `/request` | `request.html`, `request.js`, `request-keep.js` | Makes a CSR: a new key is made and kept by Rootwell, an existing one stays in the browser |
| Alerts | `/alerts` | `alerts.html`, `alerts.js`, and `fresh.js` | Saves where alerts go, Telegram and e-mail, sends a test, and lists what was sent |
| Account | `/account` | `account.html`, `auth.js`, `qr.js` and `passkey.js` in `cmd/rootwelld/auth`, and `fresh.js` | Changes the password, moves to a new phone, makes new recovery codes, adds and removes passkeys, and says how to get back in from the server; beside the cards, How you sign in sums up the password, the phone code, the passkeys and the recovery codes left, and asks for new codes when two or fewer are left |
| Installation | `/installation` | `installation.html`, `auth.js` (its installation mode) and `passkey.js` in `cmd/rootwelld/auth`, and `fresh.js` | Shows the names Rootwell answers to on port 4180, its certificate authority's fingerprint with a link to `/rootwell-ca.pem`, when the server certificate ends and how many certificates are saved; chooses a certificate of the operator's own for one name (ADR 0128); downloads a backup; says what `restore`, `key-rotate` and `key-export` do on the server |

Every change on Certificates names the list's change count the page last
read, and the server refuses an out-of-date one. After a save, the page takes
the new count from the save's answer and says Saved at once; a list read
already under way is waited for, not reused, so an add made right after a
save is not refused as out of date.

Sign-in (`/login`) and setup (`/setup`) also come from `cmd/rootwelld/auth`.
Sign-in takes the name and password, then a code from the phone or a
recovery code, in six boxes that sign in as the sixth digit arrives; when the
account has a passkey and the browser can use one, it also offers **Use a
passkey instead**. Setup takes a setup code from the
server, a name and a password, shows a QR code for an authenticator app, and
then the ten recovery codes, once. Once there is an account, setup says so and
leads to signing in; only a setup link for that account shows the form again
(ADR 0130). The link works in a page that is open already, and the field takes the
whole link as well as its code (ADR 0131). Both pages also link Rootwell's
certificate authority, `/rootwell-ca.pem`, for a browser that warned about the
page, and name the installer's step that ends the warning.

Every page links `/rootwell.css`, loads `/theme.js` for the colour scheme and
`/page-key.js` for the headers of its requests, and carries no inline style
or script. Every page but sign-in and setup also loads `/session.js`. The
stylesheet, `theme.js`, `page-key.js`, `favicon.svg`, the typeface and the
sign-in scripts (`auth.js`, `qr.js`, `codes.js`, `passkey.js`) are served
before sign-in so that the sign-in and setup pages work and look like the
rest, and so is `/rootwell-ca.pem`; everything else needs a signed-in
session.

The hidden Renewals page of that time and its older stylesheet were removed on
23 November 2026. The one there is now came on 1 January 2027, with real renewal.

## Shared files

- `rootwell.css` — the graphite design: tokens for light and dark, fixed
  sizes, the rail, cards, pills, the lifetime bar and the chain. Its motion
  is calm and short: a page and the blocks that load into it rise a little
  into place, a sheet slides in, a dialog grows from its middle, a lifetime
  bar fills up to today, and a small ring turns beside work under way
  (the `busy` class). Only opacity and position move. The scrim, the sheet
  and the dialogs stay outside every moving box. With reduced motion asked
  for, nothing moves.
- `ui.js` — helpers every page uses: elements built with `textContent`,
  icons, status pills that know when a certificate starts as well as when it
  ends, the lifetime bar, names read from a distinguished name with its
  escapes kept (an escaped comma never starts another attribute), the chain
  order, drop zones, a ZIP writer and a password maker.
- `theme.js` — the colour scheme switch; it remembers only that choice.
- `page-key.js`, from `cmd/rootwelld/auth` — the page key, the second half of
  a session beside its cookie (ADR 0119). It makes the key once, keeps it in
  the browser's storage for this address, and gives every script the headers
  of a request: `rootwellPage.headers(json)`. No other script writes those
  headers or reads the key. `rootwellPage.kept()` says whether the browser
  keeps it; sign-in and setup send nothing when it does not. It sends nothing
  itself.
- `session.js` — tells Rootwell that the page opened, with a POST to
  `/api/session/use`, and goes to the sign-in page when nobody is signed in;
  and Sign out. It talks only to those two endpoints of the session.
- `fresh.js` — the dialog that asks for a code from the phone when Rootwell
  answers 428; it sends the code to `/api/fresh`. When the browser can use
  passkeys, its **Use a passkey** button answers instead, through
  `/api/passkey/options` and `/api/passkey`. Certificates, Alerts, Website
  check, Watched sites, Account and Installation load it.
- `codes.js`, from `cmd/rootwelld/auth` — puts a code from the phone in six
  boxes. It stays one real field, its digits spaced to sit in the boxes
  drawn behind it, so typing, pasting, one-time-code autofill and screen
  readers work as with any field. The sixth digit sends the form. On sign-in
  and in the dialog, a letter, or **Use a recovery code** under the boxes,
  turns them into one plain field for a recovery code. It sends and keeps
  nothing itself.
  Every page with a code field or `fresh.js` loads it first.
- `passkey.js`, from `cmd/rootwelld/auth` — turns Rootwell's passkey options
  into the browser's WebAuthn request, always asking the device to verify
  the person, and returns the answer as the fields the server reads. It
  asks for no attestation and keeps nothing. Sign-in, Certificates, Account
  and Installation load it.
- `wasm-loader.js` — offers `rootwellEngine()`, which fetches `rootwell.wasm`
  from this server at its first call, with the session and without redirects,
  and hands the engine to the page. Opening a page fetches nothing
  (ADR 0129).
- `private-worker-client.js` and `private-key-worker.js`,
  `pfx-worker-client.js` and `pfx-worker.js`, `csr-worker-client.js` and
  `csr-worker.js`, `file-worker-client.js` and `file-worker.js` — one-shot
  workers for private keys, PFX files, requests and key matching, and for
  reading chosen files and opening old-style locked keys. The engine gives
  each worker only its own functions, and a page only the public ones.

## Security boundary

- Inspect, Convert and Request read the files a person chooses and make no
  request: their scripts and `ui.js` have no network, storage, worker or
  HTML-writing capability of their own. Files never leave the browser. What
  a chosen file holds is read in the one-shot file worker, not by the page's
  engine, which has no function that parses a private key (ADR 0106).
  Request's new keys are made by Rootwell itself: `request-keep.js` sends the
  names and details a person typed to `/api/requests/create`, after
  `/api/inventory` for the list's count, and reads no file (ADR 0091).
- Certificates sends what a person adds only to this Rootwell's own
  `/api/inventory`, `/api/certificates` and `/api/requests` endpoints, with the
  headers of `page-key.js` and same-origin credentials. A PFX is opened in
  its worker first; the server receives its certificate and the key encrypted
  again for the transfer, never the PFX itself or its password.
- Alerts reads and changes only `/api/alerts`. A saved mail password or bot
  token never comes back to the page: leaving its field empty keeps it.
  Saving or turning off a channel needs a fresh code (ADR 0092).
- No page asks for the Rootwell password again; only changing it on Account
  takes the current one. Downloading a key, deleting a certificate that has
  one, changing the password, the phone or the recovery codes, adding or
  removing a passkey, and downloading a backup need a code from the phone, a
  recovery code or a passkey in the last ten minutes. Without one the server
  answers 428 and does nothing; the page calls `rootwellFresh()` from
  `fresh.js`, which asks for the code in a dialog, and sends the same request
  once more. Cancel leaves everything as it was.
- Installation reads `/api/installation`, which changes nothing, and asks for
  a backup with a POST to `/api/backup`. The backup is a file, not JSON:
  `auth.js` fetches it and hands it to the browser as a download, under the
  name the server gives. It is the whole vault, sealed, without the instance
  key. A vault over 64 MiB gets 507, and the page says to copy it on the
  server with Rootwell stopped.
- A passkey works only on the name the page was opened on, such as
  `localhost` or a LAN name, never on an IP address; there the pages say so
  and the server refuses.
- Private keys, PFX files and requests are handled in a fresh worker for each
  operation, with a deadline, cancellation when the page moves on, and
  clearing of the bytes it was given. The server sends each worker script
  with its own policy: no network and no further workers.
- Every page is served with a strict Content Security Policy: scripts,
  styles, images, fonts and connections only from this server,
  `'wasm-unsafe-eval'` for the engine, and nothing inline.
- Text from certificates, files and the server is always written with
  `textContent`.
- Inspect forgets the certificate and any typed password when the page is
  hidden or left. Convert and Request forget files, keys and passwords when
  the page is left, when other files are chosen and after ten idle minutes.
  Byte buffers are cleared on a best-effort basis; browser memory, password
  strings, extensions and a compromised host cannot be fully controlled.

## Build the engine

`rootwell.wasm` and `wasm_exec.js` are not committed. They must come from the
exact Go version `go.mod` names.

PowerShell:

```powershell
$env:GOOS = "js"
$env:GOARCH = "wasm"
go build -trimpath -o web/workbench/rootwell.wasm ./cmd/rootwell-browser
Remove-Item Env:GOOS, Env:GOARCH
Copy-Item -Force (Join-Path (go env GOROOT) "lib/wasm/wasm_exec.js") web/workbench/wasm_exec.js
```

POSIX shell:

```sh
GOOS=js GOARCH=wasm go build -trimpath \
  -o web/workbench/rootwell.wasm ./cmd/rootwell-browser
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" web/workbench/wasm_exec.js
```

Then serve this directory with
`rootwelld serve <data-dir> <instance-key-file> web/workbench`, and open
`https://localhost:4180`. The daemon refuses to start when a page file or the
engine is missing.

## Tests

The page tests drive each page with the real engine and generated,
non-production material from `scripts/generate-convert-fixture.go`; no
sample file ships with the pages.

```sh
wasm=path/to/rootwell.wasm
runtime="$(go env GOROOT)/lib/wasm/wasm_exec.js"
node scripts/test-engine-loader.mjs "$wasm" "$runtime"
node scripts/test-certificates.mjs "$wasm" "$runtime"
node scripts/test-inspect.mjs "$wasm" "$runtime"
node scripts/test-convert.mjs "$wasm" "$runtime"
node scripts/test-request.mjs "$wasm" "$runtime"
node scripts/test-website-check.mjs
node scripts/test-session.mjs
node scripts/test-rootwelld-auth.mjs
node scripts/test-motion.mjs
```

`test-rootwelld-auth.mjs` drives the sign-in, setup, Account and
Installation pages and the fresh-code dialog, including a passkey at sign-in,
one added and removed on Account, and a backup that asks for a fresh code
once and arrives as a download. On Account it also checks How you sign in:
hidden until an answer comes, the recovery-code row and its badge at ten,
three, two, one and none, the passkeys row, and row buttons that only lead
to their card.

`test-motion.mjs` reads `rootwell.css` and every page: each animation is
short, moves only opacity and position, waits hidden only in its first
frame, and none loops but the work ring; no scrim, sheet or dialog sits
inside a moving box; in-progress words bring the ring; reduced motion stops
everything.

`internal/uicontract` checks the design tokens, contrast, the shared rail,
one stylesheet (`rootwell.css`) for every page and the capability boundaries
above;
`cmd/rootwelld` checks what each route serves, to whom, and under which policy.
