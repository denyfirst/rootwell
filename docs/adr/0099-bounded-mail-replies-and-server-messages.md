# ADR 0099: Bounded mail replies and a bounded server log

## Status

Accepted on 17 December 2026, for two findings of the independent review of
16 December. It adds a bound to the mail sender of
[ADR 0092](0092-alerts-by-email-and-telegram.md) and to how the HTTPS server
writes its own messages.

## Context

- The mail sender read the server's greeting and every reply with no limit
  on their size, only the 45-second deadline. A mail server, or whatever
  answers at its address and port, that sends without end fills Rootwell's
  memory for those 45 seconds. Telegram's answers were already bounded:
  16 KiB of headers and 64 KiB of body.
- Go's HTTPS server writes a message for every connection that fails its
  handshake, and Rootwell's had no `ErrorLog`, so every one went to the
  standard error output. Anybody who reaches the port can make it write one,
  and a client chooses how long some are: crypto/tls names every protocol a
  client offers, up to the 64 KB of its hello. The service ran with Docker's
  default log, which is never rotated, so the log could fill the disk.

## Decision

- One sending reads at most 256 KiB from the mail server, TLS included: its
  greeting, its certificates and every reply. The count wraps the connection
  under any TLS, so it holds before TLS, under TLS from the first byte, and
  after STARTTLS. Past it the sending stops with its own error, and the page
  says the mail server "sent far more than a mail server answers, so
  Rootwell stopped reading". A mail server sends a few kilobytes for one
  message.
- The HTTPS server writes at most ten of its own messages a minute, through
  `internal/loglimit`. It counts the rest and writes the count before the
  next message it lets through. Each message is one line: a line break or
  any other character that is not printable is written as an escape, so no
  message can start a line of its own, and a line stops at 2 KiB, enough for
  a panic's message and the top of its stack.
- The server is made in one place, `newServer` in `cmd/rootwelld`. An
  architecture test refuses an `http.Server` made any other way, one without
  `ErrorLog`, and net/http's own `ListenAndServe` and `Serve`.
- Docker keeps the service's output with its `local` driver, rotated: three
  files of at most 10 MB, the older two compressed. Both compose files say so,
  the boundary check refuses either without it, and the container drill
  checks the running server's log settings and what 100 broken handshakes
  leave in its log.

## Consequences

- A mail server that never stops sending costs at most 256 KiB and ends the
  sending at once, not after 45 seconds.
- Under a flood of broken handshakes the server writes about ten lines a
  minute, at most 20 KiB a minute, and the disk holds at most 30 MB of its
  output. The oldest output goes first: the line with the authority's
  fingerprint, written when the service starts, may be gone after a long
  flood. A restart writes it again.
- A message the server leaves out is lost; only how many is written.

## Rejected alternatives

- Leaving the mail sender to its deadline: 45 seconds at network speed is
  gigabytes.
- Writing no server messages at all: they are how the owner sees a browser
  that does not trust Rootwell's authority yet, or a panic.
- A per-address limit: anybody can come from many addresses, while a limit
  for all bounds the log whatever they do.
- Docker's `json-file` driver with rotation: it keeps the same files
  uncompressed; `local` is the driver Docker recommends to keep the disk from
  filling.

## Verified by

`TestEmailStopsReadingAServerThatNeverStops`,
`TestAFewMessagesAMinuteAreWrittenAndTheRestCounted`,
`TestAMessageLeftOutIsStillTakenWhole`,
`TestAMessageIsWrittenAsOneBoundedLine`,
`TestStrangersWriteOnlyAFewBoundedLinesToTheServersMessages`,
`TestEveryHTTPServerBoundsItsMessages`, `scripts/test-container-config.mjs`
and the container drill, `scripts/test-container-volume.sh`.
