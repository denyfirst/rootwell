# ADR 0134: The key library moves to the version that refuses a damaged key

## Status

Accepted on 29 December 2026. It updates the module that
[ADR 0033](0033-encrypted-pfx-key-export.md) adopted. No module is added or
removed.

## Context

The weekly look at the pinned versions (ADR 0117) was started by hand before the tag of
`v0.1.0`, and said that `github.com/youmark/pkcs8` had moved the same morning. It writes
private keys locked with a password, so what changed was read before the tag was made.

The cipher takes one block of start value and whole blocks of data, and panics at anything
else. Both lengths come from the file. The library did not look at them: of ten keys damaged
in their lengths, nine made the version Rootwell had panic.

None of them reaches it in Rootwell. A locked key from outside is opened by Rootwell's own code
with Go's standard library, which reads both lengths first (ADR 0113). The library reads back
only what it has just written itself. All ten were tried on Rootwell before the tag, and it
refused each. So `v0.1.0` went out with the version it had been tested with, and this change
came after it.

## Decision

| Module | Was | Now |
|---|---|---|
| `github.com/youmark/pkcs8` | `v0.0.0-20240726163527-a2c0da244d78` | `v0.0.0-20261229062344-9cfb1fd311db` |

What changed, read from the sources of both versions as Go fetched them: nine lines that
return an error for a wrong length, a test of them, and the list of Go versions the library is
tested with. What it writes is the same, and so are its licence and its own `go.mod`.
The checksums come from the Go checksum database.

`software.sslmate.com/src/go-pkcs12`, which reads PFX files, was looked at for the same fault.
It checks both lengths, and Rootwell checks the first before it.

## Consequences

- Nobody has to update for this. It comes with the next release.
- Should a later change ever give the library a file from outside, a damaged one is an error and
  not a panic.

## Rejected alternatives

- **Move it before `v0.1.0`.** The release would have carried a module a few hours old for a
  fault that does not reach it, and the dry run would have had to be made again.
- **Hold it in `scripts/pins-held.json`.** That is for a version decided against. This one is
  small, read in full and better.

## Checks

- `TestALockedKeyOfTheWrongLengthIsRefused` gives ten damaged keys, as DER and as PEM, to
  Inspect, to Export and to the library. With the version before, it fails; with Rootwell's own
  two looks at the lengths taken out, it fails too.
- The licence test (ADR 0133) finds the library's text unchanged.
