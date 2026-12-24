# ADR 0117: What is behind is said once a week

## Status

Accepted on 24 December 2026. It adds to
[ADR 0107](0107-five-modules-move-to-their-latest-versions.md) and
[ADR 0116](0116-one-release-standard-for-every-denyfirst-product.md).

## Context

Every version Rootwell builds with is written down, and none moves by itself:
somebody reads what changed, decides and signs it (ADR 0030). But nothing said
when there was something to read. The review of 16 December 2026 found two
modules behind, by hand; ADR 0107 moved them and three more. `govulncheck`
looks every night, and it knows published vulnerabilities only. A fix nobody
called a vulnerability, a module its author has given up, a scanner that has
stopped knowing new faults and a list of authorities nobody trusts any more
are all silent.

The common release standard asks every product for a weekly look.

## Decision

1. **`versions.yml` compares every pin with the newest version once a week.**
   `scripts/check-pins.mjs` reads the pins from the files that hold them:
   - Go and every module, from `go.mod`;
   - the tools CI installs, from every workflow;
   - the public roots of the release image, from `deploy/ca-certificates.crt`.

   A pin it cannot read, a tool without an exact version, and a tool that stands
   in two places with two versions stop it, in a pull request too: such a pin
   would be watched no more.
2. **The go command is asked about modules,** so a version its author withdrew is
   not called the newest. A pinned version that was withdrawn, or a module its
   author has given up, is told as well.
3. **The public roots are compared with Mozilla's own list,** not with the image
   they were copied from. That image takes them from Debian, which rarely moves
   them.
4. **What is behind stands in one issue.** It is opened once, changes when the
   list changes, and closes by itself. An answer that did not come fails the run
   and leaves the issue alone, so a silent network never reads as "current".
5. **The job cannot change the repository.** Its token may write issues, only the
   step that writes the issue has it, and that step asks nobody but GitHub. What
   an upstream says enters the table only if it has the form of a version. An
   issue somebody else opened under the same title is not touched.
6. **A version may be held back, for a reason and for a time.**
   `scripts/pins-held.json` names the pin, its version, the newer version it was
   decided against, the reason and the day to look again, 100 days on at the
   latest. A still newer version ends the hold at once.

## What the first look found

- **gosec** was at 2.30.0. It is 2.31.0 now, and finds nothing in Rootwell.
- **govulncheck** stays at 1.9.0 until 20 January 2027. Built with Go 1.27.5,
  version 1.11.0 cannot load Go's own `math/rand/v2` and stops before it reads
  anything, for Linux, Windows and WebAssembly. 1.9.0 reads the same code.
- **The public roots are old.** Of the 148 in the release image Mozilla trusts 46
  no more for websites, and 10 that it trusts are missing. They decide which
  servers Rootwell believes: a certificate authority, a mail server, a watched
  website. No release has carried them. They changed in a pull request of their
  own ([ADR 0118](0118-the-public-roots-come-from-mozilla.md)).

## What it does not see

- **A new major version of a module,** which is another module to Go.
- **The digests of the container images.** The same tag is built again every few
  weeks, and an issue that is always open is read by nobody. The Go version in
  the Dockerfile's tag has to be the one `go.mod` names. Nothing else of these
  images reaches a release but the roots, which are looked at themselves.
- **GitHub's runners,** which are named by version and move only by hand.

## Rejected alternatives

- **A bot that opens pull requests.** Its commits would not be signed by the
  maintainer, `main` refuses them, and a version that arrives ready to merge
  invites a merge without reading.
- **A red run in place of an issue.** Being behind is not a failure. A run that is
  red for weeks hides the day it is red for something else.
- **A Go package,** as Keybash and Borte have. Nothing of this belongs beside the
  code Rootwell ships, and its other repository checks are scripts too.

## Verified by

`scripts/test-pins.mjs`, in CI, with answers of its own: each kind of pin behind,
withdrawn and given up; a hold before, on and after its day, and against another
version; pins, holds and answers that cannot be read; the issue opened, left
alone, changed and closed, and somebody else's; and which step of the workflow
has the token. Seventy bent versions of the two scripts, the workflow and the pins
fail it.
