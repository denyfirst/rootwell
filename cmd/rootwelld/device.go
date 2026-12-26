package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

// A known browser is one that signed in to an account completely, with a code
// or a passkey after the password, within the last 30 days. The account keeps
// one digest over its page key, for at most ten browsers; a password change or
// a setup forgets them all but the browser that made it.
//
// No cookie says so: another program at localhost receives Rootwell's cookies
// and can put others in their place, and with either it could keep the owner
// waiting (ADR 0119, ADR 0124). The page key is out of its reach, and here it
// opens nothing: it only chooses which limit counts.
//
// A known browser's failed sign-ins count against that browser alone. Without
// a page key the account knows, they count against the account name and the
// source address. So people guessing at the name, or sharing the owner's
// address (everyone on the server itself shares 127.0.0.1), cannot keep the
// owner from signing in on a browser they used before.

// deviceMark is the digest a known browser is kept under. It is not the one
// its sessions are compared with, so neither can stand for the other.
func deviceMark(page [32]byte) [32]byte {
	return sha256.Sum256(append([]byte("rootwell known browser\x00"), page[:]...))
}

// limitsFor is what a sign-in attempt for name counts against. An invalid
// name counts against its source address only.
func (g *gate) limitsFor(r *http.Request, name string, valid bool) []limitKey {
	if !valid {
		return []limitKey{sourceLimit(r)}
	}
	if page, ok := pageKey(r); ok {
		if mark := deviceMark(page); g.accounts.KnownDevice(name, mark) {
			return []limitKey{{key: "device:" + hex.EncodeToString(mark[:]), allowed: nameFailures, kind: byDevice}}
		}
	}
	return []limitKey{sourceLimit(r), nameLimit(name)}
}

// signedIn makes the browser a known one, for 30 days from now, once account
// name, at revision, signed in completely. If the account cannot keep it, the
// browser simply stays as it was.
func (g *gate) signedIn(r *http.Request, name string, revision uint64) {
	if page, ok := pageKey(r); ok {
		_ = g.accounts.RememberDevice(name, revision, deviceMark(page))
	}
}
