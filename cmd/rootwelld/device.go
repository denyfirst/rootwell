package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"time"

	"github.com/denyfirst/rootwell/internal/accountstore"
)

// deviceCookie marks a browser that signed in to an account completely, with
// a code or a passkey after the password, within the last 30 days. The
// account keeps one digest over each such cookie and the browser's page key,
// at most ten; every complete sign-in replaces the browser's cookie with a new
// one, and a password change or a setup forgets them all but the browser that
// made it.
//
// The cookie alone is no known device: another program at localhost may
// receive it, and could then use up the owner's tries (ADR 0119).
//
// A known device's failed sign-ins count against that device alone. Without
// one, they count against the account name and the source address. So people
// guessing at the name, or sharing the owner's address (everyone on the server
// itself shares 127.0.0.1), cannot keep the owner from signing in on a browser
// they used before.
const deviceCookie = "__Host-rootwell_device"

// deviceMark is the digest a known device is kept under: its device cookie and
// its page key together.
func deviceMark(cookie, page [32]byte) [32]byte {
	return sha256.Sum256(append(cookie[:], page[:]...))
}

// deviceOf is the mark of the request's browser, if it carries both halves.
func deviceOf(r *http.Request) ([32]byte, bool) {
	cookie, ok := cookieDigest(r, deviceCookie)
	page, keyed := pageKey(r)
	if !ok || !keyed {
		return [32]byte{}, false
	}
	return deviceMark(cookie, page), true
}

// limitsFor is what a sign-in attempt for name counts against. An invalid
// name counts against its source address only.
func (g *gate) limitsFor(r *http.Request, name string, valid bool) []limitKey {
	if !valid {
		return []limitKey{sourceLimit(r)}
	}
	if mark, ok := deviceOf(r); ok && g.accounts.KnownDevice(name, mark) {
		return []limitKey{{key: "device:" + hex.EncodeToString(mark[:]), allowed: nameFailures, kind: byDevice}}
	}
	return []limitKey{sourceLimit(r), nameLimit(name)}
}

// signedIn gives the browser a new device cookie once account name, at
// revision, signed in completely, and forgets the one it had. If the account
// cannot keep it, the browser simply stays unknown.
func (g *gate) signedIn(w http.ResponseWriter, r *http.Request, name string, revision uint64) {
	page, ok := pageKey(r)
	if !ok {
		return
	}
	token, digest, err := newToken()
	if err != nil {
		return
	}
	old, _ := deviceOf(r)
	if g.accounts.RememberDevice(name, revision, deviceMark(digest, page), old) != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: deviceCookie, Value: token, Path: "/", MaxAge: int(accountstore.DeviceLife / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}
