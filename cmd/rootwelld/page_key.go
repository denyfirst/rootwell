package main

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
)

// pageKeyHeader carries the page key: 32 random bytes the browser made for
// Rootwell and keeps in the storage of Rootwell's own address (page-key.js).
//
// Browsers send the cookies of a name to every port of it, so another program
// at localhost may receive Rootwell's. Storage is kept apart by port, so it
// cannot receive this. A session therefore needs both, and the cookie alone
// opens only the pages, which are the same public code for everyone (audit
// RW-02, ADR 0119).
const pageKeyHeader = "X-Rootwell-Page-Key"

// pageKey is the digest of the request's one page key: 32 bytes as unpadded
// base64url. Two of them count as none.
func pageKey(r *http.Request) ([32]byte, bool) {
	values := r.Header.Values(pageKeyHeader)
	if len(values) != 1 || len(values[0]) != 43 {
		return [32]byte{}, false
	}
	if raw, err := base64.RawURLEncoding.Strict().DecodeString(values[0]); err != nil || len(raw) != 32 {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(values[0])), true
}

// pagesOpen says whether the request's cookie belongs to a signed-in session.
// That is enough for a page or a script, which a browser asks for without the
// page key, and for nothing else: it hands out no session, and does not count
// as use.
func (g *gate) pagesOpen(r *http.Request) bool {
	id, ok := sessionID(r)
	if !ok {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	s, ok := g.sessions[id]
	return ok && s.stage == stageReady && s.live(g.now())
}

// useEndpoint counts a page that opened as use of the session. The page sends
// it with both secrets, since loading the page proves only the cookie.
func (g *gate) useEndpoint(w http.ResponseWriter, r *http.Request) {
	if !g.post(w, r) {
		return
	}
	if _, _, ok := g.ready(w, r); !ok {
		return
	}
	var in struct{}
	if !readJSON(w, r, &in) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
