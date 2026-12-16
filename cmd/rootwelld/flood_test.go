package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Floods of failures from many addresses, and sign-ins that stop at the
// password: what they must never do (review of 16 December 2026).

// ownerDevice signs the owner in completely from source and returns the
// browser's device cookie and its signed-in session.
func ownerDevice(t *testing.T, e *testEnv, source string) (device, ready *http.Cookie) {
	t.Helper()
	w := callFrom(e.g, source, "POST", "/api/session", passwordBody(testPassword))
	w = callFrom(e.g, source, "POST", "/api/session/code", `{"code":"`+e.code(t)+`"}`, sessionCookie(t, w))
	if device = deviceCookieOf(w); w.Code != http.StatusNoContent || device == nil {
		t.Fatalf("the owner's sign-in: %d", w.Code)
	}
	return device, sessionCookie(t, w)
}

// floodFrom fails once from each of n addresses, each at a name of its own.
// An empty password is refused before any password work, so a flood is cheap.
func floodFrom(g *gate, n int) {
	for i := range n {
		signInFrom(g, fmt.Sprintf("10.%d.%d.%d:1", i>>16&0xff, i>>8&0xff, i&0xff), fmt.Sprintf("flood%d", i), "")
	}
}

func TestEveryLoopbackAddressIsOneSource(t *testing.T) {
	e := newTestEnv(t)
	// An invalid name counts against its source alone.
	for i := range sourceFailures {
		signInFrom(e.g, fmt.Sprintf("127.%d.%d.%d:1", i, i+1, i+2), "!", "")
	}
	for _, source := range []string{"127.0.0.1:2", "127.255.255.254:2", "[::1]:2", "[::ffff:127.9.9.9]:2"} {
		if w := signInFrom(e.g, source, "!", ""); w.Code != http.StatusTooManyRequests {
			t.Fatalf("%s after twenty failures from other loopback addresses: %d", source, w.Code)
		}
	}
	if w := signInFrom(e.g, "192.0.2.9:1", "!", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("an address off the server: %d", w.Code)
	}
}

// A flood of more addresses and names than the tables hold never forgets the
// failures counted against a name or a device, so it never lifts their limit.
func TestAFloodNeverStartsANameOrDeviceCountAgain(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	const owner = "192.0.2.50:1"
	device, _ := ownerDevice(t, e, owner)
	for i := range nameFailures - 1 {
		if w := signInFrom(e.g, fmt.Sprintf("198.51.100.%d:1", i), testName, "not the password at all"); w.Code != http.StatusUnauthorized {
			t.Fatalf("the name's failure %d: %d", i, w.Code)
		}
		if w := callFrom(e.g, owner, "POST", "/api/session", passwordBody("not the password at all"), device); w.Code != http.StatusUnauthorized {
			t.Fatalf("the device's failure %d: %d", i, w.Code)
		}
	}
	// The flood comes later, so the counts above are the oldest in the tables.
	e.clock.add(time.Second)
	floodFrom(e.g, 2*maxLimitKeys)
	for kind, table := range e.g.limits {
		if len(table.counts) > maxLimitKeys {
			t.Fatalf("table %d holds %d", kind, len(table.counts))
		}
	}
	// The next failure is the fifth for both: then both wait.
	if w := signInFrom(e.g, "198.51.100.200:1", testName, "not the password at all"); w.Code != http.StatusUnauthorized {
		t.Fatalf("the name's fifth failure: %d", w.Code)
	}
	if w := signInFrom(e.g, "198.51.100.201:1", testName, testPassword); w.Code != http.StatusTooManyRequests {
		t.Fatalf("the name after its fifth failure and a flood: %d", w.Code)
	}
	if w := callFrom(e.g, owner, "POST", "/api/session", passwordBody("not the password at all"), device); w.Code != http.StatusUnauthorized {
		t.Fatalf("the device's fifth failure: %d", w.Code)
	}
	if w := callFrom(e.g, owner, "POST", "/api/session", passwordBody(testPassword), device); w.Code != http.StatusTooManyRequests {
		t.Fatalf("the device after its fifth failure and a flood: %d", w.Code)
	}
	// Counts are still forgotten an hour after the last failure, and those
	// forgotten make room for new names.
	e.clock.add(forgetFailures + maxWait)
	if w := signInFrom(e.g, "198.51.100.202:1", testName, testPassword); w.Code != http.StatusNoContent {
		t.Fatalf("the name an hour later: %d", w.Code)
	}
	for i, name := range []string{"late1", "late2", "late3"} {
		if w := signInFrom(e.g, fmt.Sprintf("198.51.100.%d:1", 210+i), name, ""); w.Code != http.StatusUnauthorized {
			t.Fatalf("a new name an hour after the flood: %d", w.Code)
		}
	}
}

// When every address and name counted is waiting out a lock, someone new
// waits, whatever the name, so the answer tells no name from another. The
// owner still gets in on a known device, shows fresh codes, and sets up.
func TestAFullTableKeepsTheOwnerInAndTellsNoName(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	const owner = "192.0.2.50:1"
	device, _ := ownerDevice(t, e, owner)
	e.clock.add(freshLife)
	now := e.clock.now()
	for _, kind := range []limitKind{bySource, byName} {
		for i := range maxLimitKeys {
			e.g.limits[kind].counts[fmt.Sprintf("filler:%d", i)] = &failures{count: 99, last: now, until: now.Add(maxWait)}
		}
	}
	// Nothing may be forgotten: a newcomer goes uncounted, and the tables are
	// crowded for a minute from then on. crowd starts that minute again, as a
	// newcomer would while the tables stay full.
	crowd := func() {
		for kind := range e.g.limits {
			e.g.limits[kind].crowded = e.clock.now().Add(time.Minute)
		}
	}
	if w := signInFrom(e.g, "203.0.113.1:1", "newcomer", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("the first newcomer: %d", w.Code)
	}
	for _, name := range []string{testName, "nobody"} {
		if w := signInFrom(e.g, "203.0.113.2:1", name, testPassword); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "60" {
			t.Fatalf("%s from a new address: %d %q", name, w.Code, w.Header().Get("Retry-After"))
		}
	}
	// A counted address, at names with no count, gets the same answer too.
	e.g.limits[bySource].counts[sourceLimit(httptest.NewRequest("GET", "/", nil)).key] = &failures{count: 1, last: now}
	for _, name := range []string{testName, "nobody"} {
		if w := call(e.g, "POST", "/api/session", `{"name":"`+name+`","password":"`+testPassword+`"}`, nil); w.Code != http.StatusTooManyRequests {
			t.Fatalf("%s from a counted address: %d", name, w.Code)
		}
	}
	// The known device signs in completely.
	w := callFrom(e.g, owner, "POST", "/api/session", passwordBody(testPassword), device)
	if w.Code != http.StatusNoContent {
		t.Fatalf("the known device's password: %d %s", w.Code, w.Body)
	}
	w = callFrom(e.g, owner, "POST", "/api/session/code", `{"code":"`+e.code(t)+`"}`, sessionCookie(t, w), device)
	if w.Code != http.StatusNoContent {
		t.Fatalf("the known device's code: %d %s", w.Code, w.Body)
	}
	device, ready := deviceCookieOf(w), sessionCookie(t, w)
	// A signed-in session shows a fresh code, with its device cookie and
	// without it, from an address never counted.
	w = callFrom(e.g, owner, "POST", "/api/fresh", `{"code":"`+e.code(t)+`"}`, ready, device)
	if w.Code != http.StatusNoContent {
		t.Fatalf("a fresh code on the known device: %d %s", w.Code, w.Body)
	}
	ready = sessionCookie(t, w)
	fresh := `{"code":"` + e.code(t) + `"}`
	crowd()
	if w := callFrom(e.g, "203.0.113.3:1", "POST", "/api/fresh", fresh, ready); w.Code != http.StatusNoContent {
		t.Fatalf("a fresh code without the device cookie: %d %s", w.Code, w.Body)
	}
	// A setup code from the server works, and so does its phone code.
	code, _, err := e.g.accounts.NewSetupCode(testName)
	if err != nil {
		t.Fatal(err)
	}
	crowd()
	w = callFrom(e.g, "203.0.113.4:1", "POST", "/api/setup", `{"code":"`+code+`","name":"`+testName+`","password":"`+nextTestPassword+`"}`)
	var started struct {
		Key string `json:"key"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &started) != nil {
		t.Fatalf("the setup code: %d %s", w.Code, w.Body)
	}
	confirm := `{"code":"` + phoneCode(t, started.Key, e.clock.now()) + `"}`
	crowd()
	if w := callFrom(e.g, "203.0.113.4:1", "POST", "/api/setup/confirm", confirm, sessionCookie(t, w)); w.Code != http.StatusOK {
		t.Fatalf("the setup's phone code: %d %s", w.Code, w.Body)
	}
}

// A complete sign-in forgets the failures counted against the name.
func TestACompleteSignInForgetsTheNamesFailures(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	for i := range nameFailures - 1 {
		signInFrom(e.g, fmt.Sprintf("198.51.100.%d:1", i), testName, "not the password at all")
	}
	e.signIn(t)
	for i := range nameFailures - 1 {
		if w := signInFrom(e.g, fmt.Sprintf("198.51.100.%d:1", 10+i), testName, "not the password at all"); w.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d after a complete sign-in: %d", i, w.Code)
		}
	}
}

// A passkey stands in for a fresh code even while the tables are full.
func TestAFullTableTakesAPasskeyInPlaceOfAFreshCode(t *testing.T) {
	g, c, e := readyGate(t)
	p := newSoftPasskey(t)
	const origin = "https://" + localHost
	o := options(t, g, "/api/passkeys/options", c)
	w := call(g, "POST", "/api/passkeys", asJSON(p.register("localhost", origin, o["challenge"].(string))), c)
	if w.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	ready := sessionCookie(t, w)
	e.clock.add(freshLife)
	now := e.clock.now()
	for _, kind := range []limitKind{bySource, byName} {
		for i := range maxLimitKeys {
			g.limits[kind].counts[fmt.Sprintf("filler:%d", i)] = &failures{count: 99, last: now, until: now.Add(maxWait)}
		}
	}
	signInFrom(g, "203.0.113.1:1", "newcomer", "")
	o = options(t, g, "/api/passkey/options", ready)
	if w := call(g, "POST", "/api/passkey", asJSON(p.assert("localhost", origin, o["challenge"].(string))), ready); w.Code != http.StatusNoContent {
		t.Fatalf("a passkey for a fresh code: %d %s", w.Code, w.Body)
	}
}

// Someone with the password alone cannot end a signed-in session or a setup
// by opening sign-ins that stop at the password.
func TestSignInsThatStopAtThePasswordEndNoSignedInSession(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	owner := e.signIn(t)
	code, _, err := e.g.accounts.NewSetupCode(testName)
	if err != nil {
		t.Fatal(err)
	}
	w := callFrom(e.g, "192.0.2.60:1", "POST", "/api/setup", `{"code":"`+code+`","name":"`+testName+`","password":"`+nextTestPassword+`"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("the setup: %d %s", w.Code, w.Body)
	}
	setup := sessionCookie(t, w)
	for i := range maxSessions + 2 {
		e.clock.add(time.Second)
		if w := signInFrom(e.g, fmt.Sprintf("198.51.100.%d:1", i), testName, testPassword); w.Code != http.StatusNoContent {
			t.Fatalf("password step %d: %d", i, w.Code)
		}
	}
	if got := status(t, e.g, owner); got == nil || got["stage"] != "ready" {
		t.Fatalf("the signed-in session: %v", got)
	}
	if got := status(t, e.g, setup); got == nil || got["stage"] != "setup" {
		t.Fatalf("the setup: %v", got)
	}
	// A table full of signed-in sessions takes no sign-in that has only shown
	// the password; a complete sign-in still takes the oldest one's place.
	f := newTestEnv(t)
	for range maxSessions {
		if err := f.g.issue(httptest.NewRecorder(), [32]byte{}, session{stage: stageReady, name: "n0"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.g.issue(httptest.NewRecorder(), [32]byte{}, session{stage: stageCode, name: "n0"}); err != errTooManySessions {
		t.Fatalf("a password-only sign-in in a table of signed-in sessions: %v", err)
	}
	if err := f.g.issue(httptest.NewRecorder(), [32]byte{}, session{stage: stageReady, name: "n0"}); err != nil {
		t.Fatalf("a complete sign-in: %v", err)
	}
	// A complete sign-in takes the place of one that stopped at the password
	// before that of an older signed-in session.
	h := newTestEnv(t)
	first := httptest.NewRecorder()
	if err := h.g.issue(first, [32]byte{}, session{stage: stageReady, name: "n0"}); err != nil {
		t.Fatal(err)
	}
	for range maxSessions - 1 {
		h.clock.add(time.Second)
		if err := h.g.issue(httptest.NewRecorder(), [32]byte{}, session{stage: stageCode, name: "n0"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.g.issue(httptest.NewRecorder(), [32]byte{}, session{stage: stageReady, name: "n0"}); err != nil {
		t.Fatal(err)
	}
	if _, kept := h.g.sessions[idOf(sessionCookie(t, first))]; !kept {
		t.Fatal("a complete sign-in ended an older signed-in session, not a half-finished one")
	}
}

// keepUsing uses the session every ten minutes for d.
func keepUsing(t *testing.T, e *testEnv, c *http.Cookie, d time.Duration) {
	t.Helper()
	for spent := time.Duration(0); spent < d; spent += 10 * time.Minute {
		e.clock.add(10 * time.Minute)
		if got := page(e.g, "/account", c); got != http.StatusOK {
			t.Fatalf("the session ended %v after its use began: %d", spent+10*time.Minute, got)
		}
	}
}

// A change to how the account signs in keeps the session, and its eight hours
// still count from the sign-in.
func TestAChangeKeepsTheEightHoursFromTheSignIn(t *testing.T) {
	g, c, e := readyGate(t)
	keepUsing(t, e, c, absoluteLife-30*time.Minute)
	w := call(g, "POST", "/api/fresh", `{"code":"`+e.code(t)+`"}`, c)
	if w.Code != http.StatusNoContent {
		t.Fatalf("a fresh code: %d", w.Code)
	}
	w = call(g, "POST", "/api/recovery-codes", `{}`, sessionCookie(t, w))
	if w.Code != http.StatusOK {
		t.Fatalf("new recovery codes: %d", w.Code)
	}
	c = sessionCookie(t, w)
	g.mu.Lock()
	s := *g.sessions[idOf(c)]
	g.mu.Unlock()
	// Moving a signed-in session to a new token keeps its start, whatever the
	// caller passes.
	moved := httptest.NewRecorder()
	if err := g.issue(moved, idOf(c), session{stage: stageReady, name: s.name, revision: s.revision}); err != nil {
		t.Fatal(err)
	}
	c = sessionCookie(t, moved)
	g.mu.Lock()
	kept := g.sessions[idOf(c)].created
	g.mu.Unlock()
	if !kept.Equal(s.created) {
		t.Fatalf("a new token started the session again: %v, then %v", s.created, kept)
	}
	keepUsing(t, e, c, 20*time.Minute)
	e.clock.add(s.created.Add(absoluteLife).Sub(e.clock.now()) - time.Second)
	if got := page(g, "/account", c); got != http.StatusOK {
		t.Fatalf("a second before eight hours: %d", got)
	}
	e.clock.add(time.Second)
	if got := page(g, "/account", c); got != http.StatusSeeOther {
		t.Fatalf("eight hours after the sign-in: %d", got)
	}
}
