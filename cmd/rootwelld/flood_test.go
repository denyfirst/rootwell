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

// holdBack makes every count elsewhere refuse: the address and name tables
// are full of entries that wait, and so do the server's own address and the
// account's name.
func holdBack(e *testEnv) {
	now := e.clock.now()
	waiting := failures{count: 99, last: now, until: now.Add(maxWait)}
	e.g.mu.Lock()
	defer e.g.mu.Unlock()
	for _, kind := range []limitKind{bySource, byName} {
		fillTable(e.g, kind, waiting)
		e.g.limits[kind].rest = waiting
	}
	for _, key := range []string{"source:loopback", nameLimit(testName).key} {
		kind := byName
		if key == "source:loopback" {
			kind = bySource
		}
		own := waiting
		delete(e.g.limits[kind].counts, "name:filler0")
		e.g.limits[kind].counts[key] = &own
	}
}

// Nothing counted elsewhere holds back a setup code, a fresh code or a
// passkey in its place. A process on the server can keep the loopback address
// waiting for good, and the owner's SSH tunnel comes from it too.
func TestNothingHoldsBackASetupOrAFreshCode(t *testing.T) {
	const tunnel = "127.0.0.1:2"
	g, c, e := readyGate(t)
	p := newSoftPasskey(t)
	const origin = "https://" + localHost
	o := options(t, g, "/api/passkeys/options", c)
	w := call(g, "POST", "/api/passkeys", asJSON(p.register("localhost", origin, o["challenge"].(string))), c)
	if w.Code != http.StatusCreated {
		t.Fatalf("add a passkey: %d %s", w.Code, w.Body)
	}
	ready := sessionCookie(t, w)
	e.clock.add(freshLife)
	holdBack(e)
	if w := callFrom(g, tunnel, "POST", "/api/session", passwordBody(testPassword)); w.Code != http.StatusTooManyRequests {
		t.Fatalf("a sign-in meanwhile: %d", w.Code)
	}
	w = callFrom(g, tunnel, "POST", "/api/fresh", `{"code":"`+e.code(t)+`"}`, ready)
	if w.Code != http.StatusNoContent {
		t.Fatalf("a fresh code: %d %s", w.Code, w.Body)
	}
	ready = sessionCookie(t, w)
	e.clock.add(freshLife)
	holdBack(e)
	o = options(t, g, "/api/passkey/options", ready)
	w = callFrom(g, tunnel, "POST", "/api/passkey", asJSON(p.assert("localhost", origin, o["challenge"].(string))), ready)
	if w.Code != http.StatusNoContent {
		t.Fatalf("a passkey for a fresh code: %d %s", w.Code, w.Body)
	}
	code, _, err := g.accounts.NewSetupCode(testName)
	if err != nil {
		t.Fatal(err)
	}
	holdBack(e)
	w = callFrom(g, tunnel, "POST", "/api/setup", `{"code":"`+code+`","name":"`+testName+`","password":"`+nextTestPassword+`"}`)
	var started struct {
		Key string `json:"key"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &started) != nil {
		t.Fatalf("the setup code: %d %s", w.Code, w.Body)
	}
	setup := sessionCookie(t, w)
	if w := callFrom(g, tunnel, "POST", "/api/setup/confirm", `{"code":"000000"}`, setup); w.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong code for the setup: %d", w.Code)
	}
	holdBack(e)
	confirm := `{"code":"` + phoneCode(t, started.Key, e.clock.now()) + `"}`
	if w := callFrom(g, tunnel, "POST", "/api/setup/confirm", confirm, setup); w.Code != http.StatusOK {
		t.Fatalf("the setup's phone code: %d %s", w.Code, w.Body)
	}
}

// When the tables are full, a name they do not hold waits the same whether it
// has an account or not, and the owner still gets in on a known device.
func TestAFullTableKeepsTheOwnerInAndTellsNoName(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	const owner = "192.0.2.50:1"
	device, _ := ownerDevice(t, e, owner)
	now := e.clock.now()
	for _, kind := range []limitKind{bySource, byName} {
		fillTable(e.g, kind, failures{count: 99, last: now, until: now.Add(maxWait)})
	}
	for i := range nameFailures {
		if w := signInFrom(e.g, fmt.Sprintf("203.0.113.%d:1", i), fmt.Sprintf("newcomer%d", i), ""); w.Code != http.StatusUnauthorized {
			t.Fatalf("newcomer %d: %d", i, w.Code)
		}
	}
	for _, name := range []string{testName, "nobody", "newcomer0"} {
		if w := signInFrom(e.g, "203.0.113.99:1", name, testPassword); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "60" {
			t.Fatalf("%s from a new address: %d %q", name, w.Code, w.Header().Get("Retry-After"))
		}
	}
	// A new address is not what waits: the known device's is one too.
	w := callFrom(e.g, "203.0.113.50:1", "POST", "/api/session", passwordBody(testPassword), device)
	if w.Code != http.StatusNoContent {
		t.Fatalf("the known device's password: %d %s", w.Code, w.Body)
	}
	w = callFrom(e.g, "203.0.113.50:1", "POST", "/api/session/code", `{"code":"`+e.code(t)+`"}`, sessionCookie(t, w), device)
	if w.Code != http.StatusNoContent {
		t.Fatalf("the known device's code: %d %s", w.Code, w.Body)
	}
	// Full address table, names with room: an address goes uncounted, and
	// waits for nothing.
	clear(e.g.limits[byName].counts)
	e.g.limits[byName].rest = failures{}
	for i := range sourceFailures + 1 {
		if w := signInFrom(e.g, "203.0.113.60:1", fmt.Sprintf("other%d", i), ""); w.Code != http.StatusUnauthorized {
			t.Fatalf("try %d from an address a full table has no room for: %d", i, w.Code)
		}
	}
}

// With the name table kept full, the owner's name gets no more wrong tries
// than without, one try a minute for three hours (review of 18 December 2026:
// it got one a minute, without end).
func TestAFullNameTableStillCountsTheOwnersName(t *testing.T) {
	tries := func(full bool) (checked int) {
		e := newTestEnv(t).withAccount(t)
		for m := range 180 {
			if full && m%30 == 0 {
				for i := range maxLimitKeys {
					signInFrom(e.g, fmt.Sprintf("10.%d.%d.%d:1", m/30, i/16>>8, i/16&0xff), fmt.Sprintf("filler%d", i), "")
				}
			}
			switch w := signInFrom(e.g, fmt.Sprintf("192.0.2.%d:1", m), testName, ""); w.Code {
			case http.StatusUnauthorized:
				checked++
			case http.StatusTooManyRequests:
			default:
				t.Fatalf("try %d: %d", m, w.Code)
			}
			e.clock.add(time.Minute)
		}
		return checked
	}
	alone, full := tries(false), tries(true)
	if alone < nameFailures || alone > 30 || full > alone {
		t.Fatalf("in three hours %d tries got through with a full table, %d without", full, alone)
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

// What a session has shown decides which one makes room in a full table: the
// password alone ends nothing that has shown more, and a setup, which only
// the server's code starts, always finds room.
func TestSignInsThatStopAtThePasswordEndNoSignedInSession(t *testing.T) {
	fill := func(stage stage) *gate {
		g := newTestEnv(t).g
		for range maxSessions {
			if err := g.issue(httptest.NewRecorder(), [32]byte{}, session{stage: stage, name: "n0"}); err != nil {
				t.Fatal(err)
			}
		}
		return g
	}
	for _, c := range []struct {
		held, next stage
		room       bool
	}{
		{stageCode, stageCode, true}, {stageCode, stageReady, true}, {stageCode, stageSetup, true},
		{stageReady, stageCode, false}, {stageReady, stageReady, true}, {stageReady, stageSetup, true},
		{stageSetup, stageCode, false}, {stageSetup, stageReady, false}, {stageSetup, stageSetup, true},
	} {
		g := fill(c.held)
		err := g.issue(httptest.NewRecorder(), [32]byte{}, session{stage: c.next, name: "n0"})
		if room := err == nil; room != c.room || !room && err != errTooManySessions || len(g.sessions) != maxSessions {
			t.Errorf("a session of stage %d among those of stage %d: %v, %d sessions", c.next, c.held, err, len(g.sessions))
		}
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

// Someone who signed in completely and keeps every session busy cannot keep
// the owner from the setup code, which ends them all.
func TestASetupFindsRoomAmongSignedInSessions(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	var held []*http.Cookie
	for range maxSessions {
		w := httptest.NewRecorder()
		if err := e.g.issue(w, [32]byte{}, session{stage: stageReady, name: testName, revision: 1}); err != nil {
			t.Fatal(err)
		}
		held = append(held, sessionCookie(t, w))
	}
	if w := call(e.g, "POST", "/api/session", passwordBody(testPassword), nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("the password among signed-in sessions: %d", w.Code)
	}
	code, _, err := e.g.accounts.NewSetupCode(testName)
	if err != nil {
		t.Fatal(err)
	}
	w := call(e.g, "POST", "/api/setup", `{"code":"`+code+`","name":"`+testName+`","password":"`+nextTestPassword+`"}`, nil)
	var started struct {
		Key string `json:"key"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &started) != nil {
		t.Fatalf("the setup code: %d %s", w.Code, w.Body)
	}
	setup := sessionCookie(t, w)
	// More signed-in sessions do not push the setup out.
	for range maxSessions {
		if err := e.g.issue(httptest.NewRecorder(), [32]byte{}, session{stage: stageReady, name: testName, revision: 1}); err != nil {
			t.Fatal(err)
		}
	}
	w = call(e.g, "POST", "/api/setup/confirm", `{"code":"`+phoneCode(t, started.Key, e.clock.now())+`"}`, setup)
	if w.Code != http.StatusOK {
		t.Fatalf("the setup's phone code: %d %s", w.Code, w.Body)
	}
	if got := status(t, e.g, sessionCookie(t, w)); got == nil || len(e.g.sessions) != 1 {
		t.Fatalf("after the setup: %v, %d sessions", got, len(e.g.sessions))
	}
	for _, c := range held {
		if status(t, e.g, c) != nil {
			t.Fatal("a session from before the setup still works")
		}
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
	if err := g.issue(moved, idOf(c), session{stage: stageReady, page: s.page, name: s.name, revision: s.revision}); err != nil {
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
