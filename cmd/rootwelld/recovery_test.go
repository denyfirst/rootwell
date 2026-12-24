package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// startSetup uses a setup code and returns the setup's session and the key
// for the phone.
func startSetup(t *testing.T, g *gate, source, code, password string) (*http.Cookie, string) {
	t.Helper()
	w := callFrom(g, source, "POST", "/api/setup", `{"code":"`+code+`","name":"`+testName+`","password":"`+password+`"}`)
	var started struct {
		Key string `json:"key"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &started) != nil {
		t.Fatalf("setup: %d %s", w.Code, w.Body)
	}
	return sessionCookie(t, w), started.Key
}

// A setup code is the way back when someone else holds the account. Whatever
// they change there meanwhile, the setup goes on, and ends their session.
func TestNothingChangedInTheAccountEndsASetup(t *testing.T) {
	const owner, other = "127.0.0.1:5", "198.51.100.66:1"
	const origin = "https://" + localHost
	passkeyBody := func(t *testing.T, e *testEnv, c *http.Cookie) string {
		o := options(t, e.g, "/api/passkeys/options", c)
		return asJSON(newSoftPasskey(t).register("localhost", origin, o["challenge"].(string)))
	}
	for name, change := range map[string]func(*testing.T, *testEnv, *http.Cookie) *httptest.ResponseRecorder{
		"recovery codes": func(t *testing.T, e *testEnv, c *http.Cookie) *httptest.ResponseRecorder {
			return callFrom(e.g, other, "POST", "/api/recovery-codes", `{}`, c)
		},
		"password": func(t *testing.T, e *testEnv, c *http.Cookie) *httptest.ResponseRecorder {
			return callFrom(e.g, other, "POST", "/api/password", `{"password":"`+testPassword+`","next":"`+nextTestPassword+`"}`, c)
		},
		"phone": func(t *testing.T, e *testEnv, c *http.Cookie) *httptest.ResponseRecorder {
			w := callFrom(e.g, other, "POST", "/api/phone", `{}`, c)
			var started struct {
				Key string `json:"key"`
			}
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &started) != nil {
				t.Fatalf("new phone: %d", w.Code)
			}
			return callFrom(e.g, other, "POST", "/api/phone/confirm", `{"code":"`+phoneCode(t, started.Key, e.clock.now())+`"}`, c)
		},
		"passkey": func(t *testing.T, e *testEnv, c *http.Cookie) *httptest.ResponseRecorder {
			return callFrom(e.g, other, "POST", "/api/passkeys", passkeyBody(t, e, c), c)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t).withAccount(t)
			theirs := e.signIn(t)
			code, _, err := e.g.accounts.NewSetupCode(testName)
			if err != nil {
				t.Fatal(err)
			}
			setup, seed := startSetup(t, e.g, owner, code, "the password the owner set anew")
			w := change(t, e, theirs)
			if w.Code >= 300 {
				t.Fatalf("their change: %d %s", w.Code, w.Body)
			}
			for _, c := range w.Result().Cookies() {
				if c.Name == cookieName && c.MaxAge > 0 {
					theirs = c
				}
			}
			w = callFrom(e.g, owner, "POST", "/api/setup/confirm", `{"code":"`+phoneCode(t, seed, e.clock.now())+`"}`, setup)
			if w.Code != http.StatusOK {
				t.Fatalf("the owner's setup: %d %s", w.Code, w.Body)
			}
			if status(t, e.g, theirs) != nil {
				t.Fatal("their session outlived the setup")
			}
			if got := status(t, e.g, sessionCookie(t, w)); got["stage"] != "ready" {
				t.Fatalf("the owner after the setup: %v", got)
			}
		})
	}
}

// A change that was written just before a setup finished does not bring its
// session back, and leaves the one the setup made alone.
func TestAChangeDoesNotBringBackASessionASetupEnded(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	theirs := e.signIn(t)
	id, s, ok := e.g.currentSession(requestWith(theirs), false)
	if !ok {
		t.Fatal("no session")
	}
	code, _, err := e.g.accounts.NewSetupCode(testName)
	if err != nil {
		t.Fatal(err)
	}
	setup, seed := startSetup(t, e.g, "127.0.0.1:5", code, nextTestPassword)
	// Their change is written, and the setup finishes before it is answered.
	_, a, err := e.g.accounts.NewRecoveryCodes(s.name, s.revision)
	if err != nil {
		t.Fatal(err)
	}
	w := callFrom(e.g, "127.0.0.1:5", "POST", "/api/setup/confirm", `{"code":"`+phoneCode(t, seed, e.clock.now())+`"}`, setup)
	if w.Code != http.StatusOK {
		t.Fatalf("the setup: %d %s", w.Code, w.Body)
	}
	owner := sessionCookie(t, w)
	answer := httptest.NewRecorder()
	if e.g.changed(answer, id, s, a, nil, "The codes are replaced.") || answer.Code != http.StatusUnauthorized ||
		strings.TrimSpace(answer.Body.String()) != "The codes are replaced. Sign in again." || len(answer.Result().Cookies()) != 0 {
		t.Fatalf("the change's answer: %d %q", answer.Code, answer.Body)
	}
	if status(t, e.g, owner) == nil {
		t.Fatal("an earlier change ended the session the setup made")
	}
	if n := len(e.g.sessions); n != 1 {
		t.Fatalf("%d sessions, not the owner's alone", n)
	}
}

// Whoever changes the password because others guess at the name can still sign
// in on the same browser. Every other known device is forgotten.
func TestAPasswordChangeKeepsThisBrowserKnown(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	const owner, other = "127.0.0.1:7", "192.0.2.60:1"
	otherDevice, _ := ownerDevice(t, e, other)
	device, ready := ownerDevice(t, e, owner)
	guess := func() {
		for i := range nameFailures {
			signInFrom(e.g, fmt.Sprintf("198.51.100.%d:1", i), testName, "not the password at all")
		}
	}
	guess()
	w := callFrom(e.g, owner, "POST", "/api/password", `{"password":"`+testPassword+`","next":"`+nextTestPassword+`"}`, ready, device)
	if w.Code != http.StatusNoContent {
		t.Fatalf("password change: %d %s", w.Code, w.Body)
	}
	next := deviceCookieOf(w)
	if next == nil || next.Value == device.Value {
		t.Fatal("the browser got no new device cookie")
	}
	guess()
	if w := callFrom(e.g, owner, "POST", "/api/session", passwordBody(nextTestPassword), next); w.Code != http.StatusNoContent {
		t.Fatalf("the browser that changed the password: %d %s", w.Code, w.Body)
	}
	for name, c := range map[string]*http.Cookie{"another device": otherDevice, "the earlier cookie": device} {
		if w := callFrom(e.g, other, "POST", "/api/session", passwordBody(nextTestPassword), c); w.Code != http.StatusTooManyRequests {
			t.Fatalf("%s is still known: %d", name, w.Code)
		}
	}
}

// A right code that could not be written down is not a wrong one, wherever it
// is asked: the session goes on, and nothing more is counted.
func TestACodeThatCouldNotBeSavedIsNotAWrongOne(t *testing.T) {
	const origin = "https://" + localHost
	e := newTestEnv(t).withAccount(t)
	ready := e.signIn(t)
	p := newSoftPasskey(t)
	o := options(t, e.g, "/api/passkeys/options", ready)
	w := call(e.g, "POST", "/api/passkeys", asJSON(p.register("localhost", origin, o["challenge"].(string))), ready)
	if w.Code != http.StatusCreated {
		t.Fatalf("add a passkey: %d", w.Code)
	}
	ready = sessionCookie(t, w)
	code, _, err := e.g.accounts.NewSetupCode(testName)
	if err != nil {
		t.Fatal(err)
	}
	setup, setupSeed := startSetup(t, e.g, "127.0.0.1:5", code, nextTestPassword)
	w = call(e.g, "POST", "/api/phone", `{}`, ready)
	var phone struct {
		Key string `json:"key"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &phone) != nil {
		t.Fatalf("new phone: %d", w.Code)
	}
	half := e.passwordStep(t, testPassword)
	want := tables(e.g)
	at := e.clock.now()
	// With the vault closed nothing can be read or written, as on a full disk.
	if err := e.v.Close(); err != nil {
		t.Fatal(err)
	}
	challenge := func(c *http.Cookie, purpose string) string {
		raw, ok := e.g.newChallenge(httptest.NewRecorder(), idOf(c), purpose)
		if !ok {
			t.Fatal("no challenge")
		}
		return b64(raw)
	}
	for name, try := range map[string]func() *httptest.ResponseRecorder{
		"setup": func() *httptest.ResponseRecorder {
			return call(e.g, "POST", "/api/setup/confirm", `{"code":"`+phoneCode(t, setupSeed, at)+`"}`, setup)
		},
		"new phone": func() *httptest.ResponseRecorder {
			return call(e.g, "POST", "/api/phone/confirm", `{"code":"`+phoneCode(t, phone.Key, at)+`"}`, ready)
		},
		"sign-in": func() *httptest.ResponseRecorder {
			return call(e.g, "POST", "/api/session/code", `{"code":"`+phoneCode(t, e.seed, at)+`"}`, half)
		},
		"fresh code": func() *httptest.ResponseRecorder {
			return call(e.g, "POST", "/api/fresh", `{"code":"`+phoneCode(t, e.seed, at)+`"}`, ready)
		},
		"passkey at sign-in": func() *httptest.ResponseRecorder {
			return call(e.g, "POST", "/api/passkey", asJSON(p.assert("localhost", origin, challenge(half, purposeSignIn))), half)
		},
		"passkey for a fresh code": func() *httptest.ResponseRecorder {
			return call(e.g, "POST", "/api/passkey", asJSON(p.assert("localhost", origin, challenge(ready, purposeFresh))), ready)
		},
	} {
		for i := range wrongCodesEnd + 2 {
			if w := try(); w.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s, try %d: %d %s", name, i, w.Code, w.Body)
			}
		}
	}
	if got := tables(e.g); got != want {
		t.Fatalf("codes that were not checked left counts %v, want %v", got, want)
	}
}

// What Rootwell itself could not do is not the person's failure: a busy
// server, a vault it cannot read, no room for one more sign-in.
func TestATryTheServerCouldNotCheckIsGivenBack(t *testing.T) {
	// gone calls with a request whose browser has left already, so that a busy
	// slot answers at once.
	gone := func(g *gate, route, body string, c *http.Cookie) int {
		r := httptest.NewRequest("POST", "https://"+localHost+route, strings.NewReader(body))
		r.Header.Set(pageKeyHeader, testPageKey)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://"+localHost)
		r.Header.Set("X-Rootwell-Request", "1")
		if c != nil {
			r.AddCookie(c)
		}
		ctx, cancel := context.WithCancel(r.Context())
		cancel()
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r.WithContext(ctx))
		return w.Code
	}
	g, ready, e := readyGate(t)
	change := `{"password":"` + testPassword + `","next":"` + nextTestPassword + `"}`
	none := func(what string, code int) {
		t.Helper()
		if code != http.StatusServiceUnavailable {
			t.Fatalf("%s: %d", what, code)
		}
		if got := tables(g); got != [limitKinds]int{} {
			t.Fatalf("%s left counts %v", what, got)
		}
	}
	g.derive <- struct{}{}
	none("a sign-in while another is checked", gone(g, "/api/session", passwordBody(testPassword), nil))
	none("a password change while another is checked", gone(g, "/api/password", change, ready))
	<-g.derive
	if len(g.strangers) != 0 {
		t.Fatal("a sign-in that gave up kept its place in the line")
	}
	for range maxSessions {
		if err := g.issue(httptest.NewRecorder(), [32]byte{}, session{stage: stageReady, name: testName, revision: 1}); err != nil {
			t.Fatal(err)
		}
	}
	none("a sign-in while the table is full", signInFrom(g, "192.0.2.50:1", testName, testPassword).Code)
	clear(g.sessions)
	ready = e.signIn(t)
	if err := e.v.Close(); err != nil {
		t.Fatal(err)
	}
	none("a sign-in the vault cannot answer", signInFrom(g, "192.0.2.50:1", testName, testPassword).Code)
	none("a password change the vault cannot answer", call(g, "POST", "/api/password", change, ready).Code)
}

// A sign-in whose account changed between its password and its code ends, and
// nothing it showed was wrong: neither step leaves a count.
func TestASignInTheAccountChangedUnderLeavesNoCounts(t *testing.T) {
	const origin = "https://" + localHost
	e := newTestEnv(t).withAccount(t)
	ready := e.signIn(t)
	p := newSoftPasskey(t)
	o := options(t, e.g, "/api/passkeys/options", ready)
	w := call(e.g, "POST", "/api/passkeys", asJSON(p.register("localhost", origin, o["challenge"].(string))), ready)
	if w.Code != http.StatusCreated {
		t.Fatalf("add a passkey: %d", w.Code)
	}
	for name, try := range map[string]func(*http.Cookie) *httptest.ResponseRecorder{
		"code": func(half *http.Cookie) *httptest.ResponseRecorder {
			return call(e.g, "POST", "/api/session/code", `{"code":"`+phoneCode(t, e.seed, e.clock.now())+`"}`, half)
		},
		"passkey": func(half *http.Cookie) *httptest.ResponseRecorder {
			raw, ok := e.g.newChallenge(httptest.NewRecorder(), idOf(half), purposeSignIn)
			if !ok {
				t.Fatal("no challenge")
			}
			return call(e.g, "POST", "/api/passkey", asJSON(p.assert("localhost", origin, b64(raw))), half)
		},
	} {
		half := e.passwordStep(t, testPassword)
		a, err := e.g.accounts.Get(testName)
		if err != nil {
			t.Fatal(err)
		}
		// By the server's own hand, so that no session is ended for it.
		if _, _, err := e.g.accounts.NewRecoveryCodes(testName, a.Revision); err != nil {
			t.Fatal(err)
		}
		if w := try(half); w.Code != http.StatusConflict {
			t.Fatalf("%s after a change: %d %s", name, w.Code, w.Body)
		}
		if got := tables(e.g); got != [limitKinds]int{} {
			t.Fatalf("%s after a change left counts %v", name, got)
		}
	}
}

// A password change gives its try back too.
func TestAPasswordChangeLeavesNoCounts(t *testing.T) {
	g, ready, _ := readyGate(t)
	for _, next := range []string{"too short", nextTestPassword} {
		call(g, "POST", "/api/password", `{"password":"`+testPassword+`","next":"`+next+`"}`, ready)
		if got := tables(g); got != [limitKinds]int{} {
			t.Fatalf("new password %q left counts %v", next, got)
		}
	}
}

// However many browsers that have shown nothing wait for a password check,
// someone known waits for one of them at most, and they all get their turn.
func TestSomeoneKnownWaitsForOneStrangerAtMost(t *testing.T) {
	g := &gate{derive: make(chan struct{}, 1), strangers: make(chan struct{}, 1)}
	const strangers = 20
	r := httptest.NewRequest("POST", "/", nil)
	order := make(chan string, strangers+1)
	var gone sync.WaitGroup
	come := func(who string, known bool) {
		defer gone.Done()
		release, ok := g.slot(r, known)
		if !ok {
			order <- who + " gave up"
			return
		}
		order <- who
		release()
	}
	release, ok := g.slot(r, false)
	if !ok {
		t.Fatal("an idle slot was refused")
	}
	gone.Add(strangers + 1)
	for range strangers {
		go come("stranger", false)
	}
	// They queue in no time. Were one late, the known would only be sooner.
	time.Sleep(100 * time.Millisecond)
	go come("known", true)
	time.Sleep(100 * time.Millisecond)
	release()
	at := -1
	for i := range strangers + 1 {
		switch got := <-order; got {
		case "known":
			at = i
		case "stranger":
		default:
			t.Fatal(got)
		}
	}
	if at != 0 && at != 1 {
		t.Fatalf("someone known came after %d strangers", at)
	}
	// The last one says that it had its turn before it gives up its place.
	gone.Wait()
	if len(g.derive) != 0 || len(g.strangers) != 0 {
		t.Fatal("a place was never given up")
	}
}

// Who counts as known: a device the account knows, a session, a right setup
// code. Each passes a full line of strangers, and a stranger does not.
func TestAFloodOfPasswordChecksHoldsBackNoOneKnown(t *testing.T) {
	const owner = "127.0.0.1:7"
	e := newTestEnv(t).withAccount(t)
	device, ready := ownerDevice(t, e, owner)
	code, _, err := e.g.accounts.NewSetupCode(testName)
	if err != nil {
		t.Fatal(err)
	}
	// Someone else holds the strangers' place throughout.
	e.g.strangers <- struct{}{}
	if w := callFrom(e.g, owner, "POST", "/api/session", passwordBody(testPassword), device); w.Code != http.StatusNoContent {
		t.Fatalf("a known device: %d %s", w.Code, w.Body)
	}
	setup, _ := startSetup(t, e.g, owner, code, nextTestPassword)
	if setup == nil {
		t.Fatal("no setup")
	}
	if w := callFrom(e.g, owner, "POST", "/api/password", `{"password":"`+testPassword+`","next":"`+nextTestPassword+`"}`, ready, device); w.Code != http.StatusNoContent {
		t.Fatalf("a signed-in password change: %d %s", w.Code, w.Body)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	r := httptest.NewRequest("POST", "https://"+localHost+"/api/session", strings.NewReader(passwordBody(testPassword))).WithContext(ctx)
	r.RemoteAddr = "198.51.100.9:7"
	r.Header.Set(pageKeyHeader, testPageKey)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://"+localHost)
	r.Header.Set("X-Rootwell-Request", "1")
	w := httptest.NewRecorder()
	if e.g.ServeHTTP(w, r); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("a stranger passed the line: %d %s", w.Code, w.Body)
	}
}

// The hour after which failures are forgotten counts from the last one that
// stayed: a complete sign-in, given back, does not begin it again. One a later
// failure began stays, also when both came in the same instant.
func TestATryGivenBackDoesNotBeginTheHourAgain(t *testing.T) {
	clock := &testClock{at: time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)}
	g := bareGate(clock)
	ada := nameLimit("ada")
	count := func() int { return g.limits[byName].counts[ada.key].count }
	for range nameFailures - 3 {
		g.try(ada)
	}
	clock.add(50 * time.Minute)
	first, _ := g.try(ada)
	second, _ := g.try(ada)
	g.refund(second)
	g.refund(first)
	clock.add(11 * time.Minute)
	if _, wait := g.try(ada); wait != 0 || count() != 1 {
		t.Fatalf("61 minutes after the last failure: wait %v, %d counted", wait, count())
	}
	clock.add(50 * time.Minute)
	first, _ = g.try(ada)
	g.try(ada)
	g.refund(first)
	clock.add(11 * time.Minute)
	if g.try(ada); count() != 3 {
		t.Fatalf("a failure in the same instant as a try given back: %d counted, want 3", count())
	}
}
