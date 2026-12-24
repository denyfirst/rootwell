package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// callFrom is call from a given address, with any cookies.
func callFrom(g *gate, source, method, route, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+localHost+route, strings.NewReader(body))
	r.RemoteAddr = source
	r.Header.Set(pageKeyHeader, testPageKey)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if method == http.MethodPost || method == http.MethodDelete {
		r.Header.Set("Origin", "https://"+localHost)
		r.Header.Set("X-Rootwell-Request", "1")
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w
}

// idOf is the session ID a session cookie names.
func idOf(c *http.Cookie) [32]byte { return sha256.Sum256([]byte(c.Value)) }

func deviceCookieOf(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == deviceCookie && c.MaxAge > 0 {
			return c
		}
	}
	return nil
}

func passwordBody(password string) string {
	return `{"name":"` + testName + `","password":"` + password + `"}`
}

// Wrong codes sent all at once are counted one by one: no more than five are
// ever checked, against the session and against the name.
func TestCodeGuessesSentTogetherAreCountedOneByOne(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	c := e.passwordStep(t, testPassword)
	const guesses = 24
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	checked := 0
	for range guesses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			w := call(e.g, "POST", "/api/session/code", `{"code":"000000"}`, c)
			if w.Code == http.StatusUnauthorized && strings.HasPrefix(w.Body.String(), "That code does not match.") {
				mu.Lock()
				checked++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	e.g.mu.Lock()
	name := e.g.limits[byName].counts[nameLimit(testName).key]
	e.g.mu.Unlock()
	if checked >= wrongCodesEnd || name == nil || name.count > nameFailures {
		t.Fatalf("%d wrong codes answered as checked; the name counted %v", checked, name)
	}
	if status(t, e.g, c) != nil {
		t.Fatal("the session outlived five wrong codes")
	}
	if w := call(e.g, "POST", "/api/session/code", `{"code":"`+e.code(t)+`"}`, c); w.Code != http.StatusUnauthorized {
		t.Fatalf("the right code after five wrong ones: %d", w.Code)
	}
}

// A session that wrong codes ended is never brought back by a right code that
// was already on its way.
func TestARightCodeDoesNotReviveAnEndedSession(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	c := e.passwordStep(t, testPassword)
	id := idOf(c)
	e.g.mu.Lock()
	e.g.sessions[id].wrong = wrongCodesEnd
	e.g.mu.Unlock()
	if w := call(e.g, "POST", "/api/session/code", `{"code":"`+e.code(t)+`"}`, c); w.Code != http.StatusUnauthorized {
		t.Fatalf("a right code on a spent session: %d", w.Code)
	}
	// Wrong codes sent together end it while a right one is checked: the
	// right one cannot move it on.
	if !e.g.spent(httptest.NewRecorder(), id) {
		t.Fatal("five wrong codes did not end the session")
	}
	if err := e.g.promote(httptest.NewRecorder(), id, session{stage: stageReady, name: testName}); !errors.Is(err, errSessionGone) {
		t.Fatalf("promote from an ended session: %v", err)
	}
	if status(t, e.g, c) != nil {
		t.Fatal("the ended session came back")
	}
}

// Once a wait ends, the right password and code sign in at once: the
// attempt that succeeded leaves no wait behind.
func TestTheOwnerSignsInAsSoonAsAWaitEnds(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	for range nameFailures {
		callFrom(e.g, "198.51.100.7:1", "POST", "/api/session", passwordBody("not the password at all"))
	}
	if w := callFrom(e.g, "198.51.100.7:1", "POST", "/api/session", passwordBody(testPassword)); w.Code != http.StatusTooManyRequests {
		t.Fatalf("during the wait: %d", w.Code)
	}
	e.clock.add(time.Minute)
	w := callFrom(e.g, "198.51.100.7:1", "POST", "/api/session", passwordBody(testPassword))
	if w.Code != http.StatusNoContent {
		t.Fatalf("the password after the wait: %d", w.Code)
	}
	if w := callFrom(e.g, "198.51.100.7:1", "POST", "/api/session/code", `{"code":"`+e.code(t)+`"}`, sessionCookie(t, w)); w.Code != http.StatusNoContent {
		t.Fatalf("the code after the wait: %d %s", w.Code, w.Body)
	}
}

// A browser that signed in before is not locked out by failures elsewhere:
// not by guesses at the name from any address, nor by failures from its own
// address, which everyone on the server itself shares.
func TestAKnownDeviceIsNotLockedOutByOthers(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	const owner, other = "127.0.0.1:50000", "198.51.100.7:1"
	w := callFrom(e.g, owner, "POST", "/api/session", passwordBody(testPassword))
	if w.Code != http.StatusNoContent || deviceCookieOf(w) != nil {
		t.Fatalf("the password step: %d, device cookie %v", w.Code, deviceCookieOf(w))
	}
	w = callFrom(e.g, owner, "POST", "/api/session/code", `{"code":"`+e.code(t)+`"}`, sessionCookie(t, w))
	first := deviceCookieOf(w)
	if w.Code != http.StatusNoContent || first == nil {
		t.Fatalf("the code step: %d, no device cookie", w.Code)
	}
	if !first.HttpOnly || !first.Secure || first.SameSite != http.SameSiteStrictMode || first.Path != "/" || first.Domain != "" ||
		first.MaxAge != 30*24*60*60 || len(first.Value) != 43 {
		t.Fatalf("device cookie %+v", first)
	}
	// Someone guesses at the name from elsewhere, and others on the server
	// fail from its own address.
	for range nameFailures {
		callFrom(e.g, other, "POST", "/api/session", passwordBody("not the password at all"))
	}
	for i := range sourceFailures {
		callFrom(e.g, "127.0.0.1:1", "POST", "/api/session", `{"name":"`+fmt.Sprintf("n%d", i)+`","password":"not the password at all"}`)
	}
	if w := callFrom(e.g, owner, "POST", "/api/session", passwordBody(testPassword)); w.Code != http.StatusTooManyRequests {
		t.Fatalf("a browser without the device cookie: %d", w.Code)
	}
	w = callFrom(e.g, owner, "POST", "/api/session", passwordBody(testPassword), first)
	if w.Code != http.StatusNoContent {
		t.Fatalf("the known device's password: %d", w.Code)
	}
	w = callFrom(e.g, owner, "POST", "/api/session/code", `{"code":"`+e.code(t)+`"}`, sessionCookie(t, w), first)
	second := deviceCookieOf(w)
	if w.Code != http.StatusNoContent || second == nil || second.Value == first.Value {
		t.Fatalf("the known device's code: %d, device cookie %v", w.Code, second)
	}
	if !e.g.accounts.KnownDevice(testName, deviceMark(idOf(second), testPage)) {
		t.Fatal("the account does not know the new device cookie")
	}
	// Each sign-in replaces the device cookie: the old one is forgotten.
	if w := callFrom(e.g, owner, "POST", "/api/session", passwordBody(testPassword), first); w.Code != http.StatusTooManyRequests {
		t.Fatalf("the replaced device cookie: %d", w.Code)
	}
	// A device cookie of the right shape that the account never saw is no
	// help, and two device cookies count as none.
	forged := &http.Cookie{Name: deviceCookie, Value: strings.Repeat("A", 43)}
	if w := callFrom(e.g, owner, "POST", "/api/session", passwordBody(testPassword), forged); w.Code != http.StatusTooManyRequests {
		t.Fatalf("an unknown device cookie: %d", w.Code)
	}
	if w := callFrom(e.g, owner, "POST", "/api/session", passwordBody(testPassword), forged, second); w.Code != http.StatusTooManyRequests {
		t.Fatalf("two device cookies: %d", w.Code)
	}
	// A known device's own failures still count, against it alone.
	for i := range nameFailures {
		if w := callFrom(e.g, owner, "POST", "/api/session", passwordBody("not the password at all"), second); w.Code != http.StatusUnauthorized {
			t.Fatalf("the device's failure %d: %d", i, w.Code)
		}
	}
	if w := callFrom(e.g, owner, "POST", "/api/session", passwordBody(testPassword), second); w.Code != http.StatusTooManyRequests {
		t.Fatalf("the device after its own five failures: %d", w.Code)
	}
}

// Wrong setup codes are refused and count nowhere, so nobody can keep the
// owner from setting up or recovering, not even from the owner's address.
func TestWrongSetupCodesHoldNobodyBack(t *testing.T) {
	e := newTestEnv(t)
	code, _, err := e.g.accounts.NewSetupCode("")
	if err != nil {
		t.Fatal(err)
	}
	wrong := `{"code":"aaaaaa-bbbbbb-cccccc-dddddd","name":"ada","password":"` + testPassword + `"}`
	for range 2 * sourceFailures {
		if w := callFrom(e.g, "127.0.0.1:1", "POST", "/api/setup", wrong); w.Code != http.StatusUnauthorized {
			t.Fatalf("a wrong setup code: %d", w.Code)
		}
	}
	if n := len(e.g.limits[bySource].counts) + len(e.g.limits[byName].counts) + len(e.g.sessions); n != 0 {
		t.Fatalf("wrong setup codes left %d counts and sessions", n)
	}
	if w := callFrom(e.g, "127.0.0.1:1", "POST", "/api/setup", `{"code":"`+code+`","name":"ada","password":"`+testPassword+`"}`); w.Code != http.StatusOK {
		t.Fatalf("the owner from the same address: %d %s", w.Code, w.Body)
	}
}

// bareGate is a gate's limits and sessions alone, on clock.
func bareGate(clock *testClock) *gate {
	g := &gate{now: clock.now, sessions: make(map[[32]byte]*session)}
	for kind := range g.limits {
		g.limits[kind].counts = make(map[string]*failures)
	}
	return g
}

// fillTable fills a table with fillers that have all failed as f did.
func fillTable(g *gate, kind limitKind, f failures) {
	for i := range maxLimitKeys {
		filler := f
		g.limits[kind].counts[fmt.Sprintf("name:filler%d", i)] = &filler
	}
}

// However a flood fills the table and drains from it, a name never gets a
// try it would not have got alone. The same random tries run against a table
// kept full and against an empty one.
func TestAFloodNeverGivesANameMoreTries(t *testing.T) {
	passed, withRest := 0, 0
	for seed := range uint64(6) {
		random := rand.New(rand.NewPCG(seed, 112)) // #nosec G404 -- repeatable test input.
		clock := &testClock{at: time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)}
		flooded, alone := bareGate(clock), bareGate(clock)
		table := &flooded.limits[byName]
		filler := 0
		var held [][2]attempt
		for step := range 1000 {
			jump := []time.Duration{0, time.Second, 30 * time.Second, time.Minute, 4 * time.Minute, 16 * time.Minute, 61 * time.Minute}[min(random.IntN(9), random.IntN(8), 6)]
			if jump > codeLife {
				// A half-finished sign-in lasts five minutes: it is over.
				held = nil
			}
			clock.add(jump)
			// Now and then the flood comes again, at once or spread over the
			// hour, and it always fills what room there is, or all but one.
			if spread := []int{1, 59, 62}[random.IntN(3)]; step%10 == 0 {
				for key := range table.counts {
					if strings.HasPrefix(key, "name:filler") {
						table.counts[key].last = clock.now().Add(-time.Duration(random.IntN(spread)) * time.Minute)
					}
				}
			}
			for room := max(0, random.IntN(9)-7); len(table.counts) < maxLimitKeys-room; filler++ {
				table.counts[fmt.Sprintf("name:filler%d", filler)] = &failures{count: 1, last: clock.now()}
			}
			name := nameLimit([]string{"ada", "bob", "eve"}[random.IntN(3)])
			f, wait := flooded.try(name)
			if wait > 0 {
				continue
			}
			a, wait := alone.try(name)
			if wait > 0 {
				t.Fatalf("seed %d, step %d: a full table let %s try, which alone waits %v", seed, step, name.key, wait)
			}
			passed++
			if len(f.counts) != 1 {
				t.Fatalf("seed %d, step %d: a try went uncounted", seed, step)
			}
			if f.counts[0].in == &table.rest {
				withRest++
			}
			switch random.IntN(4) {
			case 0:
				flooded.refund(f)
				alone.refund(a)
			case 1:
				held = append(held, [2]attempt{f, a})
			case 2:
				if len(held) > 0 {
					i := random.IntN(len(held))
					flooded.refund(held[i][0])
					alone.refund(held[i][1])
					held = append(held[:i], held[i+1:]...)
				}
			}
		}
	}
	if passed < 1000 || withRest < 100 || withRest > passed-100 {
		t.Fatalf("the tries prove too little: %d passed, %d with the rest", passed, withRest)
	}
}

// A try given back takes its own wait with it, never the wait a later failure
// started, and never changes a count made after its own was dropped.
func TestATryGivenBackLeavesWhatLaterOnesCounted(t *testing.T) {
	clock := &testClock{at: time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)}
	g := bareGate(clock)
	ada := nameLimit("ada")
	for range nameFailures {
		g.try(ada)
	}
	clock.add(time.Minute)
	first, wait := g.try(ada)
	if wait != 0 || waitFor(g, ada) != 2*time.Minute {
		t.Fatalf("the sixth try: %v, then %v", wait, waitFor(g, ada))
	}
	clock.add(2 * time.Minute)
	second, _ := g.try(ada)
	g.refund(first)
	if waitFor(g, ada) != 4*time.Minute {
		t.Fatalf("giving back an earlier try left a wait of %v", waitFor(g, ada))
	}
	g.refund(second)
	if f := g.limits[byName].counts[ada.key]; waitFor(g, ada) != 0 || f == nil || f.count != nameFailures {
		t.Fatalf("giving back the last try: wait %v, %+v", waitFor(g, ada), f)
	}
	bob := nameLimit("bob")
	old, _ := g.try(bob)
	g.succeed("bob")
	g.try(bob)
	g.refund(old)
	if f := g.limits[byName].counts[bob.key]; f == nil || f.count != 1 {
		t.Fatalf("a try given back after its count was dropped changed another: %+v", f)
	}
}

// requestWith is a request that carries c.
func requestWith(c *http.Cookie) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set(pageKeyHeader, testPageKey)
	r.AddCookie(c)
	return r
}

// tables says how many failures each table counts, and the rest.
func tables(g *gate) (out [limitKinds]int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for kind := range g.limits {
		out[kind] = g.limits[kind].rest.count
		for _, f := range g.limits[kind].counts {
			out[kind] += f.count
		}
	}
	return out
}

// A right password stays counted until a code follows it. So someone who has
// the password alone gets as few tries as someone who guesses, and cannot
// push the owner's half-finished sign-in out.
func TestARightPasswordCountsUntilACodeFollows(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	const owner = "192.0.2.50:1"
	device, _ := ownerDevice(t, e, owner)
	if got := tables(e.g); got != [limitKinds]int{} {
		t.Fatalf("a complete sign-in left counts: %v", got)
	}
	w := callFrom(e.g, owner, "POST", "/api/session", passwordBody(testPassword), device)
	if w.Code != http.StatusNoContent {
		t.Fatalf("the owner's password: %d", w.Code)
	}
	half := sessionCookie(t, w)
	var theirs []*http.Cookie
	for i := range 3 * maxSessions {
		switch w := signInFrom(e.g, fmt.Sprintf("198.51.100.%d:1", i), testName, testPassword); w.Code {
		case http.StatusNoContent:
			theirs = append(theirs, sessionCookie(t, w))
		case http.StatusTooManyRequests:
		default:
			t.Fatalf("right password %d: %d", i, w.Code)
		}
	}
	if len(theirs) != nameFailures {
		t.Fatalf("%d right passwords went on without a code", len(theirs))
	}
	// The password paid for one code each, though the name waits; a second
	// one waits too.
	for i, c := range theirs {
		if w := callFrom(e.g, "198.51.100.1:1", "POST", "/api/session/code", `{"code":"000000"}`, c); w.Code != http.StatusUnauthorized {
			t.Fatalf("the first code of sign-in %d: %d", i, w.Code)
		}
		if w := callFrom(e.g, "198.51.100.1:1", "POST", "/api/session/code", `{"code":"000000"}`, c); w.Code != http.StatusTooManyRequests {
			t.Fatalf("the second code of sign-in %d: %d", i, w.Code)
		}
	}
	if got := tables(e.g); got != [limitKinds]int{bySource: nameFailures, byName: nameFailures, byDevice: 1} {
		t.Fatalf("counts after five right passwords and five wrong codes: %v", got)
	}
	if w := callFrom(e.g, owner, "POST", "/api/session/code", `{"code":"`+e.code(t)+`"}`, half, device); w.Code != http.StatusNoContent {
		t.Fatalf("the owner's code: %d %s", w.Code, w.Body)
	}
}

// A code or passkey answer that was not checked is not a wrong one, and the
// password still pays for the next.
func TestACodeThatWasNotCheckedCostsNothingMore(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	c := e.passwordStep(t, testPassword)
	want := [limitKinds]int{bySource: 1, byName: 1}
	for range 2 * wrongCodesEnd {
		// Nothing asked for a passkey, so there is nothing to check.
		if w := call(e.g, "POST", "/api/passkey", `{"id":"AA","client_data":"AA","authenticator_data":"AA","signature":"AA"}`, c); w.Code != http.StatusConflict {
			t.Fatalf("an answer to no challenge: %d %s", w.Code, w.Body)
		}
		if got := tables(e.g); got != want {
			t.Fatalf("counts %v, want %v", got, want)
		}
	}
	if w := call(e.g, "POST", "/api/session/code", `{"code":"`+e.code(t)+`"}`, c); w.Code != http.StatusNoContent {
		t.Fatalf("the right code: %d %s", w.Code, w.Body)
	}
	if got := tables(e.g); got != [limitKinds]int{} {
		t.Fatalf("a complete sign-in left counts: %v", got)
	}
}

// A fresh code moves the session to a new token and keeps its start, so the
// eight hours still count from the sign-in.
func TestAFreshCodeMovesTheSessionToANewToken(t *testing.T) {
	g, c, e := readyGate(t)
	g.mu.Lock()
	created := g.sessions[idOf(c)].created
	g.mu.Unlock()
	e.clock.add(freshLife)
	w := call(g, "POST", "/api/fresh", `{"code":"`+e.code(t)+`"}`, c)
	if w.Code != http.StatusNoContent {
		t.Fatalf("a fresh code: %d", w.Code)
	}
	next := sessionCookie(t, w)
	if next.Value == c.Value || status(t, g, c) != nil {
		t.Fatal("the old token still works after a fresh code")
	}
	if got := status(t, g, next); got["stage"] != "ready" || got["fresh"] != true {
		t.Fatalf("after a fresh code: %v", got)
	}
	g.mu.Lock()
	kept := g.sessions[idOf(next)].created
	g.mu.Unlock()
	if !kept.Equal(created) {
		t.Fatalf("the session start moved from %v to %v", created, kept)
	}
}

// Wrong codes from a new phone count like any other: five end the session,
// and the old phone stays.
func TestFiveWrongNewPhoneCodesEndTheSession(t *testing.T) {
	g, c, e := readyGate(t)
	if w := call(g, "POST", "/api/phone", `{}`, c); w.Code != http.StatusOK {
		t.Fatalf("new phone: %d", w.Code)
	}
	for i := range wrongCodesEnd - 1 {
		if w := call(g, "POST", "/api/phone/confirm", `{"code":"000000"}`, c); w.Code != http.StatusUnauthorized || status(t, g, c) == nil {
			t.Fatalf("wrong code %d: %d, or the session ended early", i, w.Code)
		}
	}
	if w := call(g, "POST", "/api/phone/confirm", `{"code":"000000"}`, c); w.Code != http.StatusUnauthorized || status(t, g, c) != nil {
		t.Fatalf("the fifth wrong code: %d, and the session is still there", w.Code)
	}
	c = e.signIn(t)
	if status(t, g, c) == nil {
		t.Fatal("the old phone no longer signs in")
	}
}
