package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/accountstore"
)

// otherPageKey is the page key of someone else's browser or program.
var otherPageKey = strings.Repeat("o", 42) + "A"

// keyed sends a request the way a page or a program does, with these page keys
// and cookies.
func keyed(g *gate, method, route, body string, keys []string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+localHost+route, strings.NewReader(body))
	r.Header.Set("Origin", "https://"+localHost)
	r.Header.Set("X-Rootwell-Request", "1")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, key := range keys {
		r.Header.Add(pageKeyHeader, key)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w
}

// wrongPageKeys is every way a request can lack the session's page key.
func wrongPageKeys() map[string][]string {
	return map[string][]string{
		"none":                    nil,
		"an empty one":            {""},
		"another browser's":       {otherPageKey},
		"its own and another's":   {testPageKey, otherPageKey},
		"another's and its own":   {otherPageKey, testPageKey},
		"its own twice":           {testPageKey, testPageKey},
		"its own twice in one":    {testPageKey + ", " + testPageKey},
		"one character short":     {testPageKey[:42]},
		"one character long":      {testPageKey + "A"},
		"padded":                  {testPageKey + "="},
		"not base64url":           {strings.Repeat("+", 42) + "A"},
		"bits after the 32 bytes": {testPageKey[:42] + "B"},
	}
}

func TestAPageKeyIsOneValueOf32Bytes(t *testing.T) {
	read := func(keys ...string) bool {
		r := httptest.NewRequest("GET", "/", nil)
		for _, key := range keys {
			r.Header.Add(pageKeyHeader, key)
		}
		digest, ok := pageKey(r)
		if ok && digest != sha256.Sum256([]byte(keys[0])) || !ok && digest != ([32]byte{}) {
			t.Fatalf("the digest of %q: %x, %v", keys, digest, ok)
		}
		return ok
	}
	if !read(testPageKey) || !read(otherPageKey) {
		t.Fatal("a page key was refused")
	}
	for what, keys := range wrongPageKeys() {
		if what != "another browser's" && read(keys...) {
			t.Errorf("%s was read as a page key", what)
		}
	}
}

// Another program at localhost receives the session's cookie, but not the page
// key (audit RW-02). To the API it is a stranger, whatever it sends: every
// endpoint gives it the answer it gives without a cookie. What it does changes
// nothing for the owner either: the session does not end, is not used, and
// loses none of its tries.
func TestTheCookieAloneIsNoSessionToTheAPI(t *testing.T) {
	g, c, e := readyGate(t)
	source, err := os.ReadFile("gate.go")
	if err != nil {
		t.Fatal(err)
	}
	// Every endpoint the gate knows, so that a new one is tried as well.
	var routes []string
	for _, m := range regexp.MustCompile(`"(/api/[a-z/-]+)"`).FindAllSubmatch(source, -1) {
		if route := string(m[1]); !slices.Contains(routes, route) {
			routes = append(routes, route)
		}
	}
	if len(routes) < 30 {
		t.Fatalf("only %d endpoints found: %v", len(routes), routes)
	}
	g.mu.Lock()
	before := *g.sessions[idOf(c)]
	g.mu.Unlock()
	e.clock.add(time.Minute)
	for what, keys := range wrongPageKeys() {
		for _, route := range routes {
			for _, method := range []string{"GET", "POST", "DELETE"} {
				body := ""
				if method == "POST" {
					body = `{}`
				}
				with, without := keyed(g, method, route, body, keys, c), keyed(g, method, route, body, keys)
				if with.Code != without.Code || with.Body.String() != without.Body.String() {
					t.Errorf("%s %s with the cookie and as page key %s: %d %q, and without the cookie %d %q",
						method, route, what, with.Code, with.Body, without.Code, without.Body)
				}
				if with.Code < 400 && !(route == "/api/session" && method != "POST") {
					t.Errorf("%s %s with the cookie and as page key %s: %d", method, route, what, with.Code)
				}
			}
		}
		if w := keyed(g, "GET", "/api/session", "", keys, c); w.Body.String() != `{"stage":"none"}` {
			t.Errorf("the status with the cookie and as page key %s: %s", what, w.Body)
		}
	}
	g.mu.Lock()
	after, left := g.sessions[idOf(c)], len(g.sessions)
	g.mu.Unlock()
	if after == nil || left != 1 {
		t.Fatalf("the cookie alone ended the session, or left others: %d", left)
	}
	if !after.seen.Equal(before.seen) || after.wrong != 0 || after.seed != "" || after.challenge != nil || !after.fresh.Equal(before.fresh) {
		t.Fatalf("the cookie alone changed the session: %+v, before %+v", *after, before)
	}
	// The owner's page has the key, and goes on.
	if got := status(t, g, c); got["stage"] != "ready" || got["name"] != testName {
		t.Fatalf("the owner's page: %v", got)
	}
	if w := call(g, "POST", "/api/phone", `{}`, c); w.Code != http.StatusOK {
		t.Fatalf("a new phone for the owner: %d", w.Code)
	}
}

// The pages and their scripts are the same for everyone, so the cookie is
// enough for them. Loading one is no use of the session: the page says that it
// opened, with the page key.
func TestLoadingAPageIsNotUseAndThePageSaysThatItOpened(t *testing.T) {
	g, c, e := readyGate(t)
	use := func(body string, keys ...string) int {
		return keyed(g, "POST", "/api/session/use", body, keys, c).Code
	}
	e.clock.add(idleLife - time.Minute)
	if got := use(`{}`, testPageKey); got != http.StatusNoContent {
		t.Fatalf("a page that opened: %d", got)
	}
	// So does what a page asks the API for.
	e.clock.add(idleLife - time.Minute)
	if w := keyed(g, "GET", "/api/inventory", "", []string{testPageKey}, c); w.Code != http.StatusOK {
		t.Fatalf("the certificates, one minute before the end: %d", w.Code)
	}
	e.clock.add(idleLife - time.Minute)
	if got := loadPage(g, "/inspect", c); got != http.StatusOK {
		t.Fatalf("a page with the cookie alone, one minute before the end: %d", got)
	}
	for what, got := range map[string]int{
		"without the page key": use(`{}`), "with another": use(`{}`, otherPageKey),
		"with a field": use(`{"stage":"ready"}`, otherPageKey),
	} {
		if got < 400 {
			t.Errorf("use %s: %d", what, got)
		}
	}
	e.clock.add(time.Minute)
	if got := loadPage(g, "/inspect", c); got != http.StatusSeeOther {
		t.Fatalf("the cookie alone kept the session alive: %d", got)
	}
	if got := use(`{}`, testPageKey); got != http.StatusUnauthorized {
		t.Fatalf("use of a session that ended: %d", got)
	}

	// Only a signed-in page may say it, and only as a page does.
	c = e.signIn(t)
	for what, w := range map[string]*httptest.ResponseRecorder{
		"a GET":            keyed(g, "GET", "/api/session/use", "", []string{testPageKey}, c),
		"another origin":   apiCall(g, "POST", "/api/session/use", `{}`, c, "http://localhost:3000", true),
		"no page header":   apiCall(g, "POST", "/api/session/use", `{}`, c, "https://"+localHost, false),
		"an unknown field": keyed(g, "POST", "/api/session/use", `{"name":"ada"}`, []string{testPageKey}, c),
		"no cookie":        keyed(g, "POST", "/api/session/use", `{}`, []string{testPageKey}),
		"the password step": keyed(g, "POST", "/api/session/use", `{}`, []string{testPageKey},
			e.passwordStep(t, testPassword)),
	} {
		if w.Code < 400 {
			t.Errorf("use from %s: %d", what, w.Code)
		}
	}
}

// /login and /setup do not redirect on the cookie: a browser that lost its
// page key would go round in circles. Their script asks, and goes on.
func TestTheSignInPageIsServedWhateverTheCookieSays(t *testing.T) {
	g, c, _ := readyGate(t)
	for _, path := range []string{"/login", "/setup"} {
		if got := loadPage(g, path, c); got != http.StatusOK {
			t.Errorf("%s with a session's cookie: %d", path, got)
		}
	}
}

// Without a page key nobody can begin a session: it would answer to nobody.
// Nothing is checked or counted, and a setup code stays unspent.
func TestSignInAndSetupNeedAPageKey(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	code, _, err := e.g.accounts.NewSetupCode(testName)
	if err != nil {
		t.Fatal(err)
	}
	setup := `{"code":"` + code + `","name":"` + testName + `","password":"` + nextTestPassword + `"}`
	for what, keys := range wrongPageKeys() {
		if what == "another browser's" {
			continue // a page key like any other, for a session of its own
		}
		for route, body := range map[string]string{"/api/session": passwordBody(testPassword), "/api/setup": setup} {
			w := keyed(e.g, "POST", route, body, keys)
			if w.Code != http.StatusBadRequest || len(w.Result().Cookies()) != 0 {
				t.Errorf("%s with as page key %s: %d %s, %d cookies", route, what, w.Code, w.Body, len(w.Result().Cookies()))
			}
		}
	}
	if got := tables(e.g); got != [limitKinds]int{} || len(e.g.sessions) != 0 {
		t.Fatalf("a request without a page key counted: %v, %d sessions", got, len(e.g.sessions))
	}
	if w := keyed(e.g, "POST", "/api/setup", setup, []string{testPageKey}); w.Code != http.StatusOK {
		t.Fatalf("the setup code afterwards: %d %s", w.Code, w.Body)
	}
}

// A sign-in or a setup half done belongs to the browser that began it: whoever
// holds only its cookie can neither finish it nor spend its tries.
func TestAHalfFinishedSignInBelongsToTheBrowserThatBeganIt(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	other := []string{otherPageKey}
	c := e.passwordStep(t, testPassword)
	for range 2 * wrongCodesEnd {
		if w := keyed(e.g, "POST", "/api/session/code", `{"code":"000000"}`, other, c); w.Code != http.StatusUnauthorized {
			t.Fatalf("a wrong code with the cookie alone: %d", w.Code)
		}
	}
	right := e.code(t)
	if w := keyed(e.g, "POST", "/api/session/code", `{"code":"`+right+`"}`, other, c); w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
		t.Fatalf("the right code with the cookie alone: %d", w.Code)
	}
	if w := call(e.g, "POST", "/api/session/code", `{"code":"`+right+`"}`, c); w.Code != http.StatusNoContent {
		t.Fatalf("the owner's code afterwards: %d %s", w.Code, w.Body)
	}

	code, _, err := e.g.accounts.NewSetupCode(testName)
	if err != nil {
		t.Fatal(err)
	}
	setup, seed := startSetup(t, e.g, "127.0.0.1:50000", code, nextTestPassword)
	confirm := `{"code":"` + phoneCode(t, seed, e.clock.now()) + `"}`
	if w := keyed(e.g, "POST", "/api/setup/confirm", confirm, other, setup); w.Code != http.StatusUnauthorized {
		t.Fatalf("a setup confirmed with the cookie alone: %d", w.Code)
	}
	w := call(e.g, "POST", "/api/setup/confirm", confirm, setup)
	if w.Code != http.StatusOK {
		t.Fatalf("the owner's setup afterwards: %d %s", w.Code, w.Body)
	}
	if got := status(t, e.g, sessionCookie(t, w)); got["stage"] != "ready" {
		t.Fatalf("after the setup: %v", got)
	}
}

// Someone who signs in or sets up with the owner's cookie beside a page key of
// their own begins a session of their own: the owner's does not end for it.
func TestASignInWithSomeoneElsesCookieLeavesTheirSession(t *testing.T) {
	g, c, e := readyGate(t)
	other := []string{otherPageKey}
	w := keyed(g, "POST", "/api/session", passwordBody(testPassword), other, c)
	if w.Code != http.StatusNoContent {
		t.Fatalf("the other browser's password: %d", w.Code)
	}
	mine := sessionCookie(t, w)
	if status(t, g, c) == nil {
		t.Fatal("a sign-in elsewhere ended the owner's session")
	}
	// The new session is the other browser's alone.
	if status(t, g, mine) != nil {
		t.Fatal("a session answered to a page key it did not begin with")
	}
	if w := keyed(g, "GET", "/api/session", "", other, mine); !strings.Contains(w.Body.String(), `"stage":"code"`) {
		t.Fatalf("the other browser's own sign-in: %s", w.Body)
	}
	if w := keyed(g, "POST", "/api/session/code", `{"code":"`+e.code(t)+`"}`, other, mine); w.Code != http.StatusNoContent {
		t.Fatalf("the other browser's code: %d", w.Code)
	}
	if status(t, g, c) == nil {
		t.Fatal("a complete sign-in elsewhere ended the owner's session")
	}
	// Nor does a setup end it by beginning; only one that is finished does.
	code, _, err := g.accounts.NewSetupCode(testName)
	if err != nil {
		t.Fatal(err)
	}
	setup := `{"code":"` + code + `","name":"` + testName + `","password":"` + nextTestPassword + `"}`
	if w := keyed(g, "POST", "/api/setup", setup, other, c); w.Code != http.StatusOK {
		t.Fatalf("a setup in the other browser: %d %s", w.Code, w.Body)
	}
	if status(t, g, c) == nil {
		t.Fatal("a setup begun elsewhere ended the owner's session")
	}
}

// A known browser is its page key and nothing else. Another program at
// localhost receives Rootwell's cookies and can put others in their place or
// take them away: with none of it does it count as the owner's browser, or
// keep that browser waiting (ADR 0124).
func TestNoCookieMakesOrUnmakesAKnownBrowser(t *testing.T) {
	const owner = "127.0.0.1:50000"
	planted := func(name string) *http.Cookie { return &http.Cookie{Name: name, Value: strings.Repeat("x", 42) + "A"} }
	for what, cookies := range map[string][]*http.Cookie{
		"none":                          nil,
		"a planted session":             {planted(cookieName)},
		"two of them":                   {planted(cookieName), planted(cookieName)},
		"what marked a known one once":  {planted("__Host-rootwell_device")},
		"cookies of the program itself": {{Name: "other_app", Value: strings.Repeat("j", 3800)}},
	} {
		t.Run(what, func(t *testing.T) {
			e := newTestEnv(t).withAccount(t)
			session := ownerSignsIn(t, e, testPageKey, owner)
			// The program, on the owner's own address, with the cookies it was sent.
			for i := range nameFailures {
				if w := callAs(e.g, otherPageKey, owner, "POST", "/api/session", passwordBody("not the password at all"), session); w.Code != http.StatusUnauthorized {
					t.Fatalf("the program's wrong password %d: %d", i, w.Code)
				}
			}
			for i := range sourceFailures {
				signInFrom(e.g, owner, fmt.Sprintf("n%d", i), "")
			}
			if got := tables(e.g); got[byDevice] != 0 || got[byName] < nameFailures || got[bySource] < sourceFailures {
				t.Fatalf("the program's failures counted as %v", got)
			}
			if w := callAs(e.g, otherPageKey, owner, "POST", "/api/session", passwordBody(testPassword), session); w.Code != http.StatusTooManyRequests {
				t.Fatalf("the program after its failures: %d", w.Code)
			}
			w := callFrom(e.g, owner, "POST", "/api/session", passwordBody(testPassword), cookies...)
			if w.Code != http.StatusNoContent {
				t.Fatalf("the owner's own browser: %d", w.Code)
			}
			if w = callFrom(e.g, owner, "POST", "/api/session/code", `{"code":"`+e.code(t)+`"}`, sessionCookie(t, w)); w.Code != http.StatusNoContent {
				t.Fatalf("the owner's code: %d", w.Code)
			}
		})
	}
}

// Each way to sign in completely makes the browser a known one: a phone code, a
// passkey and a setup. A password alone does not. What the account keeps is no
// digest a session is compared with.
func TestEveryCompleteSignInMakesAKnownBrowser(t *testing.T) {
	const origin = "https://" + localHost
	e := newTestEnv(t).withAccount(t)
	known := func(key string) bool {
		t.Helper()
		r := httptest.NewRequest("GET", origin+"/api/session", nil)
		r.Header.Set(pageKeyHeader, key)
		page, ok := pageKey(r)
		if !ok {
			t.Fatal("no page key")
		}
		if e.g.accounts.KnownDevice(testName, page) {
			t.Fatal("the account keeps the digest its sessions are compared with")
		}
		return e.g.accounts.KnownDevice(testName, deviceMark(page))
	}
	c := e.passwordStep(t, testPassword)
	if known(testPageKey) {
		t.Fatal("a password alone made the browser known")
	}
	w := call(e.g, "POST", "/api/session/code", `{"code":"`+e.code(t)+`"}`, c)
	if w.Code != http.StatusNoContent || !known(testPageKey) || known(otherPageKey) {
		t.Fatalf("after a phone code: %d", w.Code)
	}
	p, ready := newSoftPasskey(t), sessionCookie(t, w)
	o := options(t, e.g, "/api/passkeys/options", ready)
	if w = call(e.g, "POST", "/api/passkeys", asJSON(p.register("localhost", origin, o["challenge"].(string))), ready); w.Code != http.StatusCreated {
		t.Fatalf("add a passkey: %d", w.Code)
	}
	e.clock.add(accountstore.DeviceLife)
	if known(testPageKey) {
		t.Fatal("a browser is known after thirty days")
	}
	c = e.passwordStep(t, testPassword)
	o = options(t, e.g, "/api/passkey/options", c)
	if w = call(e.g, "POST", "/api/passkey", asJSON(p.assert("localhost", origin, o["challenge"].(string))), c); w.Code != http.StatusNoContent || !known(testPageKey) {
		t.Fatalf("after a passkey: %d", w.Code)
	}
	e.clock.add(accountstore.DeviceLife)
	code, _, err := e.g.accounts.NewSetupCode(testName)
	if err != nil {
		t.Fatal(err)
	}
	setup, seed := startSetup(t, e.g, "127.0.0.1:5", code, nextTestPassword)
	if known(testPageKey) {
		t.Fatal("a setup made the browser known before its phone was confirmed")
	}
	if w = callFrom(e.g, "127.0.0.1:5", "POST", "/api/setup/confirm", `{"code":"`+phoneCode(t, seed, e.clock.now())+`"}`, setup); w.Code >= 300 || !known(testPageKey) {
		t.Fatalf("after a setup: %d %s", w.Code, w.Body)
	}
}
