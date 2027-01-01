//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/denyfirst/rootwell/internal/alerts"
	"github.com/denyfirst/rootwell/internal/delivery"
	"github.com/denyfirst/rootwell/internal/handover"
	"github.com/denyfirst/rootwell/internal/renewal"
	"github.com/denyfirst/rootwell/internal/vault"
)

const theirTerms = "https://letsencrypt.org/documents/LE-SA-v1.8.pdf"

// abroad is the engine of the renewals with nothing outside: what it would ask Let's
// Encrypt, a DNS service or the DNS is answered here.
type abroad struct {
	*renewal.Engine
	asked []string
	paths []renewal.Path
	err   error
	while func() // happens while the question is out
	state *renewal.State
}

// State is what the vault holds, or state when a test names one.
func (a *abroad) State() (renewal.State, error) {
	if a.state != nil {
		return *a.state, nil
	}
	return a.Engine.State()
}

func (a *abroad) ask(format string, args ...any) error {
	a.asked = append(a.asked, fmt.Sprintf(format, args...))
	if a.while != nil {
		a.while()
	}
	return a.err
}

func (a *abroad) Terms(context.Context) (string, error)       { return theirTerms, a.ask("terms") }
func (a *abroad) Agree(_ context.Context, terms string) error { return a.ask("agree %s", terms) }
func (a *abroad) NewAccountKey(context.Context) error         { return a.ask("account key") }
func (a *abroad) Look(_ context.Context, names []string) (renewal.Found, error) {
	err := a.ask("paths %s", names)
	state, stateErr := a.Engine.State()
	return renewal.Found{Paths: a.paths, Needs: renewal.Needs(a.paths, state.Places, nil), Proofs: renewal.ForProofs(state.Places)}, errors.Join(err, stateErr)
}
func (a *abroad) Give(_ context.Context, id string, g renewal.Given) (renewal.Place, error) {
	return renewal.Place{ID: "new", At: renewal.At{DeSEC: &renewal.DeSEC{TokenID: g.Token}}, Grants: []renewal.Grant{{Zone: "proofs.example.net"}}}, a.ask("key %q %s", id, g.Token)
}

// server is this server, with a program that takes certificates, or none.
type server struct {
	*delivery.Engine
	places    []delivery.Choice
	asked     []string
	err       error
	roused    atomic.Int32
	delivered []delivery.Delivery
}

// List is what the vault holds, or delivered when a test names some.
func (s *server) List() ([]delivery.Delivery, error) {
	if s.delivered != nil {
		return s.delivered, nil
	}
	return s.Engine.List()
}

func (s *server) Rouse() { s.roused.Add(1) }
func (s *server) Choices(_ context.Context, fingerprint string) ([]delivery.Choice, error) {
	return s.places, s.err
}
func (s *server) Attach(_ context.Context, place, fingerprint string) error {
	s.asked = append(s.asked, "attach "+place+" "+fingerprint)
	return s.err
}

func atHome(g *gate) (*abroad, *server) {
	a, s := &abroad{Engine: g.renewals.(*renewal.Engine)}, &server{Engine: g.deliveries.(*delivery.Engine)}
	g.renewals, g.deliveries = a, s
	return a, s
}

// plant writes what Rootwell keeps once a person gave it an account and DNS keys.
func plant(t *testing.T, v *vault.Store) {
	t.Helper()
	const id = "0123456789abcdef0123456789abcde"
	when := `"2027-01-01T10:00:00Z"`
	if err := v.Update(func(tx *vault.Tx) error {
		one := func(kind string) string { return v.Index(kind, kind) }
		for _, r := range [][3]string{
			{"renewal-account", one("renewal-account"), `{"terms":"` + theirTerms + `","agreed":` + when + `,"address":"https://acme-v02.api.letsencrypt.org/acme/acct/1234"}`},
			{"renewal-account-key", one("renewal-account-key"), `{"key":"U0VDUkVULU9GLVRIRS1BQ0NPVU5U"}`},
			{"renewal-place", id + "1", `{"id":"` + id + `1","added":` + when + `,"desec":{"token_id":"1ab70ce0-de5e-4c00-8000-00000000000b"},"grants":[{"Zone":"proofs.example.net","Record":""}]}`},
			{"renewal-place-key", id + "1", `{"secret":"SECRET-OF-DESEC"}`},
			{"renewal-place", id + "2", `{"id":"` + id + `2","added":` + when + `,"route53":{"id":"Z0123","access_key":"AKIAIOSFODNN7EXAMPLE"},"grants":[{"Zone":"example.org","Record":""}]}`},
			{"renewal-place-key", id + "2", `{"secret":"SECRET-OF-AMAZON"}`},
			{"renewal-place", id + "3", `{"id":"` + id + `3","added":` + when + `,"own":{"server":"ns1.example.com","name":"example.com","key":"rootwell","algorithm":"hmac-sha256"},"grants":[{"Zone":"example.com","Record":""}]}`},
			{"renewal-place-key", id + "3", `{"secret":"SECRET-OF-MINE"}`},
		} {
			if err := tx.Put(r[0], r[1], []byte(r[2])); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func renewalsOf(t *testing.T, e *testEnv, cookie *http.Cookie) (renewalsOutput, string) {
	t.Helper()
	w := apiCall(e.g, "GET", "/api/renewals", "", cookie, "", true)
	var out renewalsOutput
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("renewals: %d %s", w.Code, w.Body)
	}
	return out, w.Body.String()
}

// kept saves a certificate for name with its key, and returns its fingerprint.
func kept(t *testing.T, e *testEnv, cookie *http.Cookie, name string) string {
	t.Helper()
	certificate, key := selfSigned(t, name)
	_, generation, err := e.g.certificates.List()
	if err != nil {
		t.Fatal(err)
	}
	checked := post(t, e, cookie, "/api/certificates/check", map[string]any{"certificate": certificate, "private_key": key, "expected_generation": generation})
	var found inventoryOutput
	if checked.code != http.StatusOK || json.Unmarshal(checked.body, &found) != nil || len(found.Records) != 1 {
		t.Fatalf("check: %d %s", checked.code, checked.body)
	}
	fingerprint := found.Records[0].Fingerprint
	if w := post(t, e, cookie, "/api/certificates/save", map[string]any{"certificate": certificate, "private_key": key, "expected_generation": generation, "fingerprint": fingerprint}); w.code != http.StatusCreated {
		t.Fatalf("save: %d %s", w.code, w.body)
	}
	return fingerprint
}

func TestLinuxRenewalsAreShownWithoutASecret(t *testing.T) {
	g, cookie, e := readyGate(t)
	if out, _ := renewalsOf(t, e, cookie); !out.Silent || out.Held || out.Account != nil || out.Places == nil || out.Renewals == nil || out.Waiting == nil || out.Deliveries == nil || out.Revocations == nil {
		t.Fatalf("with nothing yet: %+v", out)
	}
	if err := g.alertStore.SetTelegram(alerts.Telegram{Token: "123456789:AAH-synthetic_token_for_tests_only_000", ChatID: "42"}, false); err != nil {
		t.Fatal(err)
	}
	if out, _ := renewalsOf(t, e, cookie); out.Silent {
		t.Error("with Telegram somebody hears of it")
	}
	if err := errors.Join(g.alertStore.Remove("telegram"), g.alertStore.SetEmail(alerts.Email{Host: "mail.example.org", Port: 465, Security: "tls", From: "a@example.org", To: []string{"b@example.org"}}, false)); err != nil {
		t.Fatal(err)
	}
	if out, _ := renewalsOf(t, e, cookie); out.Silent {
		t.Error("with mail somebody hears of it")
	}
	atHome(g)
	plant(t, e.v)
	fingerprint := kept(t, e, cookie, "shop.example.org")
	on := post(t, e, cookie, "/api/renewals/on", map[string]any{"fingerprint": fingerprint})
	var made struct{ ID string }
	if on.code != http.StatusOK || json.Unmarshal(on.body, &made) != nil || made.ID == "" {
		t.Fatalf("turned on: %d %s", on.code, on.body)
	}
	got := post(t, e, cookie, "/api/renewals/get", map[string]any{"names": []string{" WWW.example.org.", "example.org"}})
	if got.code != http.StatusOK {
		t.Fatalf("a new one: %d %s", got.code, got.body)
	}
	out, body := renewalsOf(t, e, cookie)
	if strings.Contains(body, "SECRET") || strings.Contains(body, "U0VDUkVU") {
		t.Errorf("a secret is shown: %s", body)
	}
	if out.Account == nil || out.Account.Terms != theirTerms || !strings.HasSuffix(out.Account.Address, "/acct/1234") || len(out.Places) != 3 {
		t.Fatalf("%s", body)
	}
	kinds := []string{}
	for _, p := range out.Places {
		kinds = append(kinds, p.Kind+" "+p.Key+" "+p.Server+" "+p.Grants[0].Zone)
	}
	slices.Sort(kinds)
	if want := []string{"desec 1ab70ce0-de5e-4c00-8000-00000000000b  proofs.example.net", "own rootwell ns1.example.com example.com", "route53 AKIAIOSFODNN7EXAMPLE  example.org"}; !slices.Equal(kinds, want) {
		t.Errorf("%q", kinds)
	}
	slices.SortFunc(out.Renewals, func(a, b renewalOutput) int { return strings.Compare(a.Names[0], b.Names[0]) })
	if len(out.Renewals) != 2 || !slices.Equal(out.Renewals[0].Names, []string{"example.org", "www.example.org"}) || !out.Renewals[0].Works ||
		out.Renewals[1].ID != made.ID || out.Renewals[1].Certificate != fingerprint || !out.Renewals[1].Works {
		t.Errorf("%+v", out.Renewals)
	}
	if again := post(t, e, cookie, "/api/renewals/on", map[string]any{"fingerprint": fingerprint}); again.code != http.StatusConflict || !strings.Contains(string(again.body), "renews by itself already") {
		t.Errorf("turned on twice: %d %s", again.code, again.body)
	}
	if off := post(t, e, cookie, "/api/renewals/off", map[string]any{"id": made.ID}); off.code != http.StatusOK {
		t.Errorf("turned off: %d %s", off.code, off.body)
	}
	if out, _ := renewalsOf(t, e, cookie); len(out.Renewals) != 1 {
		t.Errorf("after it: %+v", out.Renewals)
	}

	// Alert settings that cannot be read hide nothing here, and are not said to be none.
	if err := e.v.Update(func(tx *vault.Tx) error {
		return tx.Put("alert-settings", e.v.Index("alert-settings", "alert-settings"), []byte(`{"SECRET":1}`))
	}); err != nil {
		t.Fatal(err)
	}
	if out, _ := renewalsOf(t, e, cookie); out.Silent || len(out.Renewals) != 1 {
		t.Errorf("with settings that cannot be read: %+v", out)
	}

	// One that cannot be read says so, and nothing else.
	if err := e.v.Update(func(tx *vault.Tx) error {
		return tx.Put("renewal", "0123456789abcdef0123456789abcdef", []byte(`{"SECRET":1}`))
	}); err != nil {
		t.Fatal(err)
	}
	if w := apiCall(g, "GET", "/api/renewals", "", cookie, "", true); w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "SECRET") {
		t.Errorf("damaged: %d %s", w.Code, w.Body)
	}
}

// changes are every address that changes something, and looks those that only ask.
var (
	renewalChanges = []string{"/api/renewals/agree", "/api/renewals/account-key", "/api/renewals/key", "/api/renewals/key/remove", "/api/renewals/on", "/api/renewals/get",
		"/api/renewals/off", "/api/renewals/now", "/api/renewals/installed", "/api/renewals/stolen", "/api/renewals/revoke", "/api/renewals/go-on", "/api/deliveries/attach", "/api/deliveries/detach", "/api/deliveries/now"}
	renewalLooks = []string{"/api/renewals/terms", "/api/renewals/paths", "/api/deliveries/places"}
)

func TestLinuxEveryChangeOfRenewalsNeedsAFreshCode(t *testing.T) {
	g, cookie, e := readyGate(t)
	a, s := atHome(g)
	all := append(slices.Clone(renewalChanges), renewalLooks...)
	refused := func(what string, code int, ask func(route string) int, routes []string) {
		t.Helper()
		for _, route := range routes {
			if got := ask(route); got != code {
				t.Errorf("%s, %s: %d, not %d", what, route, got, code)
			}
		}
		if len(a.asked)+len(s.asked) != 0 {
			t.Errorf("%s: %q %q", what, a.asked, s.asked)
		}
	}
	origin := "https://" + localHost
	refused("nobody signed in", http.StatusUnauthorized, func(r string) int { return apiCall(g, "POST", r, "{}", nil, origin, true).Code }, all)
	refused("another website", http.StatusForbidden, func(r string) int { return apiCall(g, "POST", r, "{}", cookie, "https://evil.invalid", true).Code }, all)
	refused("not from a page", http.StatusForbidden, func(r string) int { return apiCall(g, "POST", r, "{}", cookie, origin, false).Code }, all)
	refused("an unknown field", http.StatusBadRequest, func(r string) int { return apiCall(g, "POST", r, `{"more":1}`, cookie, origin, true).Code }, all)
	refused("too much", http.StatusBadRequest, func(r string) int {
		return apiCall(g, "POST", r, `{"id":"`+strings.Repeat("a", maxNamesBody)+`"}`, cookie, origin, true).Code
	}, renewalLooks[:2])
	refused("read, not posted", http.StatusMethodNotAllowed, func(r string) int { return apiCall(g, "GET", r, "", cookie, "", true).Code }, all)
	refused("nothing there", http.StatusNotFound, func(r string) int { return apiCall(g, "POST", r+"/x", "{}", cookie, origin, true).Code }, all)
	refused("posted, not read", http.StatusMethodNotAllowed, func(r string) int { return apiCall(g, "POST", r, "{}", cookie, origin, true).Code }, []string{"/api/renewals"})
	refused("read by nobody", http.StatusUnauthorized, func(r string) int { return apiCall(g, "GET", r, "", nil, "", true).Code }, []string{"/api/renewals"})
	refused("read by a link", http.StatusForbidden, func(r string) int { return apiCall(g, "GET", r, "", cookie, "", false).Code }, []string{"/api/renewals"})
	e.clock.add(freshLife)
	refused("a code of long ago", http.StatusPreconditionRequired, func(r string) int { return apiCall(g, "POST", r, "{}", cookie, origin, true).Code }, renewalChanges)

	// A look needs no code: it changes nothing.
	for _, route := range renewalLooks {
		if w := apiCall(g, "POST", route, "{}", cookie, origin, true); w.Code != http.StatusOK {
			t.Errorf("%s: %d %s", route, w.Code, w.Body)
		}
	}
	fresh := apiCall(g, "POST", "/api/fresh", `{"code":"`+e.code(t)+`"}`, cookie, origin, true)
	cookie = sessionCookie(t, fresh)
	for route, body := range map[string]string{"/api/renewals/agree": `{"terms":"` + theirTerms + `"}`, "/api/renewals/account-key": "{}",
		"/api/renewals/key": `{"id":"one","key":{"token":"abc","secret":"SECRET"}}`, "/api/renewals/go-on": "{}", "/api/deliveries/attach": `{"place":"shop","fingerprint":"AA"}`} {
		w := apiCall(g, "POST", route, body, cookie, origin, true)
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "SECRET") {
			t.Errorf("%s: %d %s", route, w.Code, w.Body)
		}
	}
	for _, want := range []string{"terms", "paths []", "agree " + theirTerms, "account key", `key "one" abc`} {
		if !slices.Contains(a.asked, want) {
			t.Errorf("not asked: %s, of %q", want, a.asked)
		}
	}
	if !slices.Equal(s.asked, []string{"attach shop AA"}) || s.roused.Load() == 0 {
		t.Errorf("the server was asked %q, and roused %d times", s.asked, s.roused.Load())
	}
	// Somebody who signed out gets no answer that was still on its way.
	a.asked = nil
	a.while = func() { g.mu.Lock(); clear(g.sessions); g.mu.Unlock() }
	if w := apiCall(g, "POST", "/api/renewals/terms", "{}", cookie, origin, true); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), theirTerms) || len(a.asked) != 1 {
		t.Errorf("signed out meanwhile: %d %s", w.Code, w.Body)
	}
}

func TestLinuxTheWaysOfTheProofsAreShown(t *testing.T) {
	g, cookie, e := readyGate(t)
	a, _ := atHome(g)
	plant(t, e.v)
	a.paths = []renewal.Path{
		{Record: "_acme-challenge.a.example.net", Names: []string{"a.example.net"}, Zone: "example.net", Host: renewal.HostAzure},
		{Record: "_acme-challenge.b.example.org", Names: []string{"b.example.org"}, Zone: "example.org", Host: renewal.HostRoute53},
		{Record: "_acme-challenge.c.example.com", Names: []string{"*.c.example.com", "c.example.com"}, Leads: "c.example.com.proofs.example.net", Zone: "proofs.example.net", Place: "x"},
		{Record: "_acme-challenge.d.example.com", Names: []string{"d.example.com"}, Reason: renewal.Circle},
	}
	w := post(t, e, cookie, "/api/renewals/paths", map[string]any{"names": []string{"a.example.net"}})
	var out pathsOutput
	if w.code != http.StatusOK || json.Unmarshal(w.body, &out) != nil {
		t.Fatalf("%d %s", w.code, w.body)
	}
	if len(out.Paths) != 4 || out.Paths[0].Host != "azure" || out.Paths[2].Leads == "" || out.Paths[2].Place != "x" || !strings.Contains(out.Paths[3].Text, "lead in a circle") || out.Paths[0].Text != "" {
		t.Errorf("%+v", out.Paths)
	}
	if len(out.Needs) != 2 || out.Needs[0].Zone != "example.net" || !strings.Contains(out.Needs[0].Lines["azure"], "create-for-rbac") || out.Needs[0].Place != "" ||
		out.Needs[1].Place == "" || !out.Needs[1].Widen || !strings.Contains(out.Needs[1].Lines["route53"], "AKIAIOSFODNN7EXAMPLE") || out.Proofs != "proofs.example.net" {
		t.Errorf("%+v", out)
	}
	// A new key for one that still works: the lines make another in its place, for all that
	// this one is for. Nothing else is asked for it.
	a.asked = nil
	for _, c := range []struct {
		zone, record, line string
		whole              bool
	}{{"example.org", "_acme-challenge.example.org", "create-access-key", false}, {"proofs.example.net", "", "", true}} {
		state, err := a.Engine.State()
		if err != nil {
			t.Fatal(err)
		}
		place := state.Places[slices.IndexFunc(state.Places, func(p renewal.Place) bool { return p.Grants[0].Zone == c.zone })].ID
		out = pathsOutput{}
		if w := post(t, e, cookie, "/api/renewals/paths", map[string]any{"id": place}); w.code != http.StatusOK || json.Unmarshal(w.body, &out) != nil {
			t.Fatalf("%d %s", w.code, w.body)
		}
		if len(out.Needs) != 1 || out.Needs[0].Place != place || out.Needs[0].Widen || out.Needs[0].Whole != c.whole || out.Needs[0].Zone != c.zone || strings.Join(out.Needs[0].Records, " ") != c.record ||
			!strings.Contains(out.Needs[0].Lines["route53"], c.line) || out.Paths == nil || len(out.Paths) != 0 || len(a.asked) != 0 {
			t.Errorf("%+v, asked was %q", out, a.asked)
		}
	}
	if w := post(t, e, cookie, "/api/renewals/paths", map[string]any{"id": "0123456789abcdef0123456789abcdef"}); w.code != http.StatusConflict {
		t.Errorf("a new key for none: %d %s", w.code, w.body)
	}
	// A CNAME that stands in the way is named.
	a.paths = []renewal.Path{{Record: "_acme-challenge.b.example.org", Names: []string{"b.example.org"}, Leads: "www.example.org", Astray: true, Zone: "example.org", Servers: []string{"ns-1.awsdns-01.org"}}}
	out = pathsOutput{}
	if w := post(t, e, cookie, "/api/renewals/paths", map[string]any{"names": []string{"b.example.org"}}); w.code != http.StatusOK || json.Unmarshal(w.body, &out) != nil {
		t.Fatalf("%d %s", w.code, w.body)
	}
	if !strings.Contains(out.Paths[0].Text, "leads to www.example.org, where no proof is written") || out.Paths[0].Servers[0] != "ns-1.awsdns-01.org" {
		t.Errorf("%+v", out)
	}
	a.err = renewal.ErrNames
	if w := post(t, e, cookie, "/api/renewals/paths", map[string]any{"names": []string{"10.0.0.1"}}); w.code != http.StatusConflict || !strings.Contains(string(w.body), "public DNS") {
		t.Errorf("%d %s", w.code, w.body)
	}
	a.err = errors.New("dial tcp 192.0.2.1:443: their words")
	if w := post(t, e, cookie, "/api/renewals/key", map[string]any{"key": map[string]any{"line": "SECRET"}}); w.code != http.StatusConflict || bytes.Contains(w.body, []byte("192.0.2.1")) || bytes.Contains(w.body, []byte("SECRET")) {
		t.Errorf("%d %s", w.code, w.body)
	}
	a.err = renewal.ErrUnavailable
	if w := post(t, e, cookie, "/api/renewals/agree", map[string]any{"terms": "x"}); w.code != http.StatusServiceUnavailable {
		t.Errorf("a vault that takes nothing: %d %s", w.code, w.body)
	}
}

// However many pages are open, one question is out at a time, and each has an end.
func TestLinuxOneQuestionIsOutAtATime(t *testing.T) {
	g, cookie, _ := readyGate(t)
	a, _ := atHome(g)
	synctest.Test(t, func(t *testing.T) {
		g.outside = make(chan struct{}, 1)
		g.outside <- struct{}{}
		start := time.Now()
		w := apiCall(g, "POST", "/api/renewals/terms", "{}", cookie, "https://"+localHost, true)
		if w.Code != http.StatusServiceUnavailable || time.Since(start) != outsideWait || len(a.asked) != 0 || !strings.Contains(w.Body.String(), "asking something else") {
			t.Errorf("%d %s after %v, asked %q", w.Code, w.Body, time.Since(start), a.asked)
		}
		// Somebody who signs out while they wait for their turn asks nothing any more.
		answer := make(chan *httptest.ResponseRecorder)
		go func() { answer <- apiCall(g, "POST", "/api/renewals/terms", "{}", cookie, "https://"+localHost, true) }()
		synctest.Wait()
		g.mu.Lock()
		clear(g.sessions)
		g.mu.Unlock()
		<-g.outside
		if w := <-answer; w.Code != http.StatusUnauthorized || len(a.asked) != 0 || len(g.outside) != 0 {
			t.Errorf("signed out before the turn came: %d %s, asked %q", w.Code, w.Body, a.asked)
		}
		r := httptest.NewRequest("POST", "https://"+localHost+"/api/renewals/terms", nil)
		ctx, done, ok := g.goOut(httptest.NewRecorder(), r)
		if end, has := ctx.Deadline(); !ok || !has || time.Until(end) != outsideLimit || len(g.outside) != 1 {
			t.Errorf("a question without an end: %v", end)
		}
		done()
		if len(g.outside) != 0 || ctx.Err() == nil {
			t.Error("the turn was not passed on")
		}
	})
}

// What is to be revoked is shown with what a person needs to know, and without the
// certificate itself.
func TestLinuxStolenKeysAreShownAndSaid(t *testing.T) {
	g, cookie, e := readyGate(t)
	a, _ := atHome(g)
	// What agreeing to the terms mends says so, and nothing else does.
	a.err = renewal.ErrNoAccount
	if w := post(t, e, cookie, "/api/renewals/account-key", map[string]any{}); w.code != http.StatusConflict || !strings.Contains(string(w.body), `"terms":true`) {
		t.Errorf("another key without an account: %d %s", w.code, w.body)
	}
	a.err = nil
	plant(t, e.v)
	if w := post(t, e, cookie, "/api/renewals/off", map[string]any{"id": "0123456789abcdef0123456789abcdef"}); w.code != http.StatusConflict || strings.Contains(string(w.body), "terms") {
		t.Errorf("a refusal for another reason: %d %s", w.code, w.body)
	}
	fingerprint := kept(t, e, cookie, "shop.example.org")
	on := post(t, e, cookie, "/api/renewals/on", map[string]any{"fingerprint": fingerprint})
	var made struct{ ID string }
	if on.code != http.StatusOK || json.Unmarshal(on.body, &made) != nil {
		t.Fatalf("turned on: %d %s", on.code, on.body)
	}
	for _, c := range []struct {
		route string
		in    map[string]any
		code  int
	}{
		{"stolen", map[string]any{"id": "0123456789abcdef0123456789abcdef"}, http.StatusConflict},
		{"stolen", map[string]any{"id": made.ID}, http.StatusOK},
		{"stolen", map[string]any{}, http.StatusOK},
		// A person saved it, so it is replaced alone.
		{"revoke", map[string]any{"fingerprint": fingerprint}, http.StatusConflict},
		{"revoke", map[string]any{}, http.StatusConflict},
	} {
		if w := post(t, e, cookie, "/api/renewals/"+c.route, c.in); w.code != c.code {
			t.Errorf("%s %v: %d %s", c.route, c.in, w.code, w.body)
		}
	}
	state, err := a.Engine.State()
	if err != nil || len(state.Renewals) != 1 || !state.Renewals[0].Soon || len(state.Revocations) != 0 || state.Own[fingerprint] {
		t.Errorf("%+v, %v", state, err)
	}
	if out, _ := renewalsOf(t, e, cookie); len(out.Renewals) != 1 || out.Renewals[0].Ours {
		t.Errorf("one that a person saved: %+v", out.Renewals)
	}

	when := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	state.Own = map[string]bool{fingerprint: true}
	state.Revocations = []renewal.Revocation{
		{Certificate: "AA", DER: []byte("DER-OF-IT"), Names: []string{"a.example.org"}, Ends: when, Since: when, Now: true},
		{Certificate: "BB", Names: []string{"b.example.org"}, Ends: when, Tries: 1, Trouble: renewal.NoAccount, Next: when},
		{Certificate: "CC", Names: []string{"c.example.org"}, Ends: when, Done: when},
		{Certificate: "DD", Names: []string{"d.example.org"}, Ends: when},
	}
	state.Standing = map[string]renewal.Standing{"AA": {Text: "It is still there.", Asks: true}, "BB": {Text: "It is at web."}, "DD": {Text: "A person has to say so.", Asks: true}}
	a.state = &state
	out, body := renewalsOf(t, e, cookie)
	if strings.Contains(body, "DER-OF-IT") || strings.Contains(body, "REVSLU9GLUlU") || !out.Renewals[0].Ours || len(out.Revocations) != 4 {
		t.Fatalf("%s", body)
	}
	one, two, three, four := out.Revocations[0], out.Revocations[1], out.Revocations[2], out.Revocations[3]
	// What keeps one that a person wants revoked now keeps it no more.
	if one.Waits != "" || one.Asks || two.Waits != "It is at web." || two.Asks || three.Waits != "" || four.Waits != "A person has to say so." || !four.Asks {
		t.Errorf("%s", body)
	}
	if one.Certificate != "AA" || one.Names[0] != "a.example.org" || !one.Ends.Equal(when) || !one.Now || one.Text != "" || !one.Done.IsZero() ||
		!strings.Contains(two.Text, "Agree to its terms again") || !two.Next.Equal(when) || two.Now || !three.Done.Equal(when) {
		t.Errorf("%s", body)
	}
}

// The page asks again by itself while something runs. That is nobody's use of it.
func TestLinuxALookAgainKeepsNobodySignedIn(t *testing.T) {
	g, cookie, e := readyGate(t)
	look := func() int { return apiCall(g, "GET", "/api/renewals", "", cookie, "", true).Code }
	e.clock.add(idleLife - time.Minute)
	if got := look(); got != http.StatusOK {
		t.Fatalf("a minute before the end: %d", got)
	}
	e.clock.add(time.Minute)
	if got := look(); got != http.StatusUnauthorized {
		t.Errorf("the look before it kept the session open: %d", got)
	}
}

func TestLinuxThePlacesOnThisServerAreShown(t *testing.T) {
	g, cookie, e := readyGate(t)
	_, s := atHome(g)
	ask := func(route string, in map[string]any) (int, string) {
		t.Helper()
		w := post(t, e, cookie, route, in)
		return w.code, string(w.body)
	}
	s.err = delivery.ErrNobody
	if code, body := ask("/api/deliveries/places", map[string]any{"fingerprint": "AA"}); code != http.StatusOK || body != `{"ready":false,"places":[]}` {
		t.Errorf("never set up: %d %s", code, body)
	}
	if code, body := ask("/api/deliveries/attach", map[string]any{"place": "shop", "fingerprint": "AA"}); code != http.StatusConflict || !strings.Contains(body, "sudo /usr/local/sbin/rootwell-deliver add") {
		t.Errorf("never set up, and tied: %d %s", code, body)
	}
	s.err = nil
	s.places = []delivery.Choice{{Place: handover.Place{Name: "shop", Names: []string{"shop.example.org"}, Files: []string{"/etc/ssl/shop.pem"}, Program: "nginx"}, Fits: true}}
	if code, body := ask("/api/deliveries/places", map[string]any{"fingerprint": "AA"}); code != http.StatusOK || body != `{"ready":true,"places":[{"name":"shop","names":["shop.example.org"],"files":["/etc/ssl/shop.pem"],"program":"nginx","fits":true}]}` {
		t.Errorf("%d %s", code, body)
	}
	for _, act := range []string{"now", "detach"} {
		if code, body := ask("/api/deliveries/"+act, map[string]any{"place": "shop"}); code != http.StatusConflict || !strings.Contains(body, "not there any more") {
			t.Errorf("%s: %d %s", act, code, body)
		}
	}
	// What Rootwell keeps of one is on Renewals.
	fingerprint := kept(t, e, cookie, "shop.example.org")
	if s.roused.Load() == 0 {
		t.Error("a new certificate rouses nobody")
	}
	if err := e.v.Update(func(tx *vault.Tx) error {
		return tx.Put("delivery", e.v.Index("delivery", "shop"), []byte(`{"place":"shop","program":"nginx","added":"2027-01-01T10:00:00Z","certificate":"`+fingerprint+
			`","trouble":{"reason":"silent","certificate":"`+fingerprint+`","since":"2027-01-01T11:00:00Z","tries":1}}`))
	}); err != nil {
		t.Fatal(err)
	}
	out, _ := renewalsOf(t, e, cookie)
	if len(out.Deliveries) != 1 || !out.Deliveries[0].Waits || out.Deliveries[0].Fault == nil || !out.Deliveries[0].Fault.Person || !strings.Contains(out.Deliveries[0].Fault.Text, "nginx did not start") {
		t.Errorf("%+v", out.Deliveries)
	}
	if code, body := ask("/api/deliveries/now", map[string]any{"place": "shop"}); code != http.StatusOK {
		t.Errorf("once more: %d %s", code, body)
	}
	if code, body := ask("/api/deliveries/detach", map[string]any{"place": "shop"}); code != http.StatusOK {
		t.Errorf("stopped: %d %s", code, body)
	}
	if out, _ := renewalsOf(t, e, cookie); len(out.Deliveries) != 0 {
		t.Errorf("after it: %+v", out.Deliveries)
	}
}

// slowEnd counts engines that need a moment to end.
type slowEnd struct{ runs, ended atomic.Int32 }

func (s *slowEnd) run(ctx context.Context) {
	s.runs.Add(1)
	<-ctx.Done()
	time.Sleep(time.Second)
	s.ended.Add(1)
}

type slowRenewals struct {
	renewer
	*slowEnd
}

type slowDeliveries struct {
	deliverer
	*slowEnd
}

func (s slowRenewals) Run(ctx context.Context, _ io.Writer)   { s.run(ctx) }
func (s slowDeliveries) Run(ctx context.Context, _ io.Writer) { s.run(ctx) }

// Nobody is asked to install what Rootwell is putting in its place, and somebody is as
// soon as that has an end or a fault.
func TestNobodyIsAskedToInstallWhatIsOnItsWay(t *testing.T) {
	trouble := &delivery.Trouble{Reason: delivery.Reason(handover.Refused), Certificate: "new"}
	for name, c := range map[string]struct {
		delivered []delivery.Delivery
		want      bool
	}{
		"nothing is put anywhere": {nil, false},
		"it goes there now":       {[]delivery.Delivery{{Place: "a", Certificate: "other", Done: "old"}, {Place: "b", Certificate: "new", Done: "old"}}, true},
		"it is there":             {[]delivery.Delivery{{Place: "a", Certificate: "new", Done: "new"}}, false},
		"it was not taken":        {[]delivery.Delivery{{Place: "a", Certificate: "new", Done: "old", Trouble: trouble}}, false},
		"another goes there":      {[]delivery.Delivery{{Place: "a", Certificate: "other", Done: "new"}}, false},
	} {
		if got := onItsWay("new", c.delivered); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// So does the answer a page gets.
	g, cookie, e := readyGate(t)
	a, s := atHome(g)
	since := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	a.state = &renewal.State{Waiting: []renewal.Waiting{{Certificate: "new", Before: "old", Since: since}, {Certificate: "alone", Since: since}}}
	s.delivered = []delivery.Delivery{{Place: "a", Certificate: "new", Done: "old"}}
	if out, _ := renewalsOf(t, e, cookie); !slices.Equal(out.Waiting, []waitingOutput{{Certificate: "alone", Since: since}}) {
		t.Errorf("%+v", out.Waiting)
	}
	s.delivered[0].Trouble = trouble
	if out, _ := renewalsOf(t, e, cookie); len(out.Waiting) != 2 || out.Waiting[0] != (waitingOutput{Certificate: "new", Before: "old", Since: since}) {
		t.Errorf("once it was not taken: %+v", out.Waiting)
	}
}

func TestARenewalSaysWhoHasToAct(t *testing.T) {
	now := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	for reason, person := range map[renewal.Reason]bool{renewal.KeyRefused: true, renewal.Unanswered: false} {
		out := renewalView(renewal.Renewal{Names: []string{"shop.example.org"}, Certificate: "AA", Trouble: &renewal.Trouble{Reason: reason, Since: now}}, now)
		if f := out.Trouble; f == nil || f.Person != person || f.Reason != string(reason) || !f.Since.Equal(now) || strings.Contains(f.Text, "by itself") == person {
			t.Errorf("%s: %+v", reason, f)
		}
	}
}

func TestBothEnginesEndBeforeTheVaultCloses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var both slowEnd
		g := &gate{renewals: slowRenewals{slowEnd: &both}, deliveries: slowDeliveries{slowEnd: &both}}
		halt := g.work(io.Discard)
		synctest.Wait()
		if both.runs.Load() != 2 || both.ended.Load() != 0 {
			t.Errorf("%d run and %d ended", both.runs.Load(), both.ended.Load())
		}
		halt()
		if both.ended.Load() != 2 {
			t.Errorf("%d ended", both.ended.Load())
		}
	})
}

func TestAKeptCertificateIsKnownOnAWatchedSite(t *testing.T) {
	g, cookie, e := readyGate(t)
	fingerprint := kept(t, e, cookie, "shop.example.org")
	if !g.keeps(fingerprint) || g.keeps("") || g.keeps(strings.Repeat("AA:", 31)+"AA") {
		t.Error("which certificates are kept is not known")
	}
	// One that a newer one has replaced is not what the website should show.
	l := newOwnLab(t)
	old, next := l.issueEC(t, 30, "shop.example.org"), l.issueEC(t, 90, "shop.example.org")
	l.save(t, old, nil, "")
	l.save(t, next, nil, old.fingerprint)
	if l.g.keeps(old.fingerprint) || !l.g.keeps(next.fingerprint) {
		t.Error("the one that was replaced counts, or the new one does not")
	}
}
