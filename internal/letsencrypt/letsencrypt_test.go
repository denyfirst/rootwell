package letsencrypt

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/dnsname"
)

func TestAnOrderIsTakenStepByStepToItsCertificate(t *testing.T) {
	ctx := context.Background()
	a, c := startAuthority(t)
	terms, err := c.Terms(ctx)
	if err != nil || terms != agreement {
		t.Fatalf("Terms = %q, %v", terms, err)
	}
	if _, err := c.Account(ctx); !errors.Is(err, ErrAccount) {
		t.Fatalf("a key nobody registered has an account: %v", err)
	}
	if err := c.Register(ctx, terms); err != nil {
		t.Fatal(err)
	}
	if got := a.payloads["/account"]; got != `{"onlyReturnExisting": true}` && got != `{"onlyReturnExisting":true}` {
		t.Errorf("the account was not read back: %s", got)
	}
	if address, err := c.Account(ctx); err != nil || address != a.srv.URL+"/account/1" {
		t.Errorf("the account's address: %q %v", address, err)
	}
	at, err := c.Place(ctx, testNames)
	if err != nil || at != a.srv.URL+"/order" {
		t.Fatalf("Place = %q, %v", at, err)
	}
	order, err := c.Look(ctx, at, testNames)
	if err != nil || order.State != Pending || len(order.Proofs) != 2 {
		t.Fatalf("Look = %+v, %v", order, err)
	}
	for i, want := range []string{"_acme-challenge.example.com", "_acme-challenge.shop.example.net"} {
		if p := order.Proofs[i]; p.Name != testNames[i] || p.Record != want || !dnsname.Proof(p.Value) || p.Done {
			t.Errorf("proof %d: %+v", i, p)
		}
	}
	if err := c.Check(ctx, order); err != nil {
		t.Fatal(err)
	}
	if order, err = c.Look(ctx, at, testNames); err != nil || order.State != Ready {
		t.Fatalf("after the check: %+v, %v", order, err)
	}
	csr := request(t, newKey(t), testNames)
	first, err := c.Finish(ctx, order, csr)
	if err != nil || len(first) != 2 {
		t.Fatalf("Finish gave %d certificates, %v", len(first), err)
	}
	// As after a crash: a new client, the order's address and the same request.
	again, err := NewAt(a.srv.URL+"/directory", c.acme.Key.(*ecdsa.PrivateKey), a.srv.Client(), a.ca.roots)
	if err != nil {
		t.Fatal(err)
	}
	if order, err = again.Look(ctx, at, testNames); err != nil || order.State != Issued {
		t.Fatalf("after it was issued: %+v, %v", order, err)
	}
	second, err := again.Finish(ctx, order, csr)
	if err != nil || !bytes.Equal(first[0], second[0]) {
		t.Errorf("the same order gave another certificate, or none: %v", err)
	}
	if n := count(a.seen, "/finalize"); n != 1 {
		t.Errorf("the certificate was asked for %d times", n)
	}
}

func count(list []string, what string) (n int) {
	for _, s := range list {
		if s == what {
			n++
		}
	}
	return n
}

func TestOnlyWhatIsProvenIsAskedToBeProven(t *testing.T) {
	ctx := context.Background()
	a, c := startAuthority(t)
	a.account = true
	a.proofs[0] = "valid" // believed from an earlier order
	order, err := c.Look(ctx, a.srv.URL+"/order", testNames)
	if err != nil || !order.Proofs[0].Done || order.Proofs[0].Value != "" || order.Proofs[1].Done {
		t.Fatalf("Look = %+v, %v", order, err)
	}
	if err := c.Check(ctx, order); err != nil {
		t.Fatal(err)
	}
	if count(a.seen, "/challenge/0") != 0 || count(a.seen, "/challenge/1") != 1 {
		t.Errorf("asked for %q", a.seen)
	}
	order.State = Ready
	if err := c.Check(ctx, order); !errors.Is(err, ErrInput) {
		t.Errorf("an order that waits for no proof: %v", err)
	}
	// One that the authority looks at already, as after a crash, is only waited for.
	a, c = startAuthority(t)
	a.account = true
	a.say["/authz/0"] = func(w http.ResponseWriter, _ *http.Request) bool {
		if count(a.seen, "/authz/0") > 1 {
			a.proofs[0] = "valid"
			return false
		}
		a.answer(w, 200, map[string]any{"status": "pending", "identifier": map[string]string{"type": "dns", "value": "example.com"}, "wildcard": true,
			"challenges": []any{map[string]string{"type": "dns-01", "url": a.srv.URL + "/challenge/0", "status": "processing", "token": aToken}}})
		return true
	}
	if err := a.take(c, "check"); err != nil || count(a.seen, "/challenge/0") != 0 || count(a.seen, "/authz/0") < 2 {
		t.Errorf("a proof being looked at: %v after %q", err, a.seen)
	}
}

func TestEveryAddressIsOnTheAuthoritysOwnHost(t *testing.T) {
	other := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("another host was asked for %s", r.URL.Path)
	}))
	defer other.Close()
	for _, field := range []string{"newAccount", "newOrder", "account", "order", "authz", "challenge", "finalize"} {
		for _, elsewhere := range []string{other.URL + "/x", "http://" + strings.TrimPrefix(other.URL, "https://"), "https://desec.io/x"} {
			a, c := startAuthority(t)
			a.account, a.field, a.elsewhere = true, field, elsewhere
			if err := a.take(c, "finish"); !errors.Is(err, ErrAnswer) {
				t.Errorf("%s at %s: %v", field, elsewhere, err)
			}
		}
	}
	a, c := startAuthority(t)
	a.account, a.field, a.elsewhere = true, "challenge", other.URL+"/x"
	if err := a.take(c, "look"); !errors.Is(err, ErrAnswer) {
		t.Errorf("a proof that would be answered elsewhere: %v", err)
	}
	a, c = startAuthority(t)
	a.account, a.status, a.field, a.elsewhere = true, "valid", "certificate", other.URL+"/x"
	order, err := c.Look(context.Background(), a.srv.URL+"/order", testNames)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Finish(context.Background(), order, request(t, newKey(t), testNames)); !errors.Is(err, ErrAnswer) {
		t.Errorf("the certificate elsewhere: %v", err)
	}
	for _, address := range []string{other.URL + "/order", "", "/order", a.srv.URL + "/a b", "https://x@" + strings.TrimPrefix(a.srv.URL, "https://") + "/order", a.srv.URL + "/" + strings.Repeat("a", maxAddress)} {
		if _, err := c.Look(context.Background(), address, testNames); !errors.Is(err, ErrInput) {
			t.Errorf("an order at %q was looked at: %v", address, err)
		}
	}
	// A redirect is another address too.
	a, c = startAuthority(t)
	a.say["/directory"] = func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, other.URL+"/directory", http.StatusFound)
		return true
	}
	if _, err := c.Terms(context.Background()); !errors.Is(err, ErrAnswer) {
		t.Errorf("a redirect: %v", err)
	}
}

type base func(*http.Request) (*http.Response, error)

func (b base) RoundTrip(r *http.Request) (*http.Response, error) { return b(r) }

type endless struct{}

func (endless) Read(p []byte) (int, error) { return len(p), nil }

func TestRequestsGoToOneHostAloneAndAnswersEnd(t *testing.T) {
	sent := 0
	one := &oneHost{host: "ca.example", base: base(func(*http.Request) (*http.Response, error) {
		sent++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(endless{})}, nil
	})}
	for address, want := range map[string]bool{
		"https://ca.example/x": true, "http://ca.example/x": false, "https://ca.example:444/x": false, "https://ca.example.net/x": false,
		"https://a:b@ca.example/x": false, "https://other.example/x": false,
	} {
		sent = 0
		r, err := http.NewRequest(http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := one.RoundTrip(r)
		if (err == nil) != want || (sent == 1) != want {
			t.Errorf("%s: %v, sent %d times", address, err, sent)
			continue
		}
		if !want {
			continue
		}
		if n, err := io.Copy(io.Discard, res.Body); err == nil || n != maxAnswer {
			t.Errorf("%d bytes were read: %v", n, err)
		}
	}
}

func TestAFailureIsAReasonAndNeverTheAuthoritysWords(t *testing.T) {
	about := func(kind string, names ...string) map[string]any {
		var subs []any
		for _, n := range names {
			subs = append(subs, map[string]any{"type": "urn:ietf:params:acme:error:" + kind, "detail": words, "identifier": map[string]string{"type": "dns", "value": n}})
		}
		return map[string]any{"subproblems": subs}
	}
	for what, c := range map[string]struct {
		step, path string
		say        func(http.ResponseWriter, *http.Request) bool
		want       error
		wait       time.Duration
		names      []string
	}{
		"a weekly limit":            {"place", "/new-order", problem(429, "rateLimited", nil, "Retry-After", "90000"), ErrLimit, 25 * time.Hour, nil},
		"a limit without a wait":    {"place", "/new-order", problem(429, "rateLimited", nil), ErrLimit, 0, nil},
		"a limit of years":          {"place", "/new-order", problem(429, "rateLimited", nil, "Retry-After", "99999999"), ErrLimit, maxWait, nil},
		"a limit of the past":       {"place", "/new-order", problem(429, "rateLimited", nil, "Retry-After", "-9"), ErrLimit, 0, nil},
		"too many requests":         {"place", "/new-order", problem(429, "x", nil, "Retry-After", "60"), ErrLimit, time.Minute, nil},
		"a name it never takes":     {"place", "/new-order", problem(400, "rejectedIdentifier", about("rejectedIdentifier", "shop.example.net", "a b", "shop.example.net")), ErrName, 0, []string{"shop.example.net"}},
		"some of the names":         {"place", "/new-order", problem(400, "compound", about("caa", "*.example.com", "shop.example.net")), ErrCAA, 0, testNames},
		"a closed account":          {"place", "/new-order", problem(403, "unauthorized", nil), ErrAccount, 0, nil},
		"an account that is gone":   {"place", "/account", problem(400, "accountDoesNotExist", nil), ErrAccount, 0, nil},
		"another agreement":         {"place", "/new-order", problem(403, "userActionRequired", nil), ErrTerms, 0, nil},
		"failing on its side":       {"place", "/new-order", problem(500, "serverInternal", nil), ErrDown, 0, nil},
		"closed for work":           {"place", "/directory", problem(503, "", nil), ErrDown, 0, nil},
		"something it did not take": {"place", "/new-order", problem(400, "malformed", nil), ErrAnswer, 0, nil},
		"an order that is gone":     {"look", "/order", problem(404, "malformed", nil), ErrOrder, 0, nil},
		"an order not its own":      {"look", "/order", problem(403, "unauthorized", nil), ErrOrder, 0, nil},
		"a proof it did not take":   {"check", "/challenge/0", problem(400, "malformed", nil), ErrAnswer, 0, nil},
		"a request it did not take": {"finish", "/finalize", problem(400, "badCSR", nil), ErrRequest, 0, nil},
		"an order not ready":        {"finish", "/finalize", problem(403, "orderNotReady", nil), ErrOrder, 0, nil},
		"no certificate there":      {"finish", "/certificate", problem(404, "malformed", nil), ErrOrder, 0, nil},
	} {
		a, client := startAuthority(t)
		a.account = true
		a.say[c.path] = c.say
		err := a.take(client, c.step)
		var f *Failure
		if !errors.Is(err, c.want) || !errors.As(err, &f) {
			t.Errorf("%s: %v, want %v", what, err, c.want)
			continue
		}
		if f.Wait != c.wait || !slices.Equal(f.Names, c.names) {
			t.Errorf("%s: wait %v, names %q", what, f.Wait, f.Names)
		}
		if err.Error() != c.want.Error() || strings.Contains(fmt.Sprintf("%+v", *f), words) {
			t.Errorf("%s: the failure repeats what the authority wrote", what)
		}
		if n := count(a.seen, c.path); n > tries {
			t.Errorf("%s: %s was asked for %d times", what, c.path, n)
		}
	}
}

func TestAProofThatIsNotFoundNamesItsName(t *testing.T) {
	for kind, want := range map[string]error{
		"unauthorized": ErrProof, "dns": ErrProof, "incorrectResponse": ErrProof, "caa": ErrCAA,
		"rejectedIdentifier": ErrName, "serverInternal": ErrAnswer,
	} {
		a, c := startAuthority(t)
		a.account = true
		refused := func(i int, kind string) func(w http.ResponseWriter, r *http.Request) bool {
			return func(w http.ResponseWriter, _ *http.Request) bool {
				if a.proofs[i] == "pending" {
					return false
				}
				a.answer(w, 200, map[string]any{"status": "invalid", "identifier": map[string]string{"type": "dns", "value": "x"}, "challenges": []any{
					map[string]any{"type": "dns-01", "url": a.srv.URL + "/challenge/0", "status": "invalid", "error": map[string]any{"type": "urn:ietf:params:acme:error:" + kind, "detail": words, "status": 403}},
				}})
				return true
			}
		}
		a.say["/authz/0"], a.say["/authz/1"] = refused(0, kind), refused(1, kind)
		err := a.take(c, "check")
		var f *Failure
		if !errors.Is(err, want) || !errors.As(err, &f) || !slices.Equal(f.Names, testNames) || strings.Contains(err.Error(), words) {
			t.Errorf("%s: %v (%+v), want %v", kind, err, f, want)
		}
		// Of two reasons the first is told, with the names it is about.
		a.say["/authz/1"] = refused(1, "connection")
		a.status, a.proofs = "pending", []string{"pending", "pending"}
		if err := a.take(c, "check"); errors.As(err, &f) && !errors.Is(want, ErrProof) && !slices.Equal(f.Names, testNames[:1]) {
			t.Errorf("%s and another: %v about %q", kind, err, f.Names)
		}
	}
}

func TestAnOrderThatEndedSaysWhatEndedIt(t *testing.T) {
	for what, c := range map[string]struct {
		problem any
		want    error
	}{
		"nothing said":     {nil, ErrOrder},
		"a CAA record":     {map[string]any{"type": "urn:ietf:params:acme:error:caa", "detail": words, "status": 403}, ErrCAA},
		"its own failure":  {map[string]any{"type": "urn:ietf:params:acme:error:serverInternal", "detail": words, "status": 500}, ErrOrder},
		"an unknown cause": {map[string]any{"type": "urn:ietf:params:acme:error:x", "detail": words, "status": 400}, ErrOrder},
	} {
		a, client := startAuthority(t)
		a.account = true
		a.say["/finalize"] = func(w http.ResponseWriter, _ *http.Request) bool {
			a.status = "invalid"
			o := a.order()
			o["status"] = "processing"
			a.answer(w, 200, o)
			a.say["/order"] = func(w http.ResponseWriter, _ *http.Request) bool {
				o := a.order()
				o["error"] = c.problem
				a.answer(w, 200, o)
				return true
			}
			return true
		}
		if err := a.take(client, "finish"); !errors.Is(err, c.want) || strings.Contains(err.Error(), words) {
			t.Errorf("%s: %v, want %v", what, err, c.want)
		}
		a.say = nil
		order, err := client.Look(context.Background(), a.srv.URL+"/order", testNames)
		if err != nil || order.State != Over {
			t.Errorf("%s: the order afterwards: %+v, %v", what, order, err)
		}
	}
	// A proof that failed takes the order with it, before the order says so.
	for _, state := range []string{"invalid", "expired", "deactivated", "revoked"} {
		a, c := startAuthority(t)
		a.account, a.proofs[1] = true, state
		order, err := c.Look(context.Background(), a.srv.URL+"/order", testNames)
		if err != nil || order.State != Over || len(order.Proofs) != 0 {
			t.Errorf("a proof that is %s: %+v, %v", state, order, err)
		}
	}
}

func TestTheAgreementIsTheOneAPersonAgreedTo(t *testing.T) {
	ctx := context.Background()
	a, c := startAuthority(t)
	if err := c.Register(ctx, "https://ca.example/agreement-0.pdf"); !errors.Is(err, ErrTerms) || a.account || count(a.seen, "/account") != 0 {
		t.Errorf("an older agreement: %v, and /account was asked for %d times", err, count(a.seen, "/account"))
	}
	for _, terms := range []string{"", "http://ca.example/a.pdf", "javascript:alert(1)", "https://", "https://a b", "https://a/" + strings.Repeat("a", maxAddress)} {
		a, c := startAuthority(t)
		a.terms = terms
		if _, err := c.Terms(ctx); !errors.Is(err, ErrAnswer) {
			t.Errorf("%q is shown to a person: %v", terms, err)
		}
		if err := c.Register(ctx, terms); !errors.Is(err, ErrAnswer) || a.account {
			t.Errorf("%q was agreed to: %v", terms, err)
		}
	}
	// One that wants an account made elsewhere first is not Let's Encrypt.
	bound, client := startAuthority(t)
	bound.say["/directory"] = func(w http.ResponseWriter, _ *http.Request) bool {
		bound.answer(w, 200, map[string]any{"newNonce": bound.srv.URL + "/nonce", "newAccount": bound.srv.URL + "/account", "newOrder": bound.srv.URL + "/new-order",
			"meta": map[string]any{"termsOfService": agreement, "externalAccountRequired": true}})
		return true
	}
	if err := client.Register(ctx, agreement); !errors.Is(err, ErrAnswer) || bound.account {
		t.Errorf("an authority that wants more: %v", err)
	}
	// No address of the person's goes with it.
	a.say["/account"] = func(http.ResponseWriter, *http.Request) bool {
		if a.account && a.payloads["first"] == "" {
			return false
		}
		if a.payloads["first"] == "" {
			a.payloads["first"] = a.payloads["/account"]
		}
		return false
	}
	if err := c.Register(ctx, agreement); err != nil {
		t.Fatal(err)
	}
	if got := a.payloads["first"]; got != `{"termsOfServiceAgreed":true}` {
		t.Errorf("sent to open an account: %s", got)
	}
}

func TestAKeyKeepsTheAccountItHas(t *testing.T) {
	ctx := context.Background()
	a, c := startAuthority(t)
	a.account = true
	if err := c.Register(ctx, agreement); err != nil {
		t.Errorf("a key that has an account: %v", err)
	}
	for _, state := range []string{"deactivated", "revoked", ""} {
		a, c := startAuthority(t)
		a.account, a.accountIs = true, state
		if _, err := c.Account(ctx); !errors.Is(err, ErrAccount) {
			t.Errorf("an account that is %q: %v", state, err)
		}
		if err := c.Register(ctx, agreement); !errors.Is(err, ErrAccount) {
			t.Errorf("an account that is %q was registered: %v", state, err)
		}
	}
}

func TestTheAccountsKeyIsChanged(t *testing.T) {
	ctx := context.Background()
	a, c := startAuthority(t)
	a.account = true
	next := newKey(t)
	if err := c.ChangeKey(ctx, next); err != nil || c.acme.Key != next {
		t.Errorf("ChangeKey: %v", err)
	}
	var inner struct{ Payload string }
	_ = json.Unmarshal([]byte(a.payloads["/key-change"]), &inner)
	b, _ := base64.RawURLEncoding.DecodeString(inner.Payload)
	if !strings.Contains(string(b), `"account":"`+a.srv.URL+`/account/1"`) {
		t.Errorf("the change was for %s", b)
	}
	a, c = startAuthority(t)
	if err := c.ChangeKey(ctx, next); !errors.Is(err, ErrAccount) || count(a.seen, "/key-change") != 0 {
		t.Errorf("a key without an account: %v", err)
	}
}

// The reason is always that somebody else may have the key. One that was revoked before
// is what was asked for.
func TestACertificateIsRevoked(t *testing.T) {
	ctx := context.Background()
	a, c := startAuthority(t)
	a.account = true
	der := issue(t, leaf(testNames), a.ca.middle, newKey(t).Public(), a.ca.middleKey).Raw
	if err := c.Revoke(ctx, der); err != nil {
		t.Fatal(err)
	}
	if want := `{"certificate":"` + base64.RawURLEncoding.EncodeToString(der) + `","reason":1}`; a.payloads["/revoke"] != want {
		t.Errorf("it was asked for %s", a.payloads["/revoke"])
	}
	a.say["/revoke"] = problem(400, "alreadyRevoked", nil)
	if err := c.Revoke(ctx, der); err != nil {
		t.Errorf("revoked before: %v", err)
	}
	for _, refused := range []struct {
		say  func(http.ResponseWriter, *http.Request) bool
		want error
	}{
		{problem(403, "unauthorized", nil), ErrAnswer}, {problem(400, "malformed", nil), ErrAnswer},
		{problem(500, "serverInternal", nil), ErrDown}, {problem(429, "rateLimited", nil), ErrLimit},
	} {
		a.say["/revoke"] = refused.say
		if err := c.Revoke(ctx, der); !errors.Is(err, refused.want) || strings.Contains(err.Error(), words) {
			t.Errorf("refused: %v, not %v", err, refused.want)
		}
	}
	asked := len(a.seen)
	for _, bad := range [][]byte{nil, []byte("no certificate"), der[:len(der)-1]} {
		if err := c.Revoke(ctx, bad); !errors.Is(err, ErrInput) || len(a.seen) != asked {
			t.Errorf("no certificate, and it was asked for: %v", err)
		}
	}
	a, c = startAuthority(t)
	if err := c.Revoke(ctx, der); !errors.Is(err, ErrAccount) || count(a.seen, "/revoke") != 0 {
		t.Errorf("a key without an account: %v", err)
	}
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("another host was asked") }))
	defer other.Close()
	a, c = startAuthority(t)
	a.account, a.field, a.elsewhere = true, "revokeCert", other.URL+"/x"
	if err := c.Revoke(ctx, der); !errors.Is(err, ErrAnswer) {
		t.Errorf("an address elsewhere: %v", err)
	}
}

func TestAnOrderIsForTheNamesAskedFor(t *testing.T) {
	ctx := context.Background()
	for what, names := range map[string][]string{
		"none": nil, "not sorted": {"b.example.com", "a.example.com"}, "an address": {"192.0.2.7"}, "twice": {"a.example.com", "a.example.com"},
	} {
		a, c := startAuthority(t)
		a.account = true
		if _, err := c.Place(ctx, names); !errors.Is(err, ErrInput) || len(a.seen) != 0 {
			t.Errorf("%s: %v after %q", what, err, a.seen)
		}
	}
	a, c := startAuthority(t)
	a.account, a.names = true, []string{"*.example.com", "x.example.com"}
	if at, err := c.Place(ctx, testNames); !errors.Is(err, ErrAnswer) || at != "" {
		t.Errorf("an order placed for other names: %q, %v", at, err)
	}
	a, c = startAuthority(t)
	a.account, a.status = true, "processing" // the certificate is being made
	if order, err := c.Look(ctx, a.srv.URL+"/order", testNames); err != nil || order.State != Ready {
		t.Errorf("an order being finished: %+v, %v", order, err)
	}
	for what, change := range map[string]func(a *authority){
		"other names":        func(a *authority) { a.names = []string{"*.example.com", "x.example.com"} },
		"one more":           func(a *authority) { a.names = append(slices.Clone(testNames), "x.example.com") },
		"no time it ends":    func(a *authority) { a.say["/order"] = changed(a, "expires", nil) },
		"a state of its own": func(a *authority) { a.status = "sleeping" },
		"one proof for two":  func(a *authority) { a.say["/order"] = changed(a, "authorizations", []string{a.srv.URL + "/authz/0"}) },
		"one proof twice": func(a *authority) {
			a.say["/order"] = changed(a, "authorizations", []string{a.srv.URL + "/authz/0", a.srv.URL + "/authz/0"})
		},
		"a proof for another": func(a *authority) { a.say["/authz/0"] = authz(a, "dns", "other.example.com", "dns-01", aToken) },
		"an address's proof":  func(a *authority) { a.say["/authz/1"] = authz(a, "ip", "shop.example.net", "dns-01", aToken) },
		"no way over the DNS": func(a *authority) { a.say["/authz/1"] = authz(a, "dns", "shop.example.net", "http-01", aToken) },
		"a short token":       func(a *authority) { a.say["/authz/1"] = authz(a, "dns", "shop.example.net", "dns-01", "short") },
		"a token with a dot":  func(a *authority) { a.say["/authz/1"] = authz(a, "dns", "shop.example.net", "dns-01", aToken+".x") },
	} {
		a, c := startAuthority(t)
		a.account = true
		change(a)
		if order, err := c.Look(ctx, a.srv.URL+"/order", testNames); !errors.Is(err, ErrAnswer) || order.State != 0 {
			t.Errorf("%s: %+v, %v", what, order, err)
		}
	}
}

func changed(a *authority, field string, value any) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, _ *http.Request) bool {
		o := a.order()
		if o[field] = value; value == nil {
			delete(o, field)
		}
		a.answer(w, 200, o)
		return true
	}
}

func authz(a *authority, kind, name, challenge, token string) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, _ *http.Request) bool {
		a.answer(w, 200, map[string]any{"status": "pending", "identifier": map[string]string{"type": kind, "value": name},
			"challenges": []any{map[string]string{"type": challenge, "url": a.srv.URL + "/challenge/1", "status": "pending", "token": token}}})
		return true
	}
}

func TestOnlyARequestForTheOrdersNamesIsSent(t *testing.T) {
	a, c := startAuthority(t)
	a.account, a.status = true, "ready"
	order, err := c.Look(context.Background(), a.srv.URL+"/order", testNames)
	if err != nil {
		t.Fatal(err)
	}
	key := newKey(t)
	broken := request(t, key, testNames)
	broken[len(broken)-1] ^= 1
	addressed, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: testNames, IPAddresses: []net.IP{{192, 0, 2, 7}}}, key)
	if err != nil {
		t.Fatal(err)
	}
	for what, csr := range map[string][]byte{
		"nothing": nil, "words": []byte("words"), "fewer names": request(t, key, testNames[:1]),
		"more names": request(t, key, append(slices.Clone(testNames), "x.example.com")), "a broken signature": broken, "an address too": addressed,
	} {
		if _, err := c.Finish(context.Background(), order, csr); !errors.Is(err, ErrInput) || count(a.seen, "/finalize") != 0 {
			t.Errorf("%s: %v", what, err)
		}
	}
	order.State = Pending
	if _, err := c.Finish(context.Background(), order, request(t, key, testNames)); !errors.Is(err, ErrInput) {
		t.Errorf("an order whose proofs are not found: %v", err)
	}
}

func TestACertificateForSomebodyElseIsNotReturned(t *testing.T) {
	a, c := startAuthority(t)
	a.account = true
	other := issue(t, leaf(testNames), a.ca.middle, newKey(t).Public(), a.ca.middleKey)
	a.say["/certificate"] = func(w http.ResponseWriter, _ *http.Request) bool {
		_, _ = w.Write(append(pemOf(other.Raw), pemOf(a.ca.middle.Raw)...))
		return true
	}
	if err := a.take(c, "finish"); !errors.Is(err, ErrCertificate) {
		t.Errorf("another key's certificate: %v", err)
	}
}

func TestAnswersAreBoundedAndReadable(t *testing.T) {
	for what, say := range map[string]func(http.ResponseWriter, *http.Request) bool{
		"too long": func(w http.ResponseWriter, _ *http.Request) bool {
			_, _ = w.Write([]byte(`{"newOrder":"https://x/`))
			_, _ = w.Write(bytes.Repeat([]byte("a"), maxAnswer))
			_, _ = w.Write([]byte(`"}`))
			return true
		},
		"not JSON": func(w http.ResponseWriter, _ *http.Request) bool { _, _ = w.Write([]byte("<html>")); return true },
		"empty":    func(w http.ResponseWriter, _ *http.Request) bool { _, _ = w.Write([]byte("{}")); return true },
	} {
		a, c := startAuthority(t)
		a.say["/directory"] = say
		if _, err := c.Terms(context.Background()); !errors.Is(err, ErrAnswer) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestAStepThatIsStoppedStops(t *testing.T) {
	a, c := startAuthority(t)
	a.account = true
	ctx, stop := context.WithCancel(context.Background())
	a.say["/new-order"] = func(_ http.ResponseWriter, r *http.Request) bool {
		stop()
		<-r.Context().Done() // an answer could be there before the step has stopped
		return true
	}
	if _, err := c.Place(ctx, testNames); !errors.Is(err, context.Canceled) {
		t.Errorf("a stopped step: %v", err)
	}
	a.srv.Close()
	if _, err := c.Place(context.Background(), testNames); !errors.Is(err, ErrDown) {
		t.Errorf("no authority there: %v", err)
	}
	// A server whose certificate nobody vouches for is not Let's Encrypt.
	a, _ = startAuthority(t)
	c, err := NewAt(a.srv.URL+"/directory", newKey(t), &http.Client{Transport: &http.Transport{}}, a.ca.roots)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Terms(context.Background()); !errors.Is(err, ErrDown) || len(a.seen) != 0 {
		t.Errorf("a server nobody vouches for: %v", err)
	}
}

func TestWhenToRenewIsAskedOfTheAuthority(t *testing.T) {
	ctx := context.Background()
	a, c := startAuthority(t)
	tmpl := leaf(testNames)
	tmpl.AuthorityKeyId = []byte{1, 2, 3, 4}
	der := issue(t, tmpl, a.ca.middle, newKey(t).Public(), a.ca.middleKey).Raw
	start := time.Now().UTC().Truncate(time.Second).Add(24 * time.Hour)
	body := fmt.Sprintf(`{"suggestedWindow":{"start":%q,"end":%q}}`, start.Format(time.RFC3339), start.Add(48*time.Hour).Format(time.RFC3339))
	asked := ""
	answer := func(status int, body string) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.say = map[string]func(http.ResponseWriter, *http.Request) bool{}
		for _, id := range []string{asked} {
			a.say[id] = func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodGet {
					t.Errorf("the question was sent as %s", r.Method)
				}
				w.Header().Set("Retry-After", "21600")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(body))
				return true
			}
		}
	}
	middleID := base64.RawURLEncoding.EncodeToString(a.ca.middle.SubjectKeyId)
	asked = "/renewal/" + middleID + "." + base64.RawURLEncoding.EncodeToString([]byte{77})
	answer(200, body)
	info, err := c.RenewalInfo(ctx, der)
	if err != nil || !info.Window.Start.Equal(start) || !info.Window.End.Equal(start.Add(48*time.Hour)) {
		t.Fatalf("RenewalInfo = %+v, %v", info, err)
	}
	for what, x := range map[string]struct {
		status int
		body   string
		want   error
	}{
		"no such certificate": {404, body, ErrAnswer}, "words": {200, words, ErrAnswer}, "a very long answer": {200, body + strings.Repeat(" ", 9000), ErrAnswer},
		"a limit": {429, "", ErrLimit}, "its failure": {502, "", ErrDown},
	} {
		answer(x.status, x.body)
		if info, err := c.RenewalInfo(ctx, der); !errors.Is(err, x.want) || !info.CheckedAt.IsZero() {
			t.Errorf("%s: %+v, %v", what, info, err)
		}
	}
	answer(200, body)
	a.say["/directory"] = func(w http.ResponseWriter, _ *http.Request) bool {
		_, _ = fmt.Fprintf(w, `{"renewalInfo":%q}%s`, a.srv.URL+"/renewal", strings.Repeat(" ", maxDirectory))
		return true
	}
	if _, err := c.RenewalInfo(ctx, der); !errors.Is(err, ErrAnswer) {
		t.Errorf("a very long directory: %v", err)
	}
	delete(a.say, "/directory")
	if _, err := c.RenewalInfo(ctx, []byte("words")); !errors.Is(err, ErrInput) {
		t.Errorf("no certificate: %v", err)
	}
	for _, elsewhere := range []string{"https://desec.io/x", "", a.srv.URL + "/renewal?x="} {
		a.field, a.elsewhere = "renewalInfo", elsewhere
		if _, err := c.RenewalInfo(ctx, der); !errors.Is(err, ErrAnswer) {
			t.Errorf("the question went to %q: %v", elsewhere, err)
		}
	}
}

func TestTheClientOfTheRealAuthority(t *testing.T) {
	if Directory != "https://acme-v02.api.letsencrypt.org/directory" {
		t.Errorf("the authority is at %s", Directory)
	}
	c, err := New(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if c.acme.DirectoryURL != Directory || c.host != "acme-v02.api.letsencrypt.org" || c.acme.HTTPClient != c.http || c.http.CheckRedirect == nil {
		t.Errorf("the client speaks to %s at %s", c.acme.DirectoryURL, c.host)
	}
	one, ok := c.http.Transport.(*oneHost)
	if !ok {
		t.Fatal("requests are not held to one host")
	}
	transport, ok := one.base.(*http.Transport)
	if !ok || transport.Proxy != nil || transport.TLSClientConfig.InsecureSkipVerify || transport.TLSClientConfig.RootCAs != nil || transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Error("the real client goes through a proxy, or believes somebody else")
	}
	for n, want := range []time.Duration{0, time.Second, 2 * time.Second, 0, 0} {
		if n > 0 && again(n, nil, &http.Response{StatusCode: 500}) != want {
			t.Errorf("try %d waits %v", n, again(n, nil, &http.Response{StatusCode: 500}))
		}
	}
	if again(1, nil, &http.Response{StatusCode: 429}) != 0 {
		t.Error("a limit is asked again at once")
	}
	for what, directory := range map[string]string{
		"no HTTPS": "http://a.example/directory", "a name and password": "https://a:b@a.example/directory", "a question": "https://a.example/?a", "no host": "https:///a", "words": "a",
	} {
		if _, err := NewAt(directory, newKey(t), &http.Client{Transport: http.DefaultTransport}, x509.SystemCertPool); !errors.Is(err, ErrInput) {
			t.Errorf("%s: %v", what, err)
		}
	}
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for what, key := range map[string]*ecdsa.PrivateKey{"no key": nil, "a key of another kind": other} {
		if _, err := New(key); !errors.Is(err, ErrInput) {
			t.Errorf("%s: %v", what, err)
		}
		if err := c.ChangeKey(context.Background(), key); !errors.Is(err, ErrInput) {
			t.Errorf("%s in place of the account's: %v", what, err)
		}
	}
}

// The image carries the public roots every certificate has to lead to, and the
// lab's volume test runs this inside it: once as it is, and once with the roots
// hidden, where it has to fail with these words.
func TestThePublicRootsOfTheContainerAreFound(t *testing.T) {
	if os.Getenv("ROOTWELL_CA_TRUST_DRILL") != "1" {
		t.Skip("only inside the image")
	}
	if runtime.GOOS != "linux" {
		t.Fatal("the image runs on Linux")
	}
	c, err := New(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	roots, err := c.roots()
	if err != nil || roots.Equal(x509.NewCertPool()) {
		t.Fatal("the serving image has no public roots")
	}
	ca := newCA(t)
	key := newKey(t)
	der := issue(t, leaf(testNames), ca.middle, key.Public(), ca.middleKey)
	if err := certificate([][]byte{der.Raw, ca.middle.Raw}, der.RawSubjectPublicKeyInfo, testNames, roots, time.Now()); !errors.Is(err, ErrCertificate) {
		t.Fatal("the image believes an authority nobody knows")
	}
}
