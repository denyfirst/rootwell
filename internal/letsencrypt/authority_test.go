package letsencrypt

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/certinspect"
)

const (
	agreement = "https://ca.example/agreement-1.pdf"
	words     = "words that the authority wrote"
	aToken    = "DGyRejmCefe7v4NfDGDKfADGyRejmCefe7v4NfDGDKf"
)

var testNames = []string{"*.example.com", "shop.example.net"}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// testCA signs certificates: a root, and one certificate between it and the rest.
type testCA struct {
	root, middle       *x509.Certificate
	rootKey, middleKey *ecdsa.PrivateKey
}

func newCA(t testing.TB) *testCA {
	t.Helper()
	ca := &testCA{rootKey: newKey(t), middleKey: newKey(t)}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test root"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * time.Hour), KeyUsage: x509.KeyUsageCertSign,
	}
	ca.root = issue(t, tmpl, tmpl, ca.rootKey.Public(), ca.rootKey)
	between := *tmpl
	between.SerialNumber, between.Subject = big.NewInt(2), pkix.Name{CommonName: "Test middle"}
	ca.middle = issue(t, &between, ca.root, ca.middleKey.Public(), ca.rootKey)
	return ca
}

func issue(t testing.TB, tmpl, parent *x509.Certificate, public crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := certinspect.ParseDER(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// leaf is what the authority signs for names.
func leaf(names []string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(77), DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
}

func (ca *testCA) roots() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	pool.AddCert(ca.root)
	return pool, nil
}

func request(t testing.TB, key crypto.Signer, names []string) []byte {
	t.Helper()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, key)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

// authority is a stand-in for Let's Encrypt with one account and one order. It
// checks no signature: Pebble does, in the lab.
type authority struct {
	t   testing.TB
	srv *httptest.Server
	ca  *testCA

	mu sync.Mutex
	// say answers the first request to a path in place of the authority, returning
	// true.
	say       map[string]func(w http.ResponseWriter, r *http.Request) bool
	seen      []string // the paths asked for, in order
	payloads  map[string]string
	account   bool
	status    string // the order's
	proofs    []string
	accountIs string
	names     []string
	chain     []byte
	terms     string
	elsewhere string // takes the place of the authority's own address in one field
	field     string // which: "newOrder", "order", "authz", "challenge", ...
}

func startAuthority(t testing.TB) (*authority, *Client) {
	t.Helper()
	a := &authority{t: t, ca: newCA(t), say: map[string]func(http.ResponseWriter, *http.Request) bool{}, payloads: map[string]string{},
		status: "pending", proofs: []string{"pending", "pending"}, accountIs: "valid", names: testNames, terms: agreement}
	a.srv = httptest.NewTLSServer(http.HandlerFunc(a.serve))
	t.Cleanup(a.srv.Close)
	c, err := NewAt(a.srv.URL+"/directory", newKey(t), a.srv.Client(), a.ca.roots)
	if err != nil {
		t.Fatal(err)
	}
	c.acme.RetryBackoff = func(n int, _ *http.Request, res *http.Response) time.Duration {
		if again(n, nil, res) == 0 {
			return 0
		}
		return time.Millisecond
	}
	return a, c
}

// at is one address of the authority, or the other one a test put in field.
func (a *authority) at(field, path string) string {
	if field != "" && a.field == field {
		return a.elsewhere
	}
	return a.srv.URL + path
}

func (a *authority) order() map[string]any {
	ids := []any{}
	for _, n := range a.names {
		ids = append(ids, map[string]string{"type": "dns", "value": n})
	}
	return map[string]any{
		"status": a.status, "expires": time.Now().Add(time.Hour).Format(time.RFC3339), "identifiers": ids,
		"authorizations": []string{a.at("authz", "/authz/0"), a.at("", "/authz/1")},
		"finalize":       a.at("finalize", "/finalize"), "certificate": a.at("certificate", "/certificate"),
	}
}

func (a *authority) answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// problem is an answer that refuses.
func problem(status int, kind string, more map[string]any, header ...string) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Content-Type", "application/problem+json")
		for i := 0; i+1 < len(header); i += 2 {
			w.Header().Set(header[i], header[i+1])
		}
		doc := map[string]any{"type": "urn:ietf:params:acme:error:" + kind, "detail": words}
		for k, v := range more {
			doc[k] = v
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(doc)
		return true
	}
}

func (a *authority) serve(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seen = append(a.seen, r.URL.Path)
	w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce%d", len(a.seen)))
	var payload []byte
	if r.Method == http.MethodPost {
		var jws struct{ Payload string }
		body, _ := io.ReadAll(r.Body)
		if json.Unmarshal(body, &jws) != nil {
			a.t.Errorf("%s: the request is not signed: %s", r.URL.Path, body)
		}
		payload, _ = base64.RawURLEncoding.DecodeString(jws.Payload)
		a.payloads[r.URL.Path] = string(payload)
	}
	if say := a.say[r.URL.Path]; say != nil && say(w, r) {
		return
	}
	switch path := r.URL.Path; path {
	case "/directory":
		a.answer(w, 200, map[string]any{
			"newNonce": a.at("", "/nonce"), "newAccount": a.at("newAccount", "/account"), "newOrder": a.at("newOrder", "/new-order"),
			"keyChange": a.at("", "/key-change"), "revokeCert": a.at("revokeCert", "/revoke"), "renewalInfo": a.at("renewalInfo", "/renewal"),
			"meta": map[string]any{"termsOfService": a.terms},
		})
	case "/nonce":
	case "/account":
		var asked struct {
			Only   bool `json:"onlyReturnExisting"`
			Agreed bool `json:"termsOfServiceAgreed"`
		}
		_ = json.Unmarshal(payload, &asked)
		if !a.account && (asked.Only || !asked.Agreed) {
			problem(400, "accountDoesNotExist", nil)(w, r)
			return
		}
		status := 200
		if !a.account {
			a.account, status = true, 201
		}
		w.Header().Set("Location", a.at("account", "/account/1"))
		a.answer(w, status, map[string]any{"status": a.accountIs})
	case "/new-order":
		w.Header().Set("Location", a.at("order", "/order"))
		a.answer(w, 201, a.order())
	case "/order":
		a.answer(w, 200, a.order())
	case "/authz/0", "/authz/1":
		i := int(path[7] - '0')
		name, wildcard := strings.CutPrefix(a.names[i], "*.")
		a.answer(w, 200, map[string]any{
			"status": a.proofs[i], "identifier": map[string]string{"type": "dns", "value": name}, "wildcard": wildcard,
			"challenges": []any{
				map[string]string{"type": "http-01", "url": a.at("", "/challenge/9"), "status": "pending", "token": aToken},
				map[string]string{"type": "dns-01", "url": a.at("challenge", "/challenge/"+path[7:]), "status": a.proofs[i], "token": aToken},
			},
		})
	case "/challenge/0", "/challenge/1":
		a.proofs[path[11]-'0'] = "valid"
		if !slices.Contains(a.proofs, "pending") {
			a.status = "ready"
		}
		a.answer(w, 200, map[string]string{"type": "dns-01", "url": a.srv.URL + path, "status": "processing", "token": aToken})
	case "/finalize":
		var asked struct{ CSR string }
		_ = json.Unmarshal(payload, &asked)
		der, _ := base64.RawURLEncoding.DecodeString(asked.CSR)
		csr, err := certinspect.ParseRequestDER(der)
		if err != nil {
			a.t.Errorf("no request came: %v", err)
			return
		}
		c := issue(a.t, leaf(csr.DNSNames), a.ca.middle, csr.PublicKey, a.ca.middleKey)
		a.chain = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.ca.middle.Raw})...)
		a.status = "valid"
		a.answer(w, 200, a.order())
	case "/certificate":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(a.chain)
	case "/key-change", "/revoke":
		w.WriteHeader(200)
	default:
		a.t.Errorf("%s was asked for", path)
		w.WriteHeader(404)
	}
}

// take takes the order as far as step needs it: "place", "look", "check" or
// "finish", and takes that step.
func (a *authority) take(c *Client, what string) error {
	ctx := context.Background()
	at, err := c.Place(ctx, testNames)
	if err != nil || what == "place" {
		return err
	}
	order, err := c.Look(ctx, at, testNames)
	if err != nil || what == "look" {
		return err
	}
	if err = c.Check(ctx, order); err != nil || what == "check" {
		return err
	}
	if order, err = c.Look(ctx, at, testNames); err != nil {
		return err
	}
	_, err = c.Finish(ctx, order, request(a.t, newKey(a.t), testNames))
	return err
}
