//go:build linux

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/certificatepair"
	"github.com/denyfirst/rootwell/internal/servingstore"
	"github.com/denyfirst/rootwell/internal/vault"
)

const ownName = "rootwell.example.com"

// ownFacts is what the Installation page learns about the certificate.
type ownFacts struct {
	Own     *ownOutput  `json:"own"`
	Choices []ownChoice `json:"own_choices"`
}

// ownLab is a signed-in Rootwell behind TLS, and an authority browsers trust.
type ownLab struct {
	*testEnv
	cookie     *http.Cookie
	address    string
	trusted    *x509.CertPool
	inter      *x509.Certificate
	interKey   *ecdsa.PrivateKey
	root       []byte
	generation uint64
	serial     int64
}

type ownIssued struct {
	bundle, key []byte
	fingerprint string
	leaf        *x509.Certificate
}

func newOwnLab(t *testing.T) *ownLab {
	t.Helper()
	_, cookie, e := readyGate(t)
	l := &ownLab{testEnv: e, cookie: cookie, trusted: x509.NewCertPool(), generation: 1, serial: 10}
	from, until := e.clock.now().Add(-time.Hour), e.clock.now().Add(1000*24*time.Hour)
	rootKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic Root"}, NotBefore: from, NotAfter: until,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	l.root = must(x509.CreateCertificate(rand.Reader, template, template, &rootKey.PublicKey, rootKey))
	root := must(x509.ParseCertificate(l.root))
	l.trusted.AddCert(root)
	l.interKey = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	l.inter = must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2),
		Subject: pkix.Name{CommonName: "Synthetic Issuing CA"}, NotBefore: from, NotAfter: until, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}, root, &l.interKey.PublicKey, rootKey))))
	l.listen(t)
	return l
}

// listen serves the gate the way serve does.
func (l *ownLab) listen(t *testing.T) {
	t.Helper()
	var current atomic.Pointer[tls.Certificate]
	current.Store(l.serving.Certificate)
	listener := must(net.Listen("tcp", "127.0.0.1:0"))
	server := newServer(l.g, &current, io.Discard, time.Now)
	go func() { _ = server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() { _ = server.Close() })
	l.address = listener.Addr().String()
}

// issue makes a certificate for names that lasts so many days, as an
// authority would, root included in its file.
func (l *ownLab) issue(t *testing.T, key crypto.Signer, days int, names ...string) ownIssued {
	t.Helper()
	l.serial++
	der := must(x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(l.serial), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: l.clock.now().Add(-time.Hour), NotAfter: l.clock.now().Add(time.Duration(days) * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, l.inter, key.Public(), l.interKey))
	out := ownIssued{leaf: must(x509.ParseCertificate(der))}
	for _, der := range [][]byte{der, l.inter.Raw, l.root} {
		out.bundle = append(out.bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	out.key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(key))})
	record, canonical, err := certificatepair.PrepareBundle(out.bundle, out.key, nil, "", "", "")
	clear(canonical)
	if err != nil {
		t.Fatal(err)
	}
	out.fingerprint = record.Fingerprint
	return out
}

func (l *ownLab) issueEC(t *testing.T, days int, names ...string) ownIssued {
	t.Helper()
	return l.issue(t, must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), days, names...)
}

// save keeps a certificate the way the Certificates page does.
func (l *ownLab) save(t *testing.T, c ownIssued, key []byte, replaces string) {
	t.Helper()
	body := map[string]any{"certificate": c.bundle, "expected_generation": l.generation, "fingerprint": c.fingerprint}
	if key != nil {
		body["private_key"] = key
	}
	if replaces != "" {
		body["replaces"] = replaces
	}
	if w := post(t, l.testEnv, l.cookie, "/api/certificates/save", body); w.code != http.StatusCreated {
		t.Fatalf("save: %d %s", w.code, w.body)
	}
	l.generation++
}

func (l *ownLab) fresh(t *testing.T) {
	t.Helper()
	w := call(l.g, "POST", "/api/fresh", `{"code":"`+l.code(t)+`"}`, l.cookie)
	if w.Code != http.StatusNoContent {
		t.Fatalf("a fresh code: %d %s", w.Code, w.Body)
	}
	l.cookie = sessionCookie(t, w)
}

func (l *ownLab) choose(name, fingerprint string) *httptest.ResponseRecorder {
	return call(l.g, "POST", "/api/installation/certificate", `{"name":"`+name+`","fingerprint":"`+fingerprint+`"}`, l.cookie)
}

func (l *ownLab) mustChoose(t *testing.T, name, fingerprint string) {
	t.Helper()
	l.fresh(t)
	if w := l.choose(name, fingerprint); w.Code != http.StatusOK || bytes.Contains(w.Body.Bytes(), []byte("PRIVATE KEY")) {
		t.Fatalf("choosing: %d %s", w.Code, w.Body)
	}
}

func (l *ownLab) facts(t *testing.T) ownFacts {
	t.Helper()
	w := call(l.g, "GET", "/api/installation", "", l.cookie)
	var out ownFacts
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("facts: %d %s", w.Code, w.Body)
	}
	return out
}

// shown is the certificate a client that asks for name gets, "" for one that
// names nobody, as a client that connects by address does.
func (l *ownLab) shown(t *testing.T, name string) []*x509.Certificate {
	t.Helper()
	conn, err := tls.Dial("tcp", l.address, &tls.Config{ServerName: name, InsecureSkipVerify: true}) // #nosec G402 -- reads which certificate is served.
	if err != nil {
		t.Fatalf("%q: %v", name, err)
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates
}

// shows checks that name, and only name, gets c; nil is Rootwell's own.
func (l *ownLab) shows(t *testing.T, name string, c *x509.Certificate) {
	t.Helper()
	if c == nil {
		c = l.serving.Certificate.Leaf
	}
	if got := l.shown(t, name); !got[0].Equal(c) {
		t.Fatalf("%s gets %s of %s, not %s of %s", name, got[0].Subject.CommonName, got[0].Issuer.CommonName, c.Subject.CommonName, c.Issuer.CommonName)
	}
	for _, other := range []string{"localhost", "rootwell.lan", "", "other.example.com", "a." + name} {
		if got := l.shown(t, other); !got[0].Equal(l.serving.Certificate.Leaf) {
			t.Fatalf("%q gets the certificate of %s", other, got[0].Issuer.CommonName)
		}
	}
}

func (l *ownLab) opens(host string) bool {
	w := httptest.NewRecorder()
	l.g.ServeHTTP(w, httptest.NewRequest("GET", "https://"+host+"/login", nil))
	return w.Code == http.StatusOK
}

func TestLinuxACertificateOfTheOperatorsIsShownAtItsNameAlone(t *testing.T) {
	l := newOwnLab(t)
	c := l.issueEC(t, 90, ownName, "*.lab.example")
	if f := l.facts(t); f.Own != nil || f.Choices == nil || len(f.Choices) != 0 {
		t.Fatalf("a new installation: %+v", f)
	}
	l.save(t, c, c.key, "")
	f := l.facts(t)
	if f.Own != nil || len(f.Choices) != 1 || f.Choices[0].Fingerprint != c.fingerprint || strings.Join(f.Choices[0].Names, " ") != ownName+" *.lab.example" ||
		f.Choices[0].Issuer != "Synthetic Issuing CA" || f.Choices[0].NotAfter != c.leaf.NotAfter.UTC().Format(time.RFC3339) {
		t.Fatalf("the choices: %+v", f)
	}
	l.shows(t, ownName, nil)
	if l.opens(ownName + ":4180") {
		t.Fatal("Rootwell answers to a name nobody chose")
	}

	// It needs a fresh code: Rootwell answers to one more name from then on.
	l.clock.add(freshLife)
	if w := l.choose(ownName, c.fingerprint); w.Code != http.StatusPreconditionRequired || l.g.own.Load() != nil {
		t.Fatalf("without a fresh code: %d %s", w.Code, w.Body)
	}
	l.mustChoose(t, "Rootwell.Example.com", c.fingerprint)
	if f := l.facts(t); f.Own == nil || *f.Own != (ownOutput{Name: ownName, State: "used", Fingerprint: c.fingerprint, Issuer: "Synthetic Issuing CA", NotAfter: c.leaf.NotAfter.UTC().Format(time.RFC3339)}) {
		t.Fatalf("after choosing: %+v", f.Own)
	}
	l.shows(t, ownName, c.leaf)
	l.shows(t, "ROOTWELL.example.com", c.leaf)
	// A browser that trusts the authority opens it: the issuers come along, and
	// the root does not.
	conn, err := tls.Dial("tcp", l.address, &tls.Config{ServerName: ownName, RootCAs: l.trusted, Time: l.clock.now})
	if err != nil {
		t.Fatalf("a browser: %v", err)
	}
	if got := conn.ConnectionState(); len(got.PeerCertificates) != 2 || !got.PeerCertificates[1].Equal(l.inter) || got.Version != tls.VersionTLS13 {
		t.Fatalf("%d certificates came, over %x", len(got.PeerCertificates), got.Version)
	}
	_ = conn.Close()

	// Rootwell answers there, on its port alone, and signs a person in.
	for host, want := range map[string]bool{ownName + ":4180": true, ownName: false, ownName + ":443": false, "a." + ownName + ":4180": false,
		"keys.lab.example:4180": false, localHost: true, "rootwell.lan:4180": true} {
		if l.opens(host) != want {
			t.Errorf("%s: %v", host, !want)
		}
	}
	at := func(method, route, body, origin string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://"+ownName+":4180"+route, strings.NewReader(body))
		r.Header.Set(pageKeyHeader, testPageKey)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Rootwell-Request", "1")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		l.g.ServeHTTP(w, r)
		return w
	}
	password := `{"name":"` + testName + `","password":"` + testPassword + `"}`
	if w := at("POST", "/api/session", password, "https://"+localHost, nil); w.Code != http.StatusForbidden {
		t.Fatalf("from another origin: %d", w.Code)
	}
	w := at("POST", "/api/session", password, "https://"+ownName+":4180", nil)
	if w.Code != http.StatusNoContent || w.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("signing in there: %d %s", w.Code, w.Body)
	}
	there := sessionCookie(t, w)
	if w := at("POST", "/api/session/code", `{"code":"`+l.code(t)+`"}`, "https://"+ownName+":4180", there); w.Code != http.StatusNoContent {
		t.Fatalf("the code there: %d %s", w.Code, w.Body)
	} else {
		there = sessionCookie(t, w)
	}

	// Alerts lead there.
	if got := l.g.linkHost(); got != ownName+":4180" {
		t.Errorf("alerts lead to %s", got)
	}

	// Nobody saws off the branch they sit on: from that name it is neither
	// removed nor moved. The certificate alone may change.
	for route, body := range map[string]string{"/api/installation/certificate/remove": `{}`,
		"/api/installation/certificate": `{"name":"keys.lab.example","fingerprint":"` + c.fingerprint + `"}`} {
		if w := at("POST", route, body, "https://"+ownName+":4180", there); w.Code != http.StatusConflict || w.Header().Get("X-Rootwell-Refusal") != "own-here" {
			t.Fatalf("%s from the name itself: %d %s", route, w.Code, w.Body)
		}
	}
	l.shows(t, ownName, c.leaf)
	if w := at("POST", "/api/installation/certificate", `{"name":"`+ownName+`","fingerprint":"`+c.fingerprint+`"}`, "https://"+ownName+":4180", there); w.Code != http.StatusOK {
		t.Fatalf("the same name again: %d %s", w.Code, w.Body)
	}

	// It is there after a restart, before the first request.
	l.reopen(t)
	var said bytes.Buffer
	l.g.renewOwn(&said)
	l.listen(t)
	l.shows(t, ownName, c.leaf)
	if !strings.Contains(said.String(), ownName) || strings.Contains(said.String(), "PRIVATE") {
		t.Fatalf("the start said %q", said.String())
	}
	said.Reset()
	if l.g.renewOwn(&said); said.Len() != 0 {
		t.Fatalf("nothing changed, and it said %q", said.String())
	}

	// Going back, from another name, takes effect at once; the certificate stays.
	l.cookie = l.signIn(t)
	l.clock.add(freshLife)
	remove := func() *httptest.ResponseRecorder {
		return call(l.g, "POST", "/api/installation/certificate/remove", `{}`, l.cookie)
	}
	if w := remove(); w.Code != http.StatusPreconditionRequired || l.g.own.Load() == nil {
		t.Fatalf("removing without a fresh code: %d", w.Code)
	}
	l.fresh(t)
	if w := remove(); w.Code != http.StatusOK {
		t.Fatalf("removing: %d %s", w.Code, w.Body)
	}
	l.shows(t, ownName, nil)
	if f := l.facts(t); f.Own != nil || len(f.Choices) != 1 || l.opens(ownName+":4180") || l.g.linkHost() != "rootwell.lan:4180" {
		t.Fatalf("after removing: %+v, links to %s", f, l.g.linkHost())
	}
	if _, kept, err := servingstore.LoadOwn(l.v); err != nil || kept {
		t.Fatalf("the choice is kept: %v %v", kept, err)
	}
	if w := remove(); w.Code != http.StatusOK {
		t.Fatalf("removing twice: %d", w.Code)
	}
}

func TestLinuxACertificateThatDoesNotFitIsNotChosen(t *testing.T) {
	l := newOwnLab(t)
	good := l.issueEC(t, 90, ownName)
	bare := l.issueEC(t, 90, ownName)
	short := l.issueEC(t, 1, ownName)
	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unread := l.issue(t, edwards, 90, ownName)
	local := l.issueEC(t, 90, "localhost", "server1")
	l.save(t, good, good.key, "")
	l.save(t, bare, nil, "")
	l.save(t, short, short.key, "")
	l.save(t, unread, unread.key, "")
	l.save(t, local, local.key, "")
	l.clock.add(25 * time.Hour)
	l.cookie = l.signIn(t)
	if f := l.facts(t); len(f.Choices) != 1 || f.Choices[0].Fingerprint != good.fingerprint {
		t.Fatalf("the choices: %+v", f.Choices)
	}
	for what, c := range map[string]struct {
		body, refusal string
		code          int
	}{
		"an address":               {`{"name":"192.0.2.10","fingerprint":"` + good.fingerprint + `"}`, "own-name", 400},
		"localhost":                {`{"name":"localhost","fingerprint":"` + good.fingerprint + `"}`, "own-name", 400},
		"a wildcard":               {`{"name":"*.example.com","fingerprint":"` + good.fingerprint + `"}`, "own-name", 400},
		"no name":                  {`{"name":"","fingerprint":"` + good.fingerprint + `"}`, "own-name", 400},
		"a name it is not for":     {`{"name":"other.example.com","fingerprint":"` + good.fingerprint + `"}`, "own-not-covered", 409},
		"one without its key":      {`{"name":"` + ownName + `","fingerprint":"` + bare.fingerprint + `"}`, "own-not-usable", 409},
		"one that has ended":       {`{"name":"` + ownName + `","fingerprint":"` + short.fingerprint + `"}`, "own-not-usable", 409},
		"one browsers do not read": {`{"name":"` + ownName + `","fingerprint":"` + unread.fingerprint + `"}`, "own-not-usable", 409},
		"one not kept here":        {`{"name":"` + ownName + `","fingerprint":"` + strings.Repeat("00:", 31) + `00"}`, "", 404},
		"no certificate":           {`{"name":"` + ownName + `"}`, "", 404},
		"a key in the body":        {`{"name":"` + ownName + `","fingerprint":"` + good.fingerprint + `","key":"x"}`, "", 400},
		"two answers":              {`{"name":"` + ownName + `","fingerprint":"` + good.fingerprint + `"}{}`, "", 400},
		"no JSON":                  {`name`, "", 400},
	} {
		w := call(l.g, "POST", "/api/installation/certificate", c.body, l.cookie)
		if w.Code != c.code || w.Header().Get("X-Rootwell-Refusal") != c.refusal || l.g.own.Load() != nil {
			t.Errorf("%s: %d %q %s", what, w.Code, w.Header().Get("X-Rootwell-Refusal"), w.Body)
		}
		if _, kept, err := servingstore.LoadOwn(l.v); err != nil || kept {
			t.Errorf("%s was kept: %v", what, err)
		}
	}
	body := `{"name":"` + ownName + `","fingerprint":"` + good.fingerprint + `"}`
	for _, route := range []string{"/api/installation/certificate", "/api/installation/certificate/remove"} {
		if w := call(l.g, "POST", route, body, nil); w.Code != http.StatusUnauthorized {
			t.Errorf("%s before sign-in: %d", route, w.Code)
		}
		if w := call(l.g, "GET", route, "", l.cookie); w.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: %d", route, w.Code)
		}
		if w := apiCall(l.g, "POST", route, body, l.cookie, "https://evil.example", true); w.Code != http.StatusForbidden {
			t.Errorf("%s from another site: %d", route, w.Code)
		}
		if w := apiCall(l.g, "POST", route, body, l.cookie, "https://"+localHost, false); w.Code != http.StatusForbidden {
			t.Errorf("%s without the page's header: %d", route, w.Code)
		}
	}
	if l.g.own.Load() != nil {
		t.Fatal("something was chosen")
	}
	l.shows(t, ownName, nil)
}

func TestLinuxANewerCertificateTakesTheShownOnesPlaceByItself(t *testing.T) {
	l := newOwnLab(t)
	first := l.issueEC(t, 30, ownName)
	l.save(t, first, first.key, "")
	l.mustChoose(t, ownName, first.fingerprint)
	kept := func(fingerprint string) {
		t.Helper()
		if own, ok, err := servingstore.LoadOwn(l.v); err != nil || !ok || own != (servingstore.Own{Name: ownName, Fingerprint: fingerprint}) {
			t.Fatalf("the choice kept: %+v %v %v", own, ok, err)
		}
	}
	// One browsers do not read takes its place in the list, not here.
	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unread := l.issue(t, edwards, 60, ownName)
	l.save(t, unread, unread.key, first.fingerprint)
	l.shows(t, ownName, first.leaf)
	kept(first.fingerprint)
	// The next one, still without its key, does not either; with it, at once.
	next := l.issueEC(t, 90, ownName)
	l.save(t, next, nil, unread.fingerprint)
	l.shows(t, ownName, first.leaf)
	if w := post(t, l.testEnv, l.cookie, "/api/certificates/key/save", map[string]any{"fingerprint": next.fingerprint, "expected_generation": l.generation, "private_key": next.key}); w.code != http.StatusOK && w.code != http.StatusCreated {
		t.Fatalf("its key: %d %s", w.code, w.body)
	}
	l.generation++
	l.shows(t, ownName, next.leaf)
	kept(next.fingerprint)
	if f := l.facts(t); f.Own == nil || f.Own.State != "used" || f.Own.Fingerprint != next.fingerprint {
		t.Fatalf("the page says %+v", f.Own)
	}
	last := l.issueEC(t, 120, ownName, "more.example.com")
	l.save(t, last, last.key, next.fingerprint)
	l.shows(t, ownName, last.leaf)
	kept(last.fingerprint)

	// The one in use is not deleted; those before it are, and so is it once
	// Rootwell no longer uses it.
	l.fresh(t)
	remove := func(fingerprint string) *httpResponse {
		return post(t, l.testEnv, l.cookie, "/api/inventory/delete", map[string]any{"fingerprint": fingerprint, "typed_fingerprint": fingerprint, "confirmation": "delete-public-record", "expected_generation": l.generation})
	}
	if w := remove(last.fingerprint); w.code != http.StatusConflict || w.header.Get("X-Rootwell-Refusal") != "rootwell-uses-it" {
		t.Fatalf("deleting the one in use: %d %s", w.code, w.body)
	}
	l.shows(t, ownName, last.leaf)
	if w := remove(first.fingerprint); w.code != http.StatusOK {
		t.Fatalf("deleting an older one: %d %s", w.code, w.body)
	}
	l.generation++
	if w := call(l.g, "POST", "/api/installation/certificate/remove", `{}`, l.cookie); w.Code != http.StatusOK {
		t.Fatalf("going back: %d", w.Code)
	}
	if w := remove(last.fingerprint); w.code != http.StatusOK {
		t.Fatalf("deleting it then: %d %s", w.code, w.body)
	}
}

func TestLinuxAnEndedMissingOrUnreadableChoiceShutsNobodyOut(t *testing.T) {
	l := newOwnLab(t)
	c := l.issueEC(t, 2, ownName)
	l.save(t, c, c.key, "")
	l.mustChoose(t, ownName, c.fingerprint)
	// Ended, it is still what browsers get there, and the page says so. Alerts
	// lead where Rootwell opens.
	l.clock.add(72 * time.Hour)
	l.cookie = l.signIn(t)
	if _, err := l.g.refreshOwn(); err != nil {
		t.Fatal(err)
	}
	l.shows(t, ownName, c.leaf)
	if f := l.facts(t); f.Own == nil || f.Own.State != "ended" || f.Own.Fingerprint != c.fingerprint || len(f.Choices) != 0 {
		t.Fatalf("an ended one: %+v", f)
	}
	if got := l.g.linkHost(); got != "rootwell.lan:4180" {
		t.Errorf("alerts lead to %s", got)
	}
	// Gone from the list, which only a hand on the server could do.
	if _, err := l.g.certificates.Delete(l.generation, c.fingerprint, true); err != nil {
		t.Fatal(err)
	}
	if _, err := l.g.refreshOwn(); err != nil {
		t.Fatal(err)
	}
	l.shows(t, ownName, nil)
	if f := l.facts(t); f.Own == nil || *f.Own != (ownOutput{Name: ownName, State: "gone"}) {
		t.Fatalf("a missing one: %+v", f.Own)
	}
	// A key that does not open changes nothing: what is kept is what is shown.
	l.generation++
	next := l.issueEC(t, 90, ownName)
	l.save(t, next, next.key, "")
	if err := l.v.Update(func(tx *vault.Tx) error {
		return tx.Put("certificate-key", l.v.Index("certificate", next.fingerprint), []byte("damaged"))
	}); err != nil {
		t.Fatal(err)
	}
	l.fresh(t)
	if w := l.choose(ownName, next.fingerprint); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("a key that does not open: %d %s", w.Code, w.Body)
	}
	if own, kept, err := servingstore.LoadOwn(l.v); err != nil || !kept || own.Fingerprint != c.fingerprint || l.facts(t).Own.State != "gone" {
		t.Fatalf("after a key that does not open: %+v %v %v", own, kept, err)
	}
	// Unreadable, Rootwell starts with its own certificate and says so.
	if err := l.v.Update(func(tx *vault.Tx) error {
		return tx.Put("serving-own", l.v.Index("serving-own", "own"), []byte(`{"name":"`+ownName+`"}`))
	}); err != nil {
		t.Fatal(err)
	}
	l.reopen(t)
	var said bytes.Buffer
	l.g.renewOwn(&said)
	l.listen(t)
	l.shows(t, ownName, nil)
	if !strings.Contains(said.String(), "could not be read") || !l.opens(localHost) || l.opens(ownName+":4180") {
		t.Fatalf("an unreadable choice: %q", said.String())
	}
}
