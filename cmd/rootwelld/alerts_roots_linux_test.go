package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/alerts"
	"github.com/denyfirst/rootwell/internal/certificatepair"
	"github.com/denyfirst/rootwell/internal/servecert"
)

// The mail server is vouched for by the public roots, or by only the one
// authority the owner chose on Alerts. Saving a root in Certificates to follow
// its end never makes it vouch for the server that gets the mail password
// (ADR 0102).
func TestLinuxTheMailServerTrustsOnlyTheAuthorityChosenForIt(t *testing.T) {
	g, cookie, e := readyGate(t)
	if body, _ := alertSettings(t, e, cookie); !strings.Contains(body, `"authorities":[]`) {
		t.Fatalf("a new vault offers authorities: %s", body)
	}
	now := time.Now()
	type cert struct {
		der []byte
		c   *x509.Certificate
		key ed25519.PrivateKey
	}
	serial := int64(0)
	mint := func(name string, parent *cert) cert {
		serial++
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), BasicConstraintsValid: true}
		signer, signerCert := key, tmpl
		if parent == nil {
			tmpl.IsCA, tmpl.KeyUsage = true, x509.KeyUsageCertSign
		} else {
			tmpl.DNSNames, tmpl.ExtKeyUsage = []string{name}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			signer, signerCert = parent.key, parent.c
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert{der, c, key}
	}
	company, lab := mint("Company Root", nil), mint("Lab Root", nil)
	companyMail, labMail := mint("mail.company.test", &company), mint("mail.lab.test", &lab)
	version := uint64(1)
	save := func(chain ...cert) string {
		var files []byte
		for _, c := range chain {
			files = append(files, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der})...)
		}
		records, err := certificatepair.Analyze(files, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		fingerprint := ""
		for _, r := range records {
			if bytes.Equal(r.DER, chain[0].der) {
				fingerprint = r.Fingerprint
			}
		}
		if _, version, err = g.certificates.Save(version, files, nil, nil, "", "", fingerprint, false, ""); err != nil {
			t.Fatal(err)
		}
		return fingerprint
	}
	save(companyMail, company)
	labRecord := save(lab)
	companyPrint, labPrint := servecert.Fingerprint(company.c), servecert.Fingerprint(lab.c)

	// The page is offered both authorities, and not the mail server's own
	// certificate.
	_, out := alertSettings(t, e, cookie)
	offered := map[string]string{}
	for _, a := range out.Authorities {
		offered[a.Fingerprint] = a.Name
	}
	if len(out.Authorities) != 2 || offered[companyPrint] != "Company Root" || offered[labPrint] != "Lab Root" || out.Authorities[0].NotAfter == "" {
		t.Fatalf("offered %+v", out.Authorities)
	}
	verifies := func(pool *x509.CertPool, leaf cert) bool {
		_, err := leaf.c.Verify(x509.VerifyOptions{Roots: pool, DNSName: leaf.c.DNSNames[0], CurrentTime: now})
		return err == nil
	}
	// The public roots alone: no saved authority vouches.
	public, err := g.alertRoots("")
	system, _ := x509.SystemCertPool()
	if err != nil || (system != nil && !public.Equal(system)) || verifies(public, companyMail) || verifies(public, labMail) {
		t.Fatalf("the public roots took a saved authority: %v", err)
	}
	// One chosen authority, and nothing else: not the public roots, not the
	// other saved authority.
	chosen, err := g.alertRoots(companyPrint)
	only := x509.NewCertPool()
	only.AddCert(company.c)
	if err != nil || !chosen.Equal(only) || !verifies(chosen, companyMail) || verifies(chosen, labMail) {
		t.Fatalf("the chosen authority's pool: %v", err)
	}
	// A certificate that is not an authority, or one never saved, is refused.
	for _, root := range []string{servecert.Fingerprint(companyMail.c), strings.TrimSuffix(strings.Repeat("AB:", 32), ":"), strings.ToLower(companyPrint)} {
		if _, err := g.alertRoots(root); !errors.Is(err, alerts.ErrEmailRoot) {
			t.Fatalf("%s vouched: %v", root, err)
		}
	}

	// Saving: an authority not in Certificates is refused with the page's
	// sentence, and nothing is kept.
	email := map[string]any{"host": "mail.company.test", "port": 587, "security": "starttls", "root": servecert.Fingerprint(companyMail.c),
		"username": "alerts", "password": "a mail password", "from": "rootwell@rootwell.test", "to": []string{"ops@rootwell.test"}}
	w := post(t, e, cookie, "/api/alerts/email", email)
	var answer map[string]string
	if w.code != http.StatusBadRequest || json.Unmarshal(w.body, &answer) != nil || answer["error"] != alerts.Explain(alerts.ErrEmailRoot) {
		t.Fatalf("a leaf as the authority: %d %s", w.code, w.body)
	}
	if _, out := alertSettings(t, e, cookie); out.Email != nil {
		t.Fatalf("a refused authority saved the settings: %+v", out.Email)
	}
	email["root"] = labPrint
	if w := post(t, e, cookie, "/api/alerts/email", email); w.code != http.StatusNoContent {
		t.Fatalf("save with a saved authority: %d %s", w.code, w.body)
	}
	if _, out := alertSettings(t, e, cookie); out.Email == nil || out.Email.Root != labPrint {
		t.Fatalf("the authority was not kept: %+v", out.Email)
	}
	// Removed from Certificates, it vouches for nothing: a send stops before
	// any lookup and says why.
	if _, err := g.certificates.Delete(version, labRecord, false); err != nil {
		t.Fatal(err)
	}
	w = post(t, e, cookie, "/api/alerts/test", map[string]any{"channel": "email"})
	if w.code != http.StatusBadGateway || json.Unmarshal(w.body, &answer) != nil || answer["error"] != alerts.Explain(alerts.ErrEmailRoot) {
		t.Fatalf("a send with its authority gone: %d %s", w.code, w.body)
	}
	if _, out := alertSettings(t, e, cookie); len(out.Authorities) != 1 || out.Authorities[0].Fingerprint != companyPrint || out.Email.Root != labPrint {
		t.Fatalf("after the authority left Certificates: %+v %+v", out.Authorities, out.Email)
	}
}
