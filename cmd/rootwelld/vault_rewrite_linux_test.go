package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/alerts"
	"github.com/denyfirst/rootwell/internal/certificatepair"
	"github.com/denyfirst/rootwell/internal/watchstore"
)

// What the owner removes or replaces, such as a certificate, the mail
// password or the account's password, leaves the vault file before the page
// hears it is done: the file is rewritten without it. A watched site's check
// waits for the next rewrite, and closing the vault, as a stop does, makes
// it (ADR 0103).
func TestLinuxWhatTheOwnerRemovesIsRewrittenAtOnceAndChecksWait(t *testing.T) {
	e := newTestEnv(t).withAccount(t)
	g := e.g
	stat := func() os.FileInfo {
		t.Helper()
		info, err := os.Stat(filepath.Join(e.dir, "rootwell.db"))
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	rewritten := func(what string, change func() error) {
		t.Helper()
		before := stat()
		if err := change(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if os.SameFile(before, stat()) {
			t.Fatalf("%s did not rewrite the vault file", what)
		}
	}
	waited := func(what string, change func() error) {
		t.Helper()
		before := stat()
		if err := change(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if !os.SameFile(before, stat()) {
			t.Fatalf("%s rewrote the vault file at once", what)
		}
	}

	mail := alerts.Email{Host: "mail.rootwell.test", Port: 465, Security: "tls", Username: "alerts", Password: "the first mail password",
		From: "rootwell@rootwell.test", To: []string{"ops@rootwell.test"}}
	if err := g.alertStore.SetEmail(mail, false); err != nil {
		t.Fatal(err)
	}
	mail.Password = "the second mail password"
	rewritten("a new mail password", func() error { return g.alertStore.SetEmail(mail, false) })
	rewritten("removing the mail channel", func() error { return g.alertStore.Remove("email") })

	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "www.rootwell.test"}, DNSNames: []string{"www.rootwell.test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	files := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	records, err := certificatepair.Analyze(files, nil, nil)
	if err != nil || len(records) != 1 {
		t.Fatalf("analyze: %d records, %v", len(records), err)
	}
	_, version, err := g.certificates.List()
	if err != nil {
		t.Fatal(err)
	}
	if _, version, err = g.certificates.Save(version, files, nil, nil, "", "", records[0].Fingerprint, false, ""); err != nil {
		t.Fatal(err)
	}
	rewritten("deleting a certificate", func() error {
		_, err := g.certificates.Delete(version, records[0].Fingerprint, false)
		return err
	})

	owner, err := g.accounts.Get(testName)
	if err != nil {
		t.Fatal(err)
	}
	rewritten("a new account password", func() error {
		_, err := g.accounts.ChangePassword(testName, owner.Revision, testPassword, testPassword+" and more")
		return err
	})

	if _, err := g.watches.Add("www.rootwell.test"); err != nil {
		t.Fatal(err)
	}
	waited("a watched site's first check", func() error {
		_, err := g.watches.Record("www.rootwell.test", watchstore.Result{State: "verified", Leaf: "AA", NotAfter: "2027-01-01T00:00:00Z"}, now)
		return err
	})
	waited("a watched site's next check", func() error {
		_, err := g.watches.Record("www.rootwell.test", watchstore.Result{State: "verified", Leaf: "BB", NotAfter: "2027-02-01T00:00:00Z"}, now.Add(6*time.Hour))
		return err
	})
	rewritten("closing the vault after checks", func() error {
		_ = g.Close()
		return e.v.Close()
	})
}
