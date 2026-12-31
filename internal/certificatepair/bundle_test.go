package certificatepair

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"
)

func chainFixture(t *testing.T) (leaf, root, key, renewed []byte) {
	t.Helper()
	rp, rk, _ := ed25519.GenerateKey(rand.Reader)
	lp, lk, _ := ed25519.GenerateKey(rand.Reader)
	rt := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "Synthetic issuer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root, err := x509.CreateCertificate(rand.Reader, rt, rt, rp, rk)
	if err != nil {
		t.Fatal("fixture root failed")
	}
	lt := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bundle.rootwell.invalid"}, NotBefore: rt.NotBefore, NotAfter: rt.NotAfter}
	leaf, err = x509.CreateCertificate(rand.Reader, lt, rt, lp, rk)
	if err != nil {
		t.Fatal("fixture leaf failed")
	}
	lt.SerialNumber = big.NewInt(2)
	renewed, err = x509.CreateCertificate(rand.Reader, lt, rt, lp, rk)
	if err != nil {
		t.Fatal("fixture renewal failed")
	}
	key, err = x509.MarshalPKCS8PrivateKey(lk)
	if err != nil {
		t.Fatal("fixture key failed")
	}
	return
}

func TestBundleSelectionMatchMismatchAndIssuerRefusals(t *testing.T) {
	leaf, root, key, renewed := chainFixture(t)
	defer clear(key)
	input := PublicPEM([][]byte{root, leaf})
	r, canonical, err := PrepareBundle(input, key, nil, "", "", "")
	if err != nil || r.KeyStatus != "matched" || len(r.BundleDER) != 2 || len(r.IssuerDER) != 1 || !bytes.Equal(r.DER, leaf) || !bytes.Equal(canonical, key) {
		t.Fatal("valid unordered bundle/key refused")
	}
	clear(canonical)
	fp := r.Fingerprint
	_, wrong := pairFixture(t, "ed", false)
	defer clear(wrong)
	r, canonical, err = PrepareBundle(input, wrong, nil, "", "", "")
	if err != nil || r.KeyStatus != "mismatch" || !bytes.Equal(canonical, wrong) {
		t.Fatal("valid mismatch not represented")
	}
	clear(canonical)
	r, canonical, err = PrepareBundle(input, nil, nil, "", "", "")
	if err != nil || r.KeyStatus != "not-added" || r.HasPrivateKey || len(canonical) != 0 {
		t.Fatal("public bundle refused")
	}
	ambiguous := PublicPEM([][]byte{root, renewed, leaf})
	_, canonical, err = PrepareBundle(ambiguous, key, nil, "", "", "")
	var choice *SelectionRequired
	if !errors.As(err, &choice) || len(choice.Candidates) != 2 || len(canonical) != 0 {
		t.Fatal("same-key renewal was guessed or leaked partial key")
	}
	r, canonical, err = PrepareBundle(ambiguous, key, nil, "", "", fp)
	if err != nil || r.Fingerprint != fp || len(r.BundleDER) != 3 {
		t.Fatal("explicit primary refused or collection lost")
	}
	clear(canonical)
	other, _, _, _ := chainFixture(t)
	for _, bad := range [][]byte{PublicPEM([][]byte{leaf, other}), PublicPEM([][]byte{leaf, leaf}), append(input, []byte("secret-sentinel")...), make([]byte, MaxBundleBytes+1)} {
		_, canonical, err = PrepareBundle(bad, key, nil, "", "", fp)
		if err == nil || len(canonical) != 0 {
			t.Fatal("unrelated/duplicate/malformed input accepted")
		}
	}
	// A correctly named issuer with a different signing key is not an issuer.
	_, falseRoot, _, _ := chainFixture(t)
	_, canonical, err = PrepareBundle(PublicPEM([][]byte{leaf, falseRoot}), key, nil, "", "", fp)
	if err == nil || len(canonical) != 0 {
		t.Fatal("name-only issuer accepted")
	}
	for _, algorithm := range []string{"rsa", "ec", "ed"} {
		c, k := pairFixture(t, algorithm, false)
		defer clear(k)
		a, err := Analyze(c, k, nil)
		if err != nil || len(a) != 1 || a[0].KeyStatus != "matched" {
			t.Fatal("valid algorithm refused")
		}
		a, err = Analyze(c, wrong, nil)
		if err != nil || len(a) != 1 || a[0].KeyStatus != "mismatch" {
			t.Fatal("unrelated key accepted as pair or valid mismatch refused")
		}
	}
	_, canonical, err = PrepareBundle(leaf, []byte("secret-sentinel-malformed"), nil, "", "", "")
	if err == nil || len(canonical) != 0 {
		t.Fatal("malformed key mislabeled mismatch")
	}
}

func TestBundleAggregateDERBudget(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("fixture key failed")
	}
	var certificates [][]byte
	for i := int64(1); i <= 9; i++ {
		template := &x509.Certificate{SerialNumber: big.NewInt(i), Subject: pkix.Name{CommonName: "large.rootwell.invalid"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Value: make([]byte, 60<<10)}}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
		if err != nil || len(der) > 64<<10 {
			t.Fatal("fixture certificate failed")
		}
		certificates = append(certificates, der)
	}
	// Both inputs fit the encoded/file limit. Check must share the storage's
	// decoded budget, rather than approve a collection Save cannot retain.
	below := PublicPEM(certificates[:8])
	above := PublicPEM(certificates)
	if len(above) > MaxBundleBytes {
		t.Fatal("fixture exceeds file budget")
	}
	if records, err := Analyze(below, nil, nil); err != nil || len(records) != 8 {
		t.Fatal("within-budget collection refused")
	}
	if records, err := Analyze(above, nil, nil); err == nil || len(records) != 0 {
		t.Fatal("over-budget collection accepted or partial result returned")
	}
	if _, canonical, err := PrepareBundle(above, nil, nil, "", "", ""); err == nil || len(canonical) != 0 {
		t.Fatal("over-budget preparation accepted or partial key returned")
	}
}

func FuzzBundleMatchRefusesMalformedKey(f *testing.F) {
	f.Add([]byte("bad"), []byte("bad"))
	f.Fuzz(func(t *testing.T, certificate, key []byte) {
		if len(certificate) > MaxBundleBytes+1 || len(key) > 64<<10+1 {
			return
		}
		records, err := Analyze(certificate, key, nil)
		if err != nil && len(records) != 0 {
			t.Fatal("partial results on failure")
		}
	})
}

// Files that hold separate certificates are named as such, before any choice
// is offered: no choice among them could be saved. A name-only issuer stays a
// plain refusal, and same-key renewals still ask.
func TestBundleSeparateCertificatesAreNamedNotOffered(t *testing.T) {
	leaf, root, key, renewed := chainFixture(t)
	defer clear(key)
	other, _, otherKey, _ := chainFixture(t)
	defer clear(otherKey)
	selfA, _ := pairFixture(t, "ed", false)
	selfB, _ := pairFixture(t, "ec", false)
	for name, c := range map[string]struct {
		input []byte
		key   []byte
	}{
		"two leaves, no key":         {PublicPEM([][]byte{leaf, other}), nil},
		"two leaves, a matching key": {PublicPEM([][]byte{leaf, other}), key},
		"two self-signed leaves":     {PublicPEM([][]byte{selfA, selfB}), nil},
		"a chain and a stranger":     {PublicPEM([][]byte{root, leaf, selfA}), nil},
	} {
		r, canonical, err := PrepareBundle(c.input, c.key, nil, "", "", "")
		var choice *SelectionRequired
		if !errors.Is(err, ErrSeparate) || !errors.Is(err, ErrInvalid) || errors.As(err, &choice) || len(canonical) != 0 || r.Fingerprint != "" {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// A choice made anyway is refused the same way, and still as ErrInvalid.
	fp := func(der []byte) string {
		records, err := Analyze(der, nil, nil)
		if err != nil || len(records) != 1 {
			t.Fatal("fixture fingerprint")
		}
		return records[0].Fingerprint
	}
	if _, canonical, err := PrepareBundle(PublicPEM([][]byte{leaf, other}), key, nil, "", "", fp(leaf)); !errors.Is(err, ErrSeparate) || !errors.Is(err, ErrInvalid) || len(canonical) != 0 {
		t.Fatalf("explicit choice among separate certificates: %v", err)
	}
	// A certificate named as the chain's issuer that did not sign it is not
	// "separate": it is refused plainly, with and without a choice.
	_, falseRoot, _, _ := chainFixture(t)
	for _, selected := range []string{"", fp(leaf)} {
		if _, _, err := PrepareBundle(PublicPEM([][]byte{leaf, falseRoot}), key, nil, "", "", selected); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrSeparate) {
			t.Fatalf("name-only issuer (selected %q): %v", selected, err)
		}
	}
	// A certificate that names an issuer in the files, which did not sign it,
	// is refused plainly too: both fixtures name the same issuer.
	if _, _, err := PrepareBundle(PublicPEM([][]byte{root, leaf, other}), nil, nil, "", "", ""); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrSeparate) {
		t.Fatalf("a certificate its named issuer did not sign: %v", err)
	}
	if _, _, err := PrepareBundle(PublicPEM([][]byte{leaf, leaf}), nil, nil, "", "", ""); err == nil || errors.Is(err, ErrSeparate) {
		t.Fatalf("a duplicate is not separate certificates: %v", err)
	}
	// Same-key renewals from one issuer still ask, offering both.
	_, _, err := PrepareBundle(PublicPEM([][]byte{root, renewed, leaf}), nil, nil, "", "", "")
	var choice *SelectionRequired
	if !errors.As(err, &choice) || len(choice.Candidates) != 2 {
		t.Fatalf("same-key renewals: %v", err)
	}
	for _, candidate := range choice.Candidates {
		if r, _, err := PrepareBundle(PublicPEM([][]byte{root, renewed, leaf}), nil, nil, "", "", candidate.Fingerprint); err != nil || r.Fingerprint != candidate.Fingerprint {
			t.Fatalf("an offered choice was not saved: %v", err)
		}
	}
}

// A private key offered with a certificate authority is refused by name:
// Rootwell keeps the keys of the certificates websites use, never one that
// can sign for any name. The authority's certificate alone is still kept.
func TestBundleAuthorityKeyIsNamed(t *testing.T) {
	rp, rk, _ := ed25519.GenerateKey(rand.Reader)
	lp, lk, _ := ed25519.GenerateKey(rand.Reader)
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	rt := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "Synthetic authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root, err := x509.CreateCertificate(rand.Reader, rt, rt, rp, rk)
	if err != nil {
		t.Fatal("fixture authority failed")
	}
	lt := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "site.rootwell.invalid"}, DNSNames: []string{"site.rootwell.invalid"}, NotBefore: rt.NotBefore, NotAfter: rt.NotAfter}
	leaf, err := x509.CreateCertificate(rand.Reader, lt, rt, lp, rk)
	if err != nil {
		t.Fatal("fixture leaf failed")
	}
	ip, _, _ := ed25519.GenerateKey(rand.Reader)
	it := &x509.Certificate{SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "Synthetic intermediate"}, NotBefore: rt.NotBefore, NotAfter: rt.NotAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	intermediate, err := x509.CreateCertificate(rand.Reader, it, rt, ip, rk)
	if err != nil {
		t.Fatal("fixture intermediate failed")
	}
	pkcs8 := func(k ed25519.PrivateKey) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal("fixture key failed")
		}
		return der
	}
	authorityKey, leafKey, strayKey := pkcs8(rk), pkcs8(lk), pkcs8(sk)
	defer clear(authorityKey)
	defer clear(leafKey)
	defer clear(strayKey)
	for name, c := range map[string]struct{ input, key []byte }{
		"the authority with its key":               {PublicPEM([][]byte{root}), authorityKey},
		"the authority with a key of nothing here": {PublicPEM([][]byte{root}), strayKey},
		"a chain with the authority's key":         {PublicPEM([][]byte{leaf, root}), authorityKey},
		"two authorities with a key of neither":    {PublicPEM([][]byte{root, intermediate}), strayKey},
		"two authorities with the upper one's key": {PublicPEM([][]byte{intermediate, root}), authorityKey},
	} {
		r, canonical, err := PrepareBundle(c.input, c.key, nil, "", "", "")
		if !errors.Is(err, ErrAuthorityKey) || !errors.Is(err, ErrInvalid) || errors.Is(err, ErrSeparate) || len(canonical) != 0 || r.Fingerprint != "" {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// The same refusal when the authority is chosen by hand.
	records, err := Analyze(root, nil, nil)
	if err != nil || len(records) != 1 {
		t.Fatal("fixture fingerprint")
	}
	if _, canonical, err := PrepareBundle(PublicPEM([][]byte{root}), authorityKey, nil, "", "", records[0].Fingerprint); !errors.Is(err, ErrAuthorityKey) || len(canonical) != 0 {
		t.Fatalf("authority chosen by hand: %v", err)
	}
	// The authority alone, and a site's chain with the site's own key, are kept.
	if r, _, err := PrepareBundle(PublicPEM([][]byte{root}), nil, nil, "", "", ""); err != nil || r.Fingerprint != records[0].Fingerprint || r.HasPrivateKey {
		t.Fatalf("the authority alone: %v", err)
	}
	r, canonical, err := PrepareBundle(PublicPEM([][]byte{leaf, root}), leafKey, nil, "", "", "")
	defer clear(canonical)
	if err != nil || r.KeyStatus != "matched" || len(canonical) == 0 {
		t.Fatalf("a site's chain with its own key: %v", err)
	}
}

// A website sends what lies between its certificate and the root, and not the root.
func TestIntermediatesLeaveTheRootOut(t *testing.T) {
	_, certs := sameNameChain(t, 4) // all of one name, so the name alone says nothing
	issuers := [][]byte{certs[1].Raw, []byte("not one"), certs[2].Raw, certs[3].Raw}
	got := Intermediates(issuers)
	if len(got) != 2 || !bytes.Equal(got[0], certs[1].Raw) || !bytes.Equal(got[1], certs[2].Raw) {
		t.Errorf("%d of four are sent", len(got))
	}
	if got := Intermediates(nil); got != nil {
		t.Errorf("none before it, and %d are sent", len(got))
	}
}
