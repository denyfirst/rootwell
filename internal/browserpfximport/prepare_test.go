package browserpfximport

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/certificatepair"
	"github.com/denyfirst/rootwell/internal/keymatch"
	"github.com/denyfirst/rootwell/internal/pfxfixture"
	"github.com/denyfirst/rootwell/internal/pfxinspect"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

const fixturePassword = "synthetic-pfx-import-password-2026"

func fixture(t *testing.T, rsaKey bool) (crypto.Signer, *x509.Certificate, []*x509.Certificate) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { keymatch.ClearParsedKey(rootKey) })
	now := time.Now().Add(-time.Hour)
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic PFX import root"}, NotBefore: now, NotAfter: now.Add(48 * time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	var key crypto.Signer
	if rsaKey {
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { keymatch.ClearParsedKey(key) })
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "pfx-import.synthetic.invalid"}, DNSNames: []string{"pfx-import.synthetic.invalid"}, NotBefore: now, NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, root, key.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return key, leaf, []*x509.Certificate{root}
}

func TestPreparePreservesPublicCollectionAndOnlyEncryptsMatchingKey(t *testing.T) {
	for _, rsaKey := range []bool{false, true} {
		key, leaf, chain := fixture(t, rsaKey)
		input, err := pkcs12.Modern2023.Encode(key, leaf, chain, fixturePassword)
		if err != nil {
			t.Fatal(err)
		}
		before := bytes.Clone(input)
		p, err := Prepare(input, []byte(fixturePassword))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(input, before) || !bytes.HasPrefix(p.PrivateKey, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) || bytes.Contains(p.PrivateKey, []byte("-----BEGIN PRIVATE KEY-----")) || len(p.KeyPassword) != 43 || bytes.Equal(p.KeyPassword, []byte(fixturePassword)) {
			t.Fatal("input changed or plaintext/reused password escaped")
		}
		record, canonical, err := certificatepair.PrepareBundle(p.Certificate, p.PrivateKey, p.KeyPassword, "", "", p.Fingerprint)
		if err != nil || record.KeyStatus != "matched" || !record.HasPrivateKey || len(record.BundleDER) != 2 || len(record.IssuerDER) != 1 || !bytes.Equal(record.DER, leaf.Raw) {
			t.Fatal("prepared API material failed independent validation", err)
		}
		if result, err := keymatch.Match(leaf.Raw, canonical); err != nil || !result.Match {
			t.Fatal("wrong key prepared")
		}
		clear(canonical)
		if _, canonical, err := certificatepair.PrepareBundle(p.Certificate, p.PrivateKey, []byte("wrong-password"), "", "", p.Fingerprint); err == nil {
			clear(canonical)
			t.Fatal("output key not encrypted")
		}
		p.Clear()
		if !allZero(p.Certificate) || !allZero(p.PrivateKey) || !allZero(p.KeyPassword) {
			t.Fatal("owned result not cleared")
		}
	}
}

func TestPrepareRefusesWrongPasswordTamperAndUnrelatedWithoutPartialMaterial(t *testing.T) {
	key, leaf, chain := fixture(t, false)
	input, err := pkcs12.Modern2023.Encode(key, leaf, chain, fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, other, otherChain := fixture(t, false)
	unrelated, err := pkcs12.Modern2023.Encode(key, leaf, append(chain, other, otherChain[0]), fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	unrelatedCA, err := pkcs12.Modern2023.Encode(key, leaf, append(chain, otherChain[0]), fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := *other
	caTemplate.IsCA = true
	caTemplate.BasicConstraintsValid = true
	caTemplate.KeyUsage = x509.KeyUsageCertSign
	caDER, err := x509.CreateCertificate(rand.Reader, &caTemplate, &caTemplate, otherKey.Public(), otherKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pkcs12.Modern2023.Encode(otherKey, caCert, nil, fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(input)
	tampered[len(tampered)-1] ^= 1
	mismatch, err := pkcs12.Modern2023.Encode(otherKey, leaf, chain, fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	renewedTemplate := *leaf
	renewedTemplate.SerialNumber = big.NewInt(99)
	renewedDER, err := x509.CreateCertificate(rand.Reader, &renewedTemplate, &renewedTemplate, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := x509.ParseCertificate(renewedDER)
	if err != nil {
		t.Fatal(err)
	}
	ambiguous, err := pkcs12.Modern2023.Encode(key, leaf, append(chain, renewed), fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ input, password []byte }{{nil, []byte(fixturePassword)}, {input, nil}, {input, []byte("wrong-password")}, {tampered, []byte(fixturePassword)}, {unrelated, []byte(fixturePassword)}, {unrelatedCA, []byte(fixturePassword)}, {ca, []byte(fixturePassword)}, {mismatch, []byte(fixturePassword)}, {ambiguous, []byte(fixturePassword)}, {make([]byte, (1<<20)+1), []byte(fixturePassword)}, {input, make([]byte, 129)}} {
		p, err := Prepare(tc.input, tc.password)
		if err == nil || len(p.Certificate) != 0 || len(p.PrivateKey) != 0 || len(p.KeyPassword) != 0 || p.Fingerprint != "" {
			p.Clear()
			t.Fatal("refusal returned partial material")
		}
	}
}

// Windows writes 3DES with the issuer before the leaf, OpenSSL -legacy RC2,
// and a PFX may have no password at all. Each prepares the same way.
func TestPrepareOpensLegacyWindowsAndPasswordlessPFX(t *testing.T) {
	key, leaf, chain := fixture(t, false)
	rc2, err := pkcs12.LegacyRC2.Encode(key, leaf, chain, fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := pkcs12.Modern2023.Encode(key, leaf, chain, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		input    []byte
		password string
	}{
		{"Windows 3DES, issuer first", pfxfixture.Windows(t, leaf, chain[0], key, fixturePassword).Build(t), fixturePassword},
		{"Windows with a machine key", pfxfixture.Windows(t, leaf, chain[0], key, fixturePassword, pfxfixture.LocalKeyID(t), pfxfixture.Attr(pfxfixture.OIDMachineKeySet)).Build(t), fixturePassword},
		{"OpenSSL -legacy RC2", rc2, fixturePassword},
		{"no password", empty, ""},
	} {
		p, err := Prepare(tc.input, []byte(tc.password))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		record, canonical, err := certificatepair.PrepareBundle(p.Certificate, p.PrivateKey, p.KeyPassword, "", "", p.Fingerprint)
		if err != nil || record.KeyStatus != "matched" || len(record.BundleDER) != 2 || !bytes.Equal(record.DER, leaf.Raw) {
			t.Fatalf("%s: prepared material failed validation: %v", tc.name, err)
		}
		clear(canonical)
		p.Clear()
		wrong, err := Prepare(tc.input, []byte("not-the-"+tc.password))
		if err == nil || pfxinspect.Code(err) != "wrong-password" || len(wrong.PrivateKey) != 0 {
			t.Fatalf("%s: a wrong password was not named as one: %v", tc.name, err)
		}
	}
}

// Nine authorities of one name on P-521, each signed by the next, and a
// certificate the first issued: refused by name, with nothing prepared.
func TestPrepareNamesTooMuchChecking(t *testing.T) {
	now := time.Now().Add(-time.Hour)
	keys := make([]*ecdsa.PrivateKey, 9)
	for i := range keys {
		key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
	}
	issue := func(template, parent *x509.Certificate, public, signer any) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	authority := &x509.Certificate{Subject: pkix.Name{CommonName: "Synthetic Tangled CA"}, NotBefore: now, NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	var chain []*x509.Certificate
	for i := range keys {
		authority.SerialNumber = big.NewInt(int64(70 + i))
		chain = append(chain, issue(authority, authority, keys[i].Public(), keys[min(i+1, len(keys)-1)]))
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := issue(&x509.Certificate{SerialNumber: big.NewInt(69), Subject: pkix.Name{CommonName: "tangled.synthetic.invalid"}, NotBefore: now, NotAfter: now.Add(24 * time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}, authority, leafKey.Public(), keys[0])
	input, err := pkcs12.Modern2023.Encode(leafKey, leaf, chain, fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Prepare(input, []byte(fixturePassword))
	if !errors.Is(err, certificatepair.ErrTooMuch) || !errors.Is(err, ErrInvalid) || len(p.Certificate) != 0 || len(p.PrivateKey) != 0 || len(p.KeyPassword) != 0 || p.Fingerprint != "" {
		t.Fatalf("nine authorities: %v", err)
	}
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
