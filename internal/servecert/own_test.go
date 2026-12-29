package servecert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestANameOfTheOperatorsIsADNSNameBrowsersCanOpen(t *testing.T) {
	for value, want := range map[string]string{
		"rootwell.example.com": "rootwell.example.com", "Rootwell.Example.COM.": "rootwell.example.com", "rootwell.lan": "rootwell.lan",
		"a.localhost.example": "a.localhost.example", "7.example.com": "7.example.com", "xn--4gbrim.example": "xn--4gbrim.example",
	} {
		if got, err := OwnName(value); err != nil || got != want {
			t.Errorf("%q: %q, %v", value, got, err)
		}
	}
	for _, value := range []string{"", ".", "localhost", "localhost.", "a.localhost", "rootwell", "192.0.2.10", "2001:db8::1", "[::1]", "10.1", "example.7", "0.0.0.0",
		"*.example.com", "rootwell.example.com:4180", "https://rootwell.example.com", "a..example", "-a.example", "a b.example", "a_b.example", "ə.example",
		"a.example..", " a.example", "a.example\n", strings.Repeat("a.", 130) + "example", strings.Repeat("a", 64) + ".example"} {
		if got, err := OwnName(value); !errors.Is(err, ErrOwnName) || got != "" {
			t.Errorf("%q was taken as %q, %v", value, got, err)
		}
	}
}

func TestOnlyACertificateBrowsersTakeFromAWebsiteIsShown(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issue := func(key crypto.Signer, change func(*x509.Certificate)) *x509.Certificate {
		t.Helper()
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "leaf"}, DNSNames: []string{"rootwell.example.com", "*.lab.example"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if change != nil {
			change(template)
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	strong, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, edwards, _ := ed25519.GenerateKey(rand.Reader)
	good := map[string]*x509.Certificate{
		"P-256": issue(p256, nil), "P-384": issue(p384, nil), "RSA": issue(strong, nil),
		"no usages at all": issue(p256, func(c *x509.Certificate) { c.KeyUsage, c.ExtKeyUsage = 0, nil }),
		"any purpose":      issue(p256, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }),
		"two purposes":     issue(p256, func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) }),
	}
	for what, c := range good {
		for _, name := range []string{"rootwell.example.com", "keys.lab.example"} {
			if err := CheckOwn(c, name, now); err != nil {
				t.Errorf("%s at %s: %v", what, name, err)
			}
		}
		for _, name := range []string{"example.com", "lab.example", "a.b.lab.example", "other.example.com"} {
			if err := CheckOwn(c, name, now); !errors.Is(err, ErrOwnNotCovered) {
				t.Errorf("%s at %s: %v", what, name, err)
			}
		}
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for what, c := range map[string]*x509.Certificate{
		"RSA of 1,024 bits":     issue(small, nil),
		"one signed with SHA-1": issue(strong, func(c *x509.Certificate) { c.SignatureAlgorithm = x509.SHA1WithRSA }),
		"nothing":               nil, "Ed25519": issue(edwards, nil), "P-521": issue(p521, nil),
		"an authority": issue(p256, func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = true, true }),
		"a client's":   issue(p256, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }),
		"an unknown purpose": issue(p256, func(c *x509.Certificate) {
			c.ExtKeyUsage, c.UnknownExtKeyUsage = nil, []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 99999, 1}}
		}),
		"one that only agrees on keys": issue(p256, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyAgreement }),
	} {
		if err := OwnUsable(c); !errors.Is(err, ErrOwnNotUsable) {
			t.Errorf("%s: %v", what, err)
		}
		if err := CheckOwn(c, "rootwell.example.com", now); !errors.Is(err, ErrOwnNotUsable) {
			t.Errorf("%s at its name: %v", what, err)
		}
	}
	c := good["P-256"]
	for at, want := range map[time.Time]error{c.NotBefore.Add(-time.Second): ErrOwnDates, c.NotBefore: nil, c.NotAfter.Add(-time.Second): nil, c.NotAfter: ErrOwnDates} {
		if err := CheckOwn(c, "rootwell.example.com", at); !errors.Is(err, want) {
			t.Errorf("at %s: %v", at, err)
		}
	}
	if got := OwnNames(issue(p256, func(c *x509.Certificate) {
		c.DNSNames = []string{"Rootwell.example.com", "*.lab.example", "localhost", "server1", "*.com", "rootwell.example.com", "192.0.2.1"}
	})); !slices.Equal(got, []string{"rootwell.example.com", "*.lab.example"}) {
		t.Errorf("the names to choose from: %v", got)
	}
}
