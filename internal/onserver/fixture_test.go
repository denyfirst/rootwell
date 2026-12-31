package onserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

var noon = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

// signer is an authority of the tests' own, or somebody it signed for.
type signer struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
}

// issued is a certificate with those that lead to its root, and its key.
type issued struct {
	chain [][]byte
	key   []byte // PKCS #8
}

func (i issued) fingerprint() string { return fingerprint(i.chain[0]) }

// below are the fingerprints of those that lead to its root.
func (i issued) below() []string {
	var out []string
	for _, der := range i.chain[1:] {
		out = append(out, fingerprint(der))
	}
	return out
}

// certificate is the certificate as a file holds it, with those that lead to its root.
func (i issued) certificate() string {
	out := ""
	for _, der := range i.chain {
		out += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return out
}

func (i issued) private() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: i.key}))
}

func sign(t *testing.T, by *signer, change func(*x509.Certificate)) signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
	c := &x509.Certificate{SerialNumber: serial, NotBefore: noon.Add(-time.Hour), NotAfter: noon.Add(45 * 24 * time.Hour)}
	change(c)
	if by == nil {
		by = &signer{c, key}
	}
	der, err := x509.CreateCertificate(rand.Reader, c, by.certificate, key.Public(), by.key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return signer{parsed, key}
}

func authority(t *testing.T, by *signer, name string) signer {
	return sign(t, by, func(c *x509.Certificate) {
		c.Subject = pkix.Name{CommonName: name}
		c.IsCA, c.BasicConstraintsValid, c.KeyUsage = true, true, x509.KeyUsageCertSign
		c.NotBefore, c.NotAfter = noon.AddDate(-5, 0, 0), noon.AddDate(5, 0, 0)
	})
}

// authorities are a root and the one below it that signs for websites.
type authorities struct{ root, below signer }

func newAuthorities(t *testing.T) authorities {
	root := authority(t, nil, "Root of the tests")
	return authorities{root, authority(t, &root, "Below the root of the tests")}
}

// issue has a certificate made for names, as change leaves it.
func (a authorities) issue(t *testing.T, change func(*x509.Certificate), names ...string) issued {
	t.Helper()
	is := sign(t, &a.below, func(c *x509.Certificate) {
		c.DNSNames, c.ExtKeyUsage = names, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if change != nil {
			change(c)
		}
	})
	key, err := x509.MarshalPKCS8PrivateKey(is.key)
	if err != nil {
		t.Fatal(err)
	}
	return issued{[][]byte{is.certificate.Raw, a.below.certificate.Raw}, key}
}

// since makes a certificate that was issued days before noon.
func since(days int) func(*x509.Certificate) {
	return func(c *x509.Certificate) { c.NotBefore = noon.AddDate(0, 0, -days) }
}
