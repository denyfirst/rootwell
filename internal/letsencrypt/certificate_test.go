package letsencrypt

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"slices"
	"testing"
	"time"
)

func pemOf(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestOnlyTheCertificateAskedForIsTaken(t *testing.T) {
	ca, stranger := newCA(t), newCA(t)
	key := newKey(t)
	roots, _ := ca.roots()
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	made := func(change func(*x509.Certificate)) [][]byte {
		tmpl := leaf(testNames)
		if change != nil {
			change(tmpl)
		}
		return [][]byte{issue(t, tmpl, ca.middle, key.Public(), ca.middleKey).Raw, ca.middle.Raw}
	}
	good := made(nil)
	weak, err := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- a key that has to be refused.
	if err != nil {
		t.Fatal(err)
	}
	weakMiddle := *ca.middle
	weakMiddle.Raw, weakMiddle.PublicKey, weakMiddle.SubjectKeyId = nil, nil, nil
	weakCA := issue(t, &weakMiddle, ca.root, weak.Public(), ca.rootKey)
	endedRoot := *ca.root
	endedRoot.Raw, endedRoot.NotAfter = nil, time.Now().Add(-time.Minute)
	san := func(values ...asn1.RawValue) func(*x509.Certificate) {
		return func(c *x509.Certificate) {
			b, err := asn1.Marshal(values)
			if err != nil {
				t.Fatal(err)
			}
			c.DNSNames, c.ExtraExtensions = nil, []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: b}}
		}
	}
	dns := func(name string) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(name)}
	}
	for what, c := range map[string]struct {
		chain [][]byte
		want  error
	}{
		"as asked for":             {good, nil},
		"with its name as subject": {made(func(c *x509.Certificate) { c.Subject.CommonName = testNames[1] }), nil},
		"for clients too": {made(func(c *x509.Certificate) {
			c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
			c.KeyUsage |= x509.KeyUsageKeyEncipherment
		}), nil},
		"with its root":     {[][]byte{good[0], good[1], ca.root.Raw}, nil},
		"as many as can be": {[][]byte{good[0], good[1], ca.root.Raw, ca.root.Raw, ca.root.Raw}, nil},

		"nothing":                  {nil, ErrCertificate},
		"words":                    {[][]byte{[]byte("words")}, ErrCertificate},
		"with bytes after it":      {[][]byte{append(slices.Clone(good[0]), 0), good[1]}, ErrCertificate},
		"without the one between":  {good[:1], ErrCertificate},
		"the other way round":      {[][]byte{good[1], good[0]}, ErrCertificate},
		"with a stranger's":        {[][]byte{good[0], good[1], stranger.root.Raw}, ErrCertificate},
		"with one twice":           {[][]byte{good[0], good[1], good[1]}, ErrCertificate},
		"one more":                 {[][]byte{good[0], good[1], ca.root.Raw, ca.root.Raw, ca.root.Raw, ca.root.Raw}, ErrCertificate},
		"with a root that ended":   {[][]byte{good[0], good[1], issue(t, &endedRoot, &endedRoot, ca.rootKey.Public(), ca.rootKey).Raw}, ErrCertificate},
		"from nobody known":        {[][]byte{issue(t, leaf(testNames), stranger.middle, key.Public(), stranger.middleKey).Raw, stranger.middle.Raw}, ErrCertificate},
		"over a weak key":          {[][]byte{issue(t, leaf(testNames), weakCA, key.Public(), weak).Raw, weakCA.Raw}, ErrCertificate},
		"another key":              {[][]byte{issue(t, leaf(testNames), ca.middle, newKey(t).Public(), ca.middleKey).Raw, ca.middle.Raw}, ErrCertificate},
		"a name less":              {made(func(c *x509.Certificate) { c.DNSNames = testNames[:1] }), ErrCertificate},
		"a name more":              {made(func(c *x509.Certificate) { c.DNSNames = append(slices.Clone(testNames), "x.example.com") }), ErrCertificate},
		"an address too":           {made(func(c *x509.Certificate) { c.IPAddresses = []net.IP{{192, 0, 2, 7}} }), ErrCertificate},
		"a mailbox too":            {made(func(c *x509.Certificate) { c.EmailAddresses = []string{"a@example.com"} }), ErrCertificate},
		"an address of a page too": {made(func(c *x509.Certificate) { c.URIs = []*url.URL{{Scheme: "https", Host: "example.com"}} }), ErrCertificate},
		"a kind of name Go passes over": {made(san(dns(testNames[0]), dns(testNames[1]),
			asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 8, Bytes: []byte{42, 3, 4}})), ErrCertificate},
		"another subject": {made(func(c *x509.Certificate) { c.Subject.CommonName = "x.example.com" }), ErrCertificate},
		"ended":           {made(func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }), ErrCertificate},
		"not begun":       {made(func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) }), ErrClock},
		"not begun, a name more": {made(func(c *x509.Certificate) {
			c.NotBefore, c.DNSNames = time.Now().Add(time.Hour), append(slices.Clone(testNames), "x.example.com")
		}), ErrCertificate},
		"not begun, from nobody known": {[][]byte{func() []byte {
			c := leaf(testNames)
			c.NotBefore = time.Now().Add(time.Hour)
			return issue(t, c, stranger.middle, key.Public(), stranger.middleKey).Raw
		}(), stranger.middle.Raw}, ErrCertificate},
		"an authority":           {made(func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = true, true }), ErrCertificate},
		"that may sign others":   {made(func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCertSign }), ErrCertificate},
		"for no signature":       {made(func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }), ErrCertificate},
		"for clients only":       {made(func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }), ErrCertificate},
		"for programs too":       {made(func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) }), ErrCertificate},
		"for anything":           {made(func(c *x509.Certificate) { c.ExtKeyUsage = nil }), ErrCertificate},
		"for a use nobody knows": {made(func(c *x509.Certificate) { c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3}} }), ErrCertificate},
	} {
		err := certificate(c.chain, public, testNames, roots, time.Now())
		if !errors.Is(err, c.want) || (err == nil) != (c.want == nil) {
			t.Errorf("%s: %v, want %v", what, err, c.want)
		}
	}
	if err := certificate(good, nil, testNames, roots, time.Now()); err == nil {
		t.Error("a certificate was taken without a key to compare")
	}
	if err := certificate(good, public, testNames, nil, time.Now()); err == nil {
		t.Error("a certificate was taken without roots, by those of this computer")
	}
	long := leaf(testNames)
	long.SerialNumber = big.NewInt(0).Lsh(big.NewInt(1), 100)
	if err := certificate([][]byte{issue(t, long, ca.middle, key.Public(), ca.middleKey).Raw, ca.middle.Raw}, public, testNames, roots, time.Now()); err != nil {
		t.Errorf("a long serial number: %v", err)
	}
}

// FuzzCertificateChain holds the check to what an authority can send: any bytes, and
// the certificate asked for with one byte changed anywhere in its chain. The
// certificates are made anew by each of the fuzzer's processes, so what is changed
// is each one's own.
func FuzzCertificateChain(f *testing.F) {
	ca, key := newCA(f), newKey(f)
	roots, _ := ca.roots()
	good := issue(f, leaf(testNames), ca.middle, key.Public(), ca.middleKey)
	now := time.Now()
	check := func(chain ...[]byte) error {
		return certificate(chain, good.RawSubjectPublicKeyInfo, testNames, roots, now)
	}
	f.Add(newCA(f).middle.Raw, uint16(0), byte(1)) // of the same name, from somebody else
	f.Add([]byte("words"), uint16(200), byte(0x80))
	f.Add([]byte{0x30, 0x80}, uint16(400), byte(0x20))
	f.Fuzz(func(t *testing.T, any []byte, at uint16, change byte) {
		if check(good.Raw, ca.middle.Raw) != nil {
			t.Fatal("the certificate asked for was refused")
		}
		if bytes.Equal(any, good.Raw) || bytes.Equal(any, ca.middle.Raw) {
			return
		}
		for _, chain := range [][][]byte{{any, ca.middle.Raw}, {any}, {good.Raw, any}} {
			if err := check(chain...); !errors.Is(err, ErrCertificate) {
				t.Errorf("another chain was taken, or refused with %v: %x", err, any)
			}
		}
		if change == 0 {
			return
		}
		both := append(slices.Clone(good.Raw), ca.middle.Raw...)
		both[int(at)%len(both)] ^= change
		if err := check(both[:len(good.Raw)], both[len(good.Raw):]); !errors.Is(err, ErrCertificate) {
			t.Errorf("with byte %d changed by %x: %v", int(at)%len(both), change, err)
		}
	})
}
