package fileformat

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/keymatch"
	"github.com/denyfirst/rootwell/internal/limits"
)

// largePrivateKey is an RSA key in PKCS#1 and in PKCS#8 with a modulus of
// 2,048 bits and one factor of size bits. It is no key: whoever calculates
// with it refuses it afterwards.
func largePrivateKey(t testing.TB, size int) (pkcs1, pkcs8 []byte) {
	t.Helper()
	number := func(bits int) *big.Int {
		n := new(big.Int).SetBit(new(big.Int), bits-1, 1)
		return n.SetBit(n, 0, 1)
	}
	one := big.NewInt(1)
	pkcs1, err := asn1.Marshal(struct {
		Version             int
		N                   *big.Int
		E                   int
		D, P, Q, Dp, Dq, Qi *big.Int
	}{0, number(2048), 65537, one, number(size), one, one, one, one})
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err = asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, Parameters: asn1.NullRawValue}, pkcs1})
	if err != nil {
		t.Fatal(err)
	}
	return pkcs1, pkcs8
}

// manyNames is a certificate that lists n names.
func manyNames(t testing.TB, n int) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	names, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: bytes.Repeat([]byte{0x82, 1, 'a'}, n)})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "names.example"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: names}}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestSplitNamesACertificateWithTooManyValues(t *testing.T) {
	good := newMaterial(t).leaf
	for n, want := range map[int]error{limits.MaxMetadataValues - 1: nil, limits.MaxMetadataValues: ErrTooManyValues, 100_000: ErrTooManyValues} {
		der := manyNames(t, n)
		for name, input := range map[string][]byte{"DER": der, "PEM": block("CERTIFICATE", der), "P7B": p7b(t, der), "P7B in PEM": block("PKCS7", p7b(t, der)),
			"after a good one": join(block("CERTIFICATE", good), block("CERTIFICATE", der))} {
			parts, err := Split(input)
			if !errors.Is(err, want) || (err == nil) != (want == nil) || (err != nil && parts.Certificates != nil) {
				t.Errorf("%d names, %s: %v", n, name, err)
			}
		}
	}
}

// A key too large is named by the reader that meets it, never called a file
// Rootwell does not know or a wrong password.
func TestAPrivateKeyTooLargeIsNamed(t *testing.T) {
	for _, size := range []int{limits.MaxRSAKeyBits + 1, 200_000} {
		pkcs1, pkcs8 := largePrivateKey(t, size)
		for name, input := range map[string][]byte{"PKCS#1": pkcs1, "PKCS#8": pkcs8} {
			if parts, err := Split(input); !errors.Is(err, ErrPrivateKeyTooLarge) || parts.Key != nil {
				t.Errorf("%d bits, %s DER: %v", size, name, err)
			}
		}
		// A PEM key is handed on unread; the strict reader measures it.
		for kind, der := range map[string][]byte{"RSA PRIVATE KEY": pkcs1, "PRIVATE KEY": pkcs8} {
			key, _, err := Key(block(kind, der), nil)
			if err != nil {
				t.Fatalf("%d bits, %s: %v", size, kind, err)
			}
			if err := keymatch.WithPrivateKey(key, func(any, keymatch.Encoding) error { return nil }); !errors.Is(err, keymatch.ErrPrivateKeyResourceLimit) {
				t.Errorf("%d bits, %s PEM: %v", size, kind, err)
			}
		}
		//lint:ignore SA1019 Test fixture only: the old format, which Rootwell reads and never writes.
		old, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", pkcs1, []byte(keyPassword), x509.PEMCipherAES256)
		if err != nil {
			t.Fatal(err)
		}
		locked := pem.EncodeToMemory(old)
		if key, err := Unlock(locked, []byte(keyPassword)); !errors.Is(err, ErrPrivateKeyTooLarge) || key != nil {
			t.Errorf("%d bits: Unlock = %v", size, err)
		}
		if key, _, err := Key(locked, []byte(keyPassword)); !errors.Is(err, ErrPrivateKeyTooLarge) || len(key) != 0 {
			t.Errorf("%d bits: Key = %v", size, err)
		}
		if _, err := Unlock(locked, []byte("another password")); errors.Is(err, ErrPrivateKeyTooLarge) || err == nil {
			t.Errorf("%d bits, wrong password: %v", size, err)
		}
	}
}
