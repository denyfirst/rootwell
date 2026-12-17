package fileformat

import (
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

	"github.com/denyfirst/rootwell/internal/limits"
)

// keySizeCertificate is a certificate for an RSA key of exactly bits bits,
// whose private half never existed, signed by a small ECDSA key.
func keySizeCertificate(t testing.TB, bits int) []byte {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n := new(big.Int).SetBit(new(big.Int), bits-1, 1)
	n.SetBit(n, 0, 1)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(int64(bits)), Subject: pkix.Name{CommonName: "key-size.example"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &rsa.PublicKey{N: n, E: 65537}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestSplitNamesACertificateWhoseRSAKeyIsTooLarge(t *testing.T) {
	fits, large := keySizeCertificate(t, limits.MaxRSAKeyBits), keySizeCertificate(t, limits.MaxRSAKeyBits+1)
	forms := func(der []byte) map[string][]byte {
		return map[string][]byte{
			"DER":              der,
			"PEM":              block("CERTIFICATE", der),
			"P7B":              p7b(t, der),
			"P7B in PEM":       block("PKCS7", p7b(t, der)),
			"after a good one": join(block("CERTIFICATE", fits), block("CERTIFICATE", der)),
		}
	}
	for name, input := range forms(fits) {
		parts, err := Split(input)
		if err != nil || parts.Count == 0 {
			t.Fatalf("the largest RSA key Rootwell reads, %s: %v", name, err)
		}
	}
	for name, input := range forms(large) {
		if _, err := Split(input); !errors.Is(err, ErrKeyTooLarge) {
			t.Fatalf("one bit over the limit, %s: Split = %v; want ErrKeyTooLarge", name, err)
		}
	}
}
