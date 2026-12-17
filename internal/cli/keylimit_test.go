package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/limits"
)

func TestInspectNamesAnRSAKeyTooLargeToRead(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n := new(big.Int).SetBit(new(big.Int), limits.MaxRSAKeyBits, 1)
	n.SetBit(n, 0, 1)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "key-size.example"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &rsa.PublicKey{N: n, E: 65537}, signer)
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/large-key.der"
	if err := os.WriteFile(path, der, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if got := Run([]string{"inspect", path}, &stdout, &stderr); got != ExitFailure || stdout.Len() != 0 ||
		stderr.String() != "certificate RSA key exceeds 8192-bit limit\n" {
		t.Fatalf("Run() = %d, stdout %q, stderr %q", got, stdout.String(), stderr.String())
	}
}
