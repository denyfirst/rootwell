package browserinspect

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/limits"
)

func TestProcessNamesAnRSAKeyTooLargeToRead(t *testing.T) {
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
	var response Response
	if err := json.Unmarshal([]byte(Process(der, now)), &response); err != nil {
		t.Fatal(err)
	}
	if response.OK || response.Result != nil || response.Error == nil || response.Error.Code != ErrorKeyTooLarge ||
		!strings.Contains(response.Error.Message, "8,192 bits") {
		t.Fatalf("Process() = %#v; want the key-too-large refusal", response)
	}
}
