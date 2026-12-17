package certinspect

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/limits"
)

// modulus is an odd number of exactly bits bits: the public half of an RSA
// key that never had a private half, so a test makes one of any size at once.
func modulus(bits int) *big.Int {
	n := new(big.Int).SetBit(new(big.Int), bits-1, 1)
	return n.SetBit(n, 0, 1)
}

// keySizeCertificate is a certificate for an RSA key of exactly bits bits,
// signed by a small ECDSA key.
func keySizeCertificate(t testing.TB, bits int) []byte {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "key-size.example"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &rsa.PublicKey{N: modulus(bits), E: 65537}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// keySizeRequest is a certificate request for an RSA key of exactly bits
// bits. Its signature is zeros: reading a request never checks it, so a
// refusal of the large one is the size limit and nothing else.
func keySizeRequest(t testing.TB, bits int) []byte {
	t.Helper()
	subject, err := asn1.Marshal(pkix.Name{CommonName: "key-size.example"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: modulus(bits), E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	type info struct {
		Version    int
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Attributes []asn1.RawValue `asn1:"tag:0"`
	}
	type request struct {
		Info      info
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	der, err := asn1.Marshal(request{
		Info:      info{Subject: asn1.RawValue{FullBytes: subject}, PublicKey: asn1.RawValue{FullBytes: public}},
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, Parameters: asn1.NullRawValue},
		Signature: asn1.BitString{Bytes: make([]byte, (bits+7)/8), BitLength: 8 * ((bits + 7) / 8)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestACertificateWhoseRSAKeyIsTooLargeIsRefusedWhereEveryCertificateIsRead(t *testing.T) {
	for _, bits := range []int{2048, 4096, limits.MaxRSAKeyBits} {
		der := keySizeCertificate(t, bits)
		if _, err := ParseDER(der); err != nil {
			t.Fatalf("%d bits: ParseDER refused a key Rootwell reads: %v", bits, err)
		}
		for name, input := range map[string][]byte{"DER": der, "PEM": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})} {
			result, err := Inspect(input)
			if err != nil || result.PublicKeyBits != bits {
				t.Fatalf("%d bits, %s: Inspect = %d bits, %v", bits, name, result.PublicKeyBits, err)
			}
		}
	}
	for _, bits := range []int{limits.MaxRSAKeyBits + 1, 4 * limits.MaxRSAKeyBits, 65536} {
		der := keySizeCertificate(t, bits)
		if c, err := ParseDER(der); c != nil || !errors.Is(err, ErrKeyTooLarge) {
			t.Fatalf("%d bits: ParseDER = %v, %v; want ErrKeyTooLarge and no certificate", bits, c, err)
		}
		for name, input := range map[string][]byte{"DER": der, "PEM": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})} {
			if c, _, err := Parse(input); c != nil || !errors.Is(err, ErrKeyTooLarge) {
				t.Fatalf("%d bits, %s: Parse = %v; want ErrKeyTooLarge", bits, name, err)
			}
			if _, err := Inspect(input); !errors.Is(err, ErrKeyTooLarge) {
				t.Fatalf("%d bits, %s: Inspect = %v; want ErrKeyTooLarge", bits, name, err)
			}
		}
	}
}

func TestARequestWhoseRSAKeyIsTooLargeIsRefusedBeforeItsSignature(t *testing.T) {
	small, err := ParseRequestDER(keySizeRequest(t, 2048))
	if err != nil {
		t.Fatalf("a request for a 2048-bit key was refused: %v", err)
	}
	if small.CheckSignature() == nil {
		t.Fatal("the fixture's zero signature verified")
	}
	if _, err := ParseRequestDER(keySizeRequest(t, limits.MaxRSAKeyBits)); err != nil {
		t.Fatalf("a request for the largest key Rootwell reads was refused: %v", err)
	}
	for _, bits := range []int{limits.MaxRSAKeyBits + 1, 65536} {
		if r, err := ParseRequestDER(keySizeRequest(t, bits)); r != nil || !errors.Is(err, ErrKeyTooLarge) {
			t.Fatalf("%d bits: ParseRequestDER = %v, %v; want ErrKeyTooLarge and no request", bits, r, err)
		}
	}
	if _, err := ParseRequestDER([]byte("not a request")); err == nil || errors.Is(err, ErrKeyTooLarge) {
		t.Fatalf("a damaged request = %v; want a parse error", err)
	}
}

func TestOnlyRSAKeysHaveASizeToLimit(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]any{"P-521": &ecdsaKey.PublicKey, "RSA at the limit": &rsa.PublicKey{N: modulus(limits.MaxRSAKeyBits), E: 65537}} {
		if !keyFits(key) {
			t.Fatalf("%s: refused", name)
		}
	}
	for name, key := range map[string]any{"over the limit": &rsa.PublicKey{N: modulus(limits.MaxRSAKeyBits + 1), E: 65537}, "no modulus": &rsa.PublicKey{E: 65537}, "nil": (*rsa.PublicKey)(nil)} {
		if keyFits(key) {
			t.Fatalf("%s: accepted", name)
		}
	}
}
