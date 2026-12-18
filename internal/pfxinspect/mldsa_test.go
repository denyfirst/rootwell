package pfxinspect

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/pfxfixture"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// mldsaExpandedKeyBytes is the length of an expanded ML-DSA-65 private key
// (FIPS 204).
const mldsaExpandedKeyBytes = 4032

// mldsaBoth rewrites Go's seed-only ML-DSA PKCS#8 key into the "both" form of
// RFC 9881, the seed and the expanded key, which OpenSSL writes into a PFX by
// default. go-pkcs12 keeps only the seed, so the expanded half is filler of
// the right length.
func mldsaBoth(t *testing.T, seedOnly []byte) []byte {
	t.Helper()
	var key struct {
		Version    int
		Algorithm  asn1.RawValue
		PrivateKey []byte
	}
	if rest, err := asn1.Unmarshal(seedOnly, &key); err != nil || len(rest) != 0 {
		t.Fatalf("Go's ML-DSA PKCS#8 key did not parse: %v", err)
	}
	var seed asn1.RawValue
	if rest, err := asn1.Unmarshal(key.PrivateKey, &seed); err != nil || len(rest) != 0 || seed.Class != asn1.ClassContextSpecific || seed.Tag != 0 || len(seed.Bytes) != 32 {
		t.Fatalf("Go's ML-DSA key is not in the seed-only form: %v", err)
	}
	both, err := asn1.Marshal(struct{ Seed, Expanded []byte }{seed.Bytes, make([]byte, mldsaExpandedKeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	key.PrivateKey = both
	out, err := asn1.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A PFX holding an ML-DSA key is refused as contents in both forms a PFX
// carries one: the seed-only form, which Go reads, and the form OpenSSL
// writes, which go-pkcs12 reads since v0.8.0 (ADR 0107). Rootwell opens RSA
// and ECDSA keys only, through the bag lister and through the chain reader a
// Windows key attribute sends the file to.
func TestInspectRefusesMLDSAKeyInEitherForm(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Hour)
	issuerTemplate := &x509.Certificate{SerialNumber: big.NewInt(92), Subject: pkix.Name{CommonName: "Synthetic ML-DSA Issuing CA"}, NotBefore: now, NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate, issuerKey.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(93), Subject: pkix.Name{CommonName: "pfx-mldsa.test"}, DNSNames: []string{"pfx-mldsa.test"}, NotBefore: now, NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	seedOnly, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	modern := pfxfixture.Modern()
	for form, plain := range map[string][]byte{"seed only": seedOnly, "seed and expanded key": mldsaBoth(t, seedOnly)} {
		for layout, attributes := range map[string][]pfxfixture.Attribute{
			"OpenSSL":             {pfxfixture.LocalKeyID(t)},
			"Windows machine key": {pfxfixture.LocalKeyID(t), pfxfixture.Attr(pfxfixture.OIDMachineKeySet)},
		} {
			name := form + ", " + layout
			spec := pfxfixture.OpenSSL(t, leaf, issuer, key, testPassword, modern, oidSHA256)
			spec.Safes[1].Bags = []pfxfixture.Bag{spec.RawKeyBag(t, plain, modern, attributes...)}
			data := spec.Build(t)

			// The fixture is a real ML-DSA PFX: the pinned decoder returns
			// this key and this leaf.
			decoded, decodedLeaf, _, err := pkcs12.DecodeChain(data, testPassword)
			if got, ok := decoded.(*mldsa.PrivateKey); err != nil || !ok || !got.Equal(key) || decodedLeaf == nil || !decodedLeaf.Equal(leaf) {
				t.Fatalf("%s: the pinned decoder did not read the ML-DSA key: %v", name, err)
			}

			if err := Preflight(data); err != nil {
				t.Fatalf("%s: the visible layout should pass: %v", name, err)
			}
			if _, err := Inspect(data, testPassword); !errors.Is(err, ErrInvalid) || Code(err) != "contents" {
				t.Fatalf("%s: an ML-DSA key was not refused as contents: %v", name, err)
			}
			lent := false
			err = Open(data, testPassword, func(Result, crypto.Signer) error {
				lent = true
				return nil
			})
			if lent || !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s: Open lent an ML-DSA key or did not refuse it: %v", name, err)
			}
		}
	}
}
