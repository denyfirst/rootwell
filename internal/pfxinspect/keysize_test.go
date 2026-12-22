package pfxinspect

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"

	"github.com/denyfirst/rootwell/internal/limits"
	"github.com/denyfirst/rootwell/internal/pfxfixture"
)

// largeValidKey is a whole, working RSA key of 8,676 bits, made at once: its
// factors are the Mersenne primes 2^4253-1 and 2^4423-1.
func largeValidKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	one := big.NewInt(1)
	prime := func(exponent uint) *big.Int { return new(big.Int).Sub(new(big.Int).Lsh(one, exponent), one) }
	p, q := prime(4253), prime(4423)
	totient := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	key := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).Mul(p, q), E: 65537}, Primes: []*big.Int{p, q}}
	key.D = new(big.Int).ModInverse(big.NewInt(65537), totient)
	if key.D == nil {
		t.Fatal("the exponent has no inverse")
	}
	key.Precompute()
	if err := key.Validate(); err != nil || key.N.BitLen() <= limits.MaxRSAKeyBits {
		t.Fatalf("the fixture is no large key: %d bits, %v", key.N.BitLen(), err)
	}
	return key
}

// A key that could be large enough to cost the decoder more than a moment is
// refused before the password, by the length it takes in the file.
func TestAKeyBagTooLongIsRefusedBeforeThePassword(t *testing.T) {
	c := newChain(t, false)
	for _, p := range []pfxfixture.Protection{pfxfixture.Modern(), pfxfixture.DES()} {
		build := func(plain int) []byte {
			spec := pfxfixture.OpenSSL(t, c.leaf, c.issuer, c.key, testPassword, p, pfxfixture.OIDSHA256)
			spec.Safes[1].Bags = []pfxfixture.Bag{spec.RawKeyBag(t, make([]byte, plain), p, pfxfixture.LocalKeyID(t))}
			return spec.Build(t)
		}
		// One byte under the limit, padded, fills it.
		if err := Preflight(build(maxKeyBytes - 1)); err != nil {
			t.Fatalf("a key of exactly the limit: %v", err)
		}
		for _, size := range []int{maxKeyBytes, 125_000, 900_000} {
			data := build(size)
			for name, err := range map[string]error{
				"Preflight": Preflight(data),
				"Inspect":   func() error { _, err := Inspect(data, testPassword); return err }(),
				"no password": func() error {
					_, err := Inspect(data, "another password")
					return err
				}(),
			} {
				if !errors.Is(err, ErrKeyTooLarge) || !errors.Is(err, ErrUnsupported) || Code(err) != "key-too-large" {
					t.Errorf("%d bytes, %s: %v", size, name, err)
				}
			}
		}
	}
}

// The limit is what the documents say, in bytes of the file.
func TestAKeyBagHoldsEightKiB(t *testing.T) {
	c := newChain(t, false)
	build := func(plain int) []byte {
		p := pfxfixture.Modern()
		spec := pfxfixture.OpenSSL(t, c.leaf, c.issuer, c.key, testPassword, p, pfxfixture.OIDSHA256)
		spec.Safes[1].Bags = []pfxfixture.Bag{spec.RawKeyBag(t, make([]byte, plain), p, pfxfixture.LocalKeyID(t))}
		return spec.Build(t)
	}
	if err := Preflight(build(8191)); err != nil {
		t.Errorf("a key of 8,192 bytes with its padding: %v", err)
	}
	if err := Preflight(build(8192)); !errors.Is(err, ErrKeyTooLarge) {
		t.Errorf("a key of 8,208 bytes with its padding: %v", err)
	}
}

// A certificate in a PFX that lists too much or has a key too large is named,
// not called contents that do not fit, by both of the decoder's readers.
func TestACertificateTooCostlyInAPFXIsNamed(t *testing.T) {
	c := newChain(t, false)
	issue := func(serial int64, public any, extensions ...pkix.Extension) *x509.Certificate {
		signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "costly.test"},
			NotBefore: c.leaf.NotBefore, NotAfter: c.leaf.NotAfter, ExtraExtensions: extensions}
		der, err := x509.CreateCertificate(rand.Reader, template, template, public, signer)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	names, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: bytes.Repeat([]byte{0x82, 0}, 20_000)})
	if err != nil {
		t.Fatal(err)
	}
	modulus := new(big.Int).SetBit(new(big.Int), limits.MaxRSAKeyBits, 1)
	modulus.SetBit(modulus, 0, 1)
	for _, costly := range []struct {
		name, code string
		want       error
		extra      *x509.Certificate
	}{
		{"names", "certificate-value-limit", ErrTooManyValues, issue(92, c.issuer.PublicKey, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: names})},
		{"key", "certificate-key-too-large", ErrCertificateKeyTooLarge, issue(93, &rsa.PublicKey{N: modulus, E: 65537})},
	} {
		plain := pfxfixture.OpenSSL(t, c.leaf, costly.extra, c.key, testPassword, pfxfixture.Modern(), pfxfixture.OIDSHA256)
		windows := pfxfixture.Windows(t, c.leaf, costly.extra, c.key, testPassword, pfxfixture.LocalKeyID(t), pfxfixture.Attr(pfxfixture.OIDMachineKeySet))
		for reader, spec := range map[string]pfxfixture.Spec{"strict lister": plain, "Windows attributes": windows} {
			_, err := Inspect(spec.Build(t), testPassword)
			if !errors.Is(err, costly.want) || !errors.Is(err, ErrInvalid) || Code(err) != costly.code {
				t.Errorf("%s, %s: %v, %q", costly.name, reader, err, Code(err))
			}
		}
	}
}

// A key over 8,192 bits that is short enough to be decoded is refused for
// its size all the same, by both of the decoder's readers.
func TestAKeyJustTooLargeIsNamedAfterThePassword(t *testing.T) {
	c := newChain(t, false)
	large := largeValidKey(t)
	plain := pfxfixture.OpenSSL(t, c.leaf, c.issuer, large, testPassword, pfxfixture.Modern(), pfxfixture.OIDSHA256)
	// The strict lister cannot name this attribute, so DecodeChain reads it.
	windows := pfxfixture.Windows(t, c.leaf, c.issuer, large, testPassword, pfxfixture.LocalKeyID(t), pfxfixture.Attr(pfxfixture.OIDMachineKeySet))
	for name, spec := range map[string]pfxfixture.Spec{"strict lister": plain, "Windows attributes": windows} {
		data := spec.Build(t)
		if err := Preflight(data); err != nil {
			t.Fatalf("%s: the key does not reach the decoder: %v", name, err)
		}
		if _, err := Inspect(data, testPassword); !errors.Is(err, ErrKeyTooLarge) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := Inspect(data, "another password"); !errors.Is(err, ErrWrongPassword) {
			t.Errorf("%s, wrong password: %v", name, err)
		}
	}
}

// The largest key read must fit well inside the limit, with room for the
// attributes some tools add.
func TestTheLargestKeyFitsItsBag(t *testing.T) {
	number := func(bits int) *big.Int {
		n := new(big.Int).SetBit(new(big.Int), bits-1, 1)
		return n.SetBit(n, 0, 1)
	}
	whole, half := number(limits.MaxRSAKeyBits), number(limits.MaxRSAKeyBits/2)
	pkcs1, err := asn1.Marshal(struct {
		Version             int
		N                   *big.Int
		E                   int
		D, P, Q, Dp, Dq, Qi *big.Int
	}{0, whole, 65537, whole, half, half, half, half, half})
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, Parameters: asn1.NullRawValue}, pkcs1})
	if err != nil {
		t.Fatal(err)
	}
	if len(pkcs8) > maxKeyBytes*3/5 {
		t.Fatalf("a key of %d bits takes %d of %d bytes", limits.MaxRSAKeyBits, len(pkcs8), maxKeyBytes)
	}
	if _, err := x509.ParsePKCS8PrivateKey(pkcs8); err == nil {
		t.Fatal("the fixture is a real key")
	}
}

// A key of three primes written for the public key of a certificate reads as a
// key, and signs nothing. A PFX that holds one is not opened as if it did.
func TestAPFXWithAMadeUpKeyIsRefused(t *testing.T) {
	c := newChain(t, true)
	n := c.key.Public().(*rsa.PublicKey).N
	small := func(value int64) *big.Int { return big.NewInt(value) }
	pkcs1, err := asn1.Marshal(struct {
		Version             int
		N                   *big.Int
		E                   int
		D, P, Q, Dp, Dq, Qi *big.Int
		More                []struct{ Prime, Exp, Coeff *big.Int }
	}{1, n, 65537, small(65537), small(3), small(5), small(1), small(1), small(2), []struct{ Prime, Exp, Coeff *big.Int }{{small(7), small(5), small(1)}}})
	if err != nil {
		t.Fatal(err)
	}
	made, err := x509.ParsePKCS1PrivateKey(pkcs1)
	if err != nil {
		t.Fatalf("crypto/x509 no longer reads such a key: %v", err)
	}
	plain := pfxfixture.OpenSSL(t, c.leaf, c.issuer, made, testPassword, pfxfixture.Modern(), pfxfixture.OIDSHA256)
	windows := pfxfixture.Windows(t, c.leaf, c.issuer, made, testPassword, pfxfixture.LocalKeyID(t), pfxfixture.Attr(pfxfixture.OIDMachineKeySet))
	for name, spec := range map[string]pfxfixture.Spec{"strict lister": plain, "Windows attributes": windows} {
		if err := Open(spec.Build(t), testPassword, func(Result, crypto.Signer) error { t.Errorf("%s: lent", name); return nil }); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
