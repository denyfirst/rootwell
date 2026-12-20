package pfxinspect

import (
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
