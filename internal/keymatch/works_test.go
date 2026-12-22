package keymatch

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
)

// primesKey is an RSA key of the given primes and exponent, as a file. It is a
// working key only when they belong together.
func primesKey(t testing.TB, n, d *big.Int, primes ...*big.Int) []byte {
	t.Helper()
	one := big.NewInt(1)
	less := func(prime *big.Int) *big.Int { return new(big.Int).Sub(prime, one) }
	inverse := func(value, prime *big.Int) *big.Int {
		if out := new(big.Int).ModInverse(value, prime); out != nil && out.Sign() > 0 {
			return out
		}
		return one
	}
	remainder := func(prime *big.Int) *big.Int {
		if less(prime).Sign() == 0 {
			return one
		}
		if out := new(big.Int).Mod(d, less(prime)); out.Sign() > 0 {
			return out
		}
		return one
	}
	key := rsaPrivateNumbers{N: n, E: 65537, D: d, P: primes[0], Q: primes[1],
		Dp: remainder(primes[0]), Dq: remainder(primes[1]), Qinv: inverse(primes[1], primes[0])}
	product := new(big.Int).Mul(primes[0], primes[1])
	for _, prime := range primes[2:] {
		key.Version = 1
		key.AdditionalPrimes = append(key.AdditionalPrimes, rsaExtraFactor{prime, remainder(prime), inverse(product, prime)})
		product.Mul(product, prime)
	}
	return marshal(t, key)
}

// Go reads an RSA key of three primes without comparing them, or the private
// exponent, with the modulus. A key written for the public key of somebody
// else's certificate must not count as its key.
func TestAMadeUpKeyOfThreePrimesDoesNotMatch(t *testing.T) {
	primes := make([]*big.Int, 3)
	n, totient, one := big.NewInt(1), big.NewInt(1), big.NewInt(1)
	for i := range primes {
		prime, err := rand.Prime(rand.Reader, 684)
		if err != nil {
			t.Fatal(err)
		}
		primes[i] = prime
		n.Mul(n, prime)
		totient.Mul(totient, new(big.Int).Sub(prime, one))
	}
	d := new(big.Int).ModInverse(big.NewInt(65537), totient)
	if d == nil {
		t.Skip("65537 divides the totient of these primes")
	}
	parsed, err := x509.ParsePKCS1PrivateKey(primesKey(t, n, d, primes...))
	if err != nil {
		t.Fatalf("a working key of three primes: %v", err)
	}
	certificate := testCertificate(t, parsed)
	match := func(key []byte) (Result, error, error) {
		result, err := Match(certificate, key)
		return result, err, WithMatchedKey(certificate, key, func(*x509.Certificate, any) error { return nil })
	}
	if result, err, lent := match(primesKey(t, n, d, primes...)); err != nil || !result.Match || lent != nil {
		t.Fatalf("a working key of three primes: %v, matched %v, lent %v", err, result.Match, lent)
	}
	other := new(big.Int).Add(d, big.NewInt(2))
	for name, key := range map[string][]byte{
		"small primes":                    primesKey(t, n, big.NewInt(65537), big.NewInt(3), big.NewInt(5), big.NewInt(7)),
		"the modulus as a prime":          primesKey(t, n, big.NewInt(65537), n, one, one),
		"right primes, another exponent":  primesKey(t, n, other, primes...),
		"one prime of another key":        primesKey(t, n, d, primes[0], primes[1], new(big.Int).Add(primes[2], big.NewInt(2))),
		"two factors and a one, exponent": primesKey(t, n, other, new(big.Int).Mul(primes[0], primes[1]), primes[2], one),
	} {
		_, readable := x509.ParsePKCS1PrivateKey(key)
		if result, err, lent := match(key); !errors.Is(err, ErrInvalidPrivateKey) || result.Match || !errors.Is(lent, ErrInvalidPrivateKey) {
			t.Errorf("%s (crypto/x509 reads it: %v): %v, matched %v, lent %v", name, readable == nil, err, result.Match, lent)
		}
		if inner := inPKCS8(t, key); readable == nil {
			if result, err, _ := match(inner); !errors.Is(err, ErrInvalidPrivateKey) || result.Match {
				t.Errorf("%s in PKCS#8: %v, matched %v", name, err, result.Match)
			}
		}
	}
	// A key that belongs to another certificate is still only a mismatch.
	stranger, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if result, err, lent := match(x509.MarshalPKCS1PrivateKey(stranger)); err != nil || result.Match || !errors.Is(lent, ErrKeyMismatch) {
		t.Errorf("another key: %v, matched %v, lent %v", err, result.Match, lent)
	}
}
