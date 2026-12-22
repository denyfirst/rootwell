package keymatch

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"

	"github.com/denyfirst/rootwell/internal/limits"
)

// rsaPrivateNumbers has the fields, and the optional ones, of the structure
// crypto/x509 reads an RSA private key into, so the numbers measured here are
// the numbers it would calculate with.
type rsaPrivateNumbers struct {
	Version          int
	N                *big.Int
	E                int
	D                *big.Int
	P                *big.Int
	Q                *big.Int
	Dp               *big.Int         `asn1:"optional"`
	Dq               *big.Int         `asn1:"optional"`
	Qinv             *big.Int         `asn1:"optional"`
	AdditionalPrimes []rsaExtraFactor `asn1:"optional,omitempty"`
}

type rsaExtraFactor struct{ Prime, Exp, Coeff *big.Int }

// maxExtraPrimes is how many primes a key may have besides P and Q. OpenSSL
// makes keys of at most five in all, and only of 8,192 bits or more.
const maxExtraPrimes = 3

// pkcs8Outer is what crypto/x509 reads of a PKCS#8 key: like it, this ignores
// the attributes that may follow.
type pkcs8Outer struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// CheckPKCS1Size refuses an RSA private key with any number longer than
// limits.MaxRSAKeyBits, before anything calculates with it. Reading the key
// with crypto/x509 checks its numbers against each other, which takes the
// square of their length or more, and a small modulus may come with factors
// of any size, so each number is measured. What cannot be read is refused
// too, as crypto/x509 refuses it: nothing unmeasured passes.
//
// A key must have all of its numbers. crypto/x509 also reads one without its
// CRT values, and calculates them, which takes the cube of the length of P:
// seconds for a key within the limit. Every tool writes them.
func CheckPKCS1Size(der []byte) error {
	if err := validatePKCS1Structure(der); err != nil {
		return err
	}
	var key rsaPrivateNumbers
	rest, err := asn1.Unmarshal(der, &key)
	numbers := []*big.Int{key.N, key.D, key.P, key.Q, key.Dp, key.Dq, key.Qinv}
	for _, factor := range key.AdditionalPrimes {
		numbers = append(numbers, factor.Prime, factor.Exp, factor.Coeff)
	}
	largest := 0
	for _, number := range numbers {
		if number != nil {
			largest = max(largest, number.BitLen())
			clear(number.Bits())
		}
	}
	switch {
	case err != nil || len(rest) != 0 || len(key.AdditionalPrimes) > maxExtraPrimes:
		return ErrInvalidPrivateKey
	case largest > limits.MaxRSAKeyBits:
		return ErrPrivateKeyResourceLimit
	}
	return nil
}

// CheckPKCS8Size is CheckPKCS1Size for a PKCS#8 key. Keys of the other kinds
// have sizes their curve fixes.
func CheckPKCS8Size(der []byte) error {
	var outer pkcs8Outer
	_, err := asn1.Unmarshal(der, &outer)
	defer clear(outer.PrivateKey)
	if err != nil {
		return ErrInvalidPrivateKey
	}
	if !outer.Algorithm.Algorithm.Equal(rsaEncryptionOID) {
		return nil
	}
	return CheckPKCS1Size(outer.PrivateKey)
}
