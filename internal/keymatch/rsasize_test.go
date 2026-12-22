package keymatch

import (
	"bytes"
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

	"github.com/denyfirst/rootwell/internal/limits"
)

// number is an odd number of exactly bits bits.
func number(bits int) *big.Int {
	n := new(big.Int).SetBit(new(big.Int), bits-1, 1)
	return n.SetBit(n, 0, 1)
}

// numbers is the structure of an RSA key whose numbers are all exactly bits
// bits long. It is no key: crypto/x509 refuses it once it has calculated.
func numbers(bits int) rsaPrivateNumbers {
	return rsaPrivateNumbers{N: number(bits), E: 65537, D: number(bits), P: number(bits), Q: number(bits), Dp: number(bits), Dq: number(bits), Qinv: number(bits)}
}

func marshal(t testing.TB, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func inPKCS8(t testing.TB, pkcs1 []byte) []byte {
	t.Helper()
	return marshal(t, pkcs8Outer{Algorithm: pkix.AlgorithmIdentifier{Algorithm: rsaEncryptionOID, Parameters: asn1.NullRawValue}, PrivateKey: pkcs1})
}

// Every number is measured, not only the modulus: a key with a modulus of
// 2,048 bits and two factors of 240,000 kept crypto/x509 busy for 2.3 s.
func TestEveryNumberOfAnRSAKeyIsMeasured(t *testing.T) {
	if err := CheckPKCS1Size(marshal(t, numbers(limits.MaxRSAKeyBits))); err != nil {
		t.Fatalf("numbers of exactly %d bits were refused: %v", limits.MaxRSAKeyBits, err)
	}
	over := number(limits.MaxRSAKeyBits + 1)
	for name, change := range map[string]func(*rsaPrivateNumbers){
		"N":            func(k *rsaPrivateNumbers) { k.N = over },
		"D":            func(k *rsaPrivateNumbers) { k.D = over },
		"P":            func(k *rsaPrivateNumbers) { k.P = over },
		"Q":            func(k *rsaPrivateNumbers) { k.Q = over },
		"Dp":           func(k *rsaPrivateNumbers) { k.Dp = over },
		"Dq":           func(k *rsaPrivateNumbers) { k.Dq = over },
		"Qinv":         func(k *rsaPrivateNumbers) { k.Qinv = over },
		"a negative P": func(k *rsaPrivateNumbers) { k.P = new(big.Int).Neg(over) },
		"another prime": func(k *rsaPrivateNumbers) {
			k.Version, k.AdditionalPrimes = 1, []rsaExtraFactor{{over, number(9), number(9)}}
		},
		"its exponent": func(k *rsaPrivateNumbers) {
			k.Version, k.AdditionalPrimes = 1, []rsaExtraFactor{{number(9), over, number(9)}}
		},
		"its coefficient": func(k *rsaPrivateNumbers) {
			k.Version, k.AdditionalPrimes = 1, []rsaExtraFactor{{number(9), number(9), over}}
		},
		"the last of many": func(k *rsaPrivateNumbers) {
			k.Version, k.AdditionalPrimes = 1, []rsaExtraFactor{{number(9), number(9), number(9)}, {over, number(9), number(9)}}
		},
		"P and Q, 240,000": func(k *rsaPrivateNumbers) { k.P, k.Q = number(240_000), number(240_000) },
	} {
		key := numbers(2048)
		change(&key)
		pkcs1 := marshal(t, key)
		pkcs8 := inPKCS8(t, pkcs1)
		if err := CheckPKCS1Size(pkcs1); !errors.Is(err, ErrPrivateKeyResourceLimit) {
			t.Errorf("%s: CheckPKCS1Size = %v", name, err)
		}
		if err := CheckPKCS8Size(pkcs8); !errors.Is(err, ErrPrivateKeyResourceLimit) {
			t.Errorf("%s: CheckPKCS8Size = %v", name, err)
		}
		for form, input := range map[string][]byte{
			"PKCS#1 DER": pkcs1, "PKCS#1 PEM": pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: pkcs1}),
			"PKCS#8 DER": pkcs8, "PKCS#8 PEM": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}),
		} {
			if int64(len(input)) > limits.MaxPrivateKeyBytes {
				continue
			}
			err := WithPrivateKey(input, func(any, Encoding) error { t.Errorf("%s, %s: the key was lent", name, form); return nil })
			if !errors.Is(err, ErrPrivateKeyResourceLimit) {
				t.Errorf("%s, %s: WithPrivateKey = %v", name, form, err)
			}
		}
	}
}

// crypto/x509 reads a PKCS#8 key without asking what follows it, so what
// follows it must not hide its size; and what cannot be measured is refused.
func TestNothingUnmeasuredPasses(t *testing.T) {
	large := numbers(2048)
	large.N = number(100_000)
	over := inPKCS8(t, marshal(t, large))
	type withAttributes struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
		Attributes asn1.RawValue
	}
	attributes := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: marshal(t, asn1.NullRawValue)}
	rsaID := pkix.AlgorithmIdentifier{Algorithm: rsaEncryptionOID, Parameters: asn1.NullRawValue}
	for name, der := range map[string][]byte{
		"trailing bytes":       append(bytes.Clone(over), 0, 0),
		"attributes":           marshal(t, withAttributes{Algorithm: rsaID, PrivateKey: marshal(t, large), Attributes: attributes}),
		"version 1":            marshal(t, pkcs8Outer{Version: 1, Algorithm: rsaID, PrivateKey: marshal(t, large)}),
		"no NULL in algorithm": marshal(t, pkcs8Outer{Algorithm: pkix.AlgorithmIdentifier{Algorithm: rsaEncryptionOID}, PrivateKey: marshal(t, large)}),
	} {
		if err := CheckPKCS8Size(der); !errors.Is(err, ErrPrivateKeyResourceLimit) {
			t.Errorf("%s: CheckPKCS8Size = %v", name, err)
		}
	}
	small := marshal(t, numbers(2048))
	for name, der := range map[string][]byte{
		"nothing": nil, "not DER": []byte("not a key"), "cut short": small[:len(small)-1], "trailing bytes": append(bytes.Clone(small), 0),
		"another structure": marshal(t, []int{1, 2, 3}),
	} {
		if err := CheckPKCS1Size(der); !errors.Is(err, ErrInvalidPrivateKey) {
			t.Errorf("%s: CheckPKCS1Size = %v", name, err)
		}
		if err := CheckPKCS8Size(inPKCS8(t, der)); !errors.Is(err, ErrInvalidPrivateKey) {
			t.Errorf("%s in PKCS#8: CheckPKCS8Size = %v", name, err)
		}
	}
	for _, der := range [][]byte{nil, []byte("not a key"), small} {
		if err := CheckPKCS8Size(der); !errors.Is(err, ErrInvalidPrivateKey) {
			t.Errorf("CheckPKCS8Size read %d bytes of something else: %v", len(der), err)
		}
	}
}

// crypto/x509 reads a key without its CRT values and calculates them, and one
// of any number of primes. Both are refused before it does: the first cost
// seconds for a key within the limit, and no tool writes either.
func TestAKeyWithoutAllItsNumbersOrWithManyPrimesIsRefused(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	whole := []any{0, key.N, key.E, key.D, key.Primes[0], key.Primes[1], key.Precomputed.Dp, key.Precomputed.Dq, key.Precomputed.Qinv}
	if err := CheckPKCS1Size(marshalFields(t, whole)); err != nil {
		t.Fatalf("a whole key: %v", err)
	}
	for count := 6; count < len(whole); count++ {
		der := marshalFields(t, whole[:count])
		if _, err := x509.ParsePKCS1PrivateKey(der); err != nil {
			t.Fatalf("crypto/x509 no longer reads a key of %d numbers: %v", count, err)
		}
		if err := CheckPKCS1Size(der); !errors.Is(err, ErrInvalidPrivateKey) {
			t.Errorf("%d numbers: CheckPKCS1Size = %v", count, err)
		}
		if err := CheckPKCS8Size(inPKCS8(t, der)); !errors.Is(err, ErrInvalidPrivateKey) {
			t.Errorf("%d numbers: CheckPKCS8Size = %v", count, err)
		}
	}
	for extra, want := range map[int]error{1: nil, 3: nil, 4: ErrInvalidPrivateKey, 100: ErrInvalidPrivateKey} {
		many := numbers(2048)
		many.Version = 1
		for range extra {
			many.AdditionalPrimes = append(many.AdditionalPrimes, rsaExtraFactor{number(9), number(9), number(9)})
		}
		if err := CheckPKCS1Size(marshal(t, many)); !errors.Is(err, want) {
			t.Errorf("%d primes besides P and Q: CheckPKCS1Size = %v, want %v", extra, err, want)
		}
	}
}

// marshalFields is one DER sequence of the values.
func marshalFields(t testing.TB, values []any) []byte {
	t.Helper()
	var contents []byte
	for _, value := range values {
		contents = append(contents, marshal(t, value)...)
	}
	return marshal(t, asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: contents})
}

// Real keys pass, come through unchanged, and other kinds have no size to
// measure.
func TestMeasuringLeavesAKeyAsItWas(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1 := x509.MarshalPKCS1PrivateKey(rsaKey)
	before := bytes.Clone(pkcs1)
	if err := CheckPKCS1Size(pkcs1); err != nil || !bytes.Equal(pkcs1, before) {
		t.Fatalf("PKCS#1: %v, unchanged %v", err, bytes.Equal(pkcs1, before))
	}
	for _, key := range []any{rsaKey, ecKey} {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		before := bytes.Clone(der)
		if err := CheckPKCS8Size(der); err != nil || !bytes.Equal(der, before) {
			t.Fatalf("%T: %v, unchanged %v", key, err, bytes.Equal(der, before))
		}
	}
}

// strange reports whether der is a key crypto/x509 reads and Rootwell refuses
// unmeasured: one without all of its numbers, or with too many primes.
func strange(der []byte) bool {
	var key rsaPrivateNumbers
	if _, err := asn1.Unmarshal(der, &key); err == nil && len(key.AdditionalPrimes) > maxExtraPrimes {
		return true
	}
	return validatePKCS1Structure(der) != nil
}

// The measured structure is the one crypto/x509 reads: whatever it accepts
// was measured, and is within the limit or refused for its size, except the
// two kinds no tool writes.
func FuzzWhatCryptoX509ReadsIsMeasured(f *testing.F) {
	key, err := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- a small synthetic key makes the fuzzing quick.
	if err != nil {
		f.Fatal(err)
	}
	pkcs1 := x509.MarshalPKCS1PrivateKey(key)
	f.Add(pkcs1)
	f.Add(inPKCS8(f, pkcs1))
	f.Add(append(inPKCS8(f, pkcs1), 0))
	f.Fuzz(func(t *testing.T, der []byte) {
		if len(der) > 4<<10 {
			return
		}
		if _, err := x509.ParsePKCS1PrivateKey(der); err == nil && errors.Is(CheckPKCS1Size(der), ErrInvalidPrivateKey) && !strange(der) {
			t.Fatal("crypto/x509 reads a PKCS#1 key that was not measured")
		}
		if _, err := x509.ParsePKCS8PrivateKey(der); err == nil && errors.Is(CheckPKCS8Size(der), ErrInvalidPrivateKey) {
			var outer pkcs8Outer
			if _, err := asn1.Unmarshal(der, &outer); err != nil || !strange(outer.PrivateKey) {
				t.Fatal("crypto/x509 reads a PKCS#8 key that was not measured")
			}
		}
	})
}
