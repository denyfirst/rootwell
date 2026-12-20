// Package signaturecost bounds how much signature checking a chosen file can
// ask for. A count alone does not: in the pages' engine one check takes half
// a millisecond with a usual RSA key and fifty-eight with a P-521 key, and
// it first hashes a certificate that may be megabytes long.
package signaturecost

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"math/bits"
)

// Limit is the work one set of certificates may ask for: about two seconds
// in the pages' engine, and under half a second in Rootwell itself. A file
// with the most certificates Rootwell reads, 64, each signed with an RSA key
// of 8,192 bits, asks for less than a third of it.
const Limit = 2000

// ErrTooMuch means a set of certificates asks for more checking than Limit.
var ErrTooMuch = errors.New("the certificates ask for too many signature checks")

// Budget counts the work of one set of certificates. The zero value is ready.
type Budget struct{ spent int }

// Spend reports whether the check of child against parent's key still fits,
// and counts it. Once a check did not fit, none does: the set is refused
// rather than half checked.
func (b *Budget) Spend(child, parent *x509.Certificate) bool {
	if b.spent <= Limit {
		b.spent += Of(child, parent)
	}
	return b.spent <= Limit
}

// Over reports whether a check did not fit.
func (b *Budget) Over() bool { return b.spent > Limit }

// Of is about the milliseconds one check of child against parent's key takes
// in the pages' engine, measured on a desktop computer in 2026 and rounded
// up. It is never less than one.
func Of(child, parent *x509.Certificate) int {
	if child == nil || parent == nil {
		return Limit + 1
	}
	// SHA-384 and SHA-512, the slowest hashes there, take 48 ms a MiB.
	hashing := len(child.RawTBSCertificate) * 48 >> 20
	return 1 + hashing + keyCost(parent.PublicKey)
}

func keyCost(key any) int {
	switch k := key.(type) {
	case nil:
		// A key of a kind Go does not read: nothing is calculated.
		return 0
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return 0
		}
		// The square of the modulus, for each squaring and multiplication
		// the exponent asks for and about eight to begin with: 9 ms at
		// 8,192 bits with the usual 65537, 23 with the longest exponent.
		size := (k.N.BitLen() + 1023) / 1024
		exponent := uint(max(k.E, 0))
		return size * size * (8 + bits.Len(exponent) + bits.OnesCount(exponent)) / 190
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return 0
		}
		switch size := k.Curve.Params().BitSize; {
		case size <= 256:
			return 1
		case size <= 384:
			return 5
		}
		return 59
	case ed25519.PublicKey:
		return 0
	case *mldsa.PublicKey:
		return 1
	}
	// A kind added to Go later: taken as the dearest one known until it is
	// measured.
	return 59
}
