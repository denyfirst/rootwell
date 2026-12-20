package signaturecost

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"testing"

	"github.com/denyfirst/rootwell/internal/limits"
)

func rsaKey(bits, exponent int) *rsa.PublicKey {
	n := new(big.Int).SetBit(new(big.Int), bits-1, 1)
	return &rsa.PublicKey{N: n.SetBit(n, 0, 1), E: exponent}
}

func ecKey(curve elliptic.Curve) *ecdsa.PublicKey { return &ecdsa.PublicKey{Curve: curve} }

// What one check took in the pages' engine (ADR 0113), in milliseconds. A
// cost below it would let a file take longer than the limit says.
func TestACheckIsNeverCountedBelowWhatItTook(t *testing.T) {
	child := &x509.Certificate{RawTBSCertificate: make([]byte, 1000)}
	for _, c := range []struct {
		name string
		key  any
		took float64
	}{
		{"RSA 2048, exponent 3", rsaKey(2048, 3), 0.2},
		{"RSA 2048", rsaKey(2048, 65537), 0.5},
		{"RSA 2048, longest exponent", rsaKey(2048, 1<<31-1), 1.3},
		{"RSA 4096, exponent 3", rsaKey(4096, 3), 1.1},
		{"RSA 4096", rsaKey(4096, 65537), 2.3},
		{"RSA 4096, longest exponent", rsaKey(4096, 1<<31-1), 5.5},
		{"RSA 8192, exponent 3", rsaKey(8192, 3), 3.6},
		{"RSA 8192", rsaKey(8192, 65537), 8.7},
		{"RSA 8192, longest exponent", rsaKey(8192, 1<<31-1), 19.9},
		{"P-224", ecKey(elliptic.P224()), 1.8},
		{"P-256", ecKey(elliptic.P256()), 1.7},
		{"P-384", ecKey(elliptic.P384()), 5.0},
		{"P-521", ecKey(elliptic.P521()), 58.1},
		{"Ed25519", ed25519.PublicKey(make([]byte, 32)), 0.6},
		{"ML-DSA", (*mldsa.PublicKey)(nil), 1.6},
	} {
		cost := Of(child, &x509.Certificate{PublicKey: c.key})
		if float64(cost) < c.took {
			t.Errorf("%s: counted as %d, took %.1f ms", c.name, cost, c.took)
		}
		if float64(cost) > c.took*1.5+1 {
			t.Errorf("%s: counted as %d, far above the %.1f ms it took", c.name, cost, c.took)
		}
	}
}

// Each check hashes the whole child first: 48 ms a MiB for SHA-512.
func TestALargeCertificateCostsItsHashing(t *testing.T) {
	parent := &x509.Certificate{PublicKey: rsaKey(2048, 65537)}
	small := Of(&x509.Certificate{RawTBSCertificate: make([]byte, 2000)}, parent)
	large := Of(&x509.Certificate{RawTBSCertificate: make([]byte, 10<<20)}, parent)
	if small != 1 || large < 480 {
		t.Fatalf("2 KB costs %d and 10 MiB costs %d", small, large)
	}
}

func TestWhatIsNotKnownIsNotCheap(t *testing.T) {
	child := &x509.Certificate{}
	if got := Of(child, &x509.Certificate{PublicKey: struct{}{}}); got < 58 {
		t.Fatalf("a key of an unknown kind costs %d", got)
	}
	// Nothing is calculated for these, and nothing may panic.
	for name, key := range map[string]any{"no key": nil, "nil RSA": (*rsa.PublicKey)(nil), "RSA without a modulus": &rsa.PublicKey{}, "negative exponent": rsaKey(2048, -5),
		"nil EC": (*ecdsa.PublicKey)(nil), "EC without a curve": &ecdsa.PublicKey{}} {
		if got := Of(child, &x509.Certificate{PublicKey: key}); got != 1 {
			t.Errorf("%s costs %d", name, got)
		}
	}
	for name, pair := range map[string][2]*x509.Certificate{"no child": {nil, child}, "no parent": {child, nil}} {
		var b Budget
		if b.Spend(pair[0], pair[1]) || !b.Over() {
			t.Errorf("%s: a check was allowed", name)
		}
	}
}

func TestABudgetStopsAtItsLimitAndStaysStopped(t *testing.T) {
	child, dear, cheap := &x509.Certificate{}, &x509.Certificate{PublicKey: ecKey(elliptic.P521())}, &x509.Certificate{PublicKey: ed25519.PublicKey(nil)}
	var b Budget
	if b.Over() {
		t.Fatal("a new budget is spent")
	}
	checks := 0
	for b.Spend(child, dear) {
		checks++
	}
	if want := Limit / Of(child, dear); checks != want || !b.Over() {
		t.Fatalf("%d checks fit, want %d", checks, want)
	}
	if b.Spend(child, cheap) {
		t.Fatal("a cheap check was allowed after the limit")
	}
	var exact Budget
	for i := range Limit {
		if !exact.Spend(child, cheap) || exact.Over() {
			t.Fatalf("check %d of %d was refused", i+1, Limit)
		}
	}
	if exact.Spend(child, cheap) {
		t.Fatal("one check more than the limit was allowed")
	}
}

// The longest file there can be, 64 certificates each signed with the
// largest RSA key read, and any usual chain, must fit.
func TestALargeHonestFileFits(t *testing.T) {
	child, parent := &x509.Certificate{RawTBSCertificate: make([]byte, 4000)}, &x509.Certificate{PublicKey: rsaKey(limits.MaxRSAKeyBits, 65537)}
	if total := limits.MaxCertificatesPerBundle * Of(child, parent); total > Limit/2 {
		t.Fatalf("%d of %d for %d certificates", total, Limit, limits.MaxCertificatesPerBundle)
	}
}
