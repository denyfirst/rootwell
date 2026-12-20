package certificatepair

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/certinspect"
	"github.com/denyfirst/rootwell/internal/publicinventory"
	"github.com/denyfirst/rootwell/internal/signaturecost"
)

// sameNameChain is the file that gives every pair of certificates a reason to
// be checked: n certificates with one name, each signed by the next one's key
// and the last by its own.
func sameNameChain(t *testing.T, n int) ([]publicinventory.Record, []*x509.Certificate) {
	t.Helper()
	keys := make([]ed25519.PrivateKey, n)
	for i := range keys {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
	}
	name := pkix.Name{CommonName: "One Name"}
	now := time.Now()
	records := make([]publicinventory.Record, n)
	certs := make([]*x509.Certificate, n)
	for i := range certs {
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: name,
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true}
		if i != 0 {
			template.IsCA, template.KeyUsage = true, x509.KeyUsageCertSign
		}
		signer := keys[n-1]
		if i < n-1 {
			signer = keys[i+1]
		}
		der, err := x509.CreateCertificate(rand.Reader, template, &x509.Certificate{Subject: name}, keys[i].Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		if certs[i], err = x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
		records[i] = publicinventory.Record{DER: der}
	}
	return records, certs
}

func TestEachPairOfCertificatesIsCheckedOnce(t *testing.T) {
	records, certs := sameNameChain(t, MaxBundleCertificates)
	signed := newSignatures(certs)
	r, err := assemble(records, signed, 0)
	if err != nil || len(r.IssuerDER) != MaxBundleCertificates-1 {
		t.Fatalf("the chain was not followed: %d issuers, %v", len(r.IssuerDER), err)
	}
	first := signed.checks
	if first < MaxBundleCertificates || first > MaxBundleCertificates*MaxBundleCertificates {
		t.Fatalf("%d checks for one chain of %d", first, MaxBundleCertificates)
	}
	if _, err := assemble(records, signed, 0); err != nil || signed.checks != first {
		t.Fatalf("the same chain again took %d more checks", signed.checks-first)
	}
	for i := range certs {
		_, _ = assemble(records, signed, i)
	}
	if signed.checks > MaxBundleCertificates*MaxBundleCertificates {
		t.Fatalf("%d checks for %d certificates: a pair was checked twice", signed.checks, MaxBundleCertificates)
	}
}

// Every signature the bundle reader checks goes through signatures.by, so the
// bound above holds for every file.
func TestTheBundleReaderChecksSignaturesInOnePlace(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "bundle.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ast.Inspect(function, func(n ast.Node) bool {
			if selector, ok := n.(*ast.SelectorExpr); ok && (selector.Sel.Name == "CheckSignatureFrom" || selector.Sel.Name == "CheckSignature") &&
				!(function.Name.Name == "by" && function.Recv != nil) {
				t.Errorf("%s checks a signature outside signatures.by", function.Name.Name)
			}
			return true
		})
	}
}

// sameNameP521 is sameNameChain on the curve that costs the most to check.
func sameNameP521(t *testing.T, n int) [][]byte {
	t.Helper()
	keys := make([]*ecdsa.PrivateKey, n)
	for i := range keys {
		key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = key
	}
	name := pkix.Name{CommonName: "One Name"}
	now := time.Now()
	out := make([][]byte, n)
	for i := range out {
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: name, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true}
		if i != 0 {
			template.IsCA, template.KeyUsage = true, x509.KeyUsageCertSign
		}
		signer := keys[min(i+1, n-1)]
		der, err := x509.CreateCertificate(rand.Reader, template, &x509.Certificate{Subject: name}, keys[i].Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = der
	}
	return out
}

// The work is limited, not the number of certificates: the same file is read
// while it is short, and refused by name once its checks add up, whichever
// way it is asked for.
func TestTooMuchCheckingIsRefusedByName(t *testing.T) {
	short := sameNameP521(t, 4)
	if r, _, err := PrepareBundle(PublicPEM(short), nil, nil, "", "", ""); err != nil || len(r.IssuerDER) != 3 {
		t.Fatalf("four certificates: %d issuers, %v", len(r.IssuerDER), err)
	}
	long := sameNameP521(t, 9)
	input := PublicPEM(long)
	for name, prepare := range map[string]func() (publicinventory.Record, []byte, error){
		"no choice": func() (publicinventory.Record, []byte, error) { return PrepareBundle(input, nil, nil, "", "", "") },
		// Eight authorities and nothing else: each of them is a choice.
		"many choices": func() (publicinventory.Record, []byte, error) {
			return PrepareBundle(PublicPEM(long[1:]), nil, nil, "", "", "")
		},
		"a choice": func() (publicinventory.Record, []byte, error) {
			return PrepareBundle(input, nil, nil, "", "", fingerprintOf(t, long[0]))
		},
		"another choice": func() (publicinventory.Record, []byte, error) {
			return PrepareBundle(input, nil, nil, "", "", fingerprintOf(t, long[1]))
		},
	} {
		started := time.Now()
		r, key, err := prepare()
		if !errors.Is(err, ErrTooMuch) || !errors.Is(err, ErrInvalid) || !errors.Is(err, signaturecost.ErrTooMuch) || len(r.DER) != 0 || key != nil {
			t.Errorf("%s: %v", name, err)
		}
		// Under half a second here; the race detector and a busy machine
		// take longer. Without the limit it takes as long as it likes.
		if took := time.Since(started); took > 10*time.Second {
			t.Errorf("%s took %v", name, took)
		}
	}
	if err := errors.Join(ErrSeparate, ErrAuthorityKey); errors.Is(err, signaturecost.ErrTooMuch) {
		t.Error("another refusal is named as too much checking")
	}
}

// Once the limit is passed no signature is checked, and none is said to be
// good, whatever was found before.
func TestNothingIsCheckedPastTheLimit(t *testing.T) {
	der := sameNameP521(t, 9)
	certs := make([]*x509.Certificate, len(der))
	for i := range der {
		var err error
		if certs[i], err = x509.ParseCertificate(der[i]); err != nil {
			t.Fatal(err)
		}
	}
	signed := newSignatures(certs)
	for child := range certs {
		for parent := range certs {
			signed.by(child, parent)
		}
	}
	if most := signaturecost.Limit / signaturecost.Of(certs[0], certs[1]); signed.checks != most || !signed.work.Over() {
		t.Fatalf("%d checks, want %d", signed.checks, most)
	}
	if signed.by(7, 8) {
		t.Fatal("a signature past the limit was called good")
	}
	if !signed.by(0, 1) {
		t.Fatal("an answer found before the limit was lost")
	}
}

func fingerprintOf(t *testing.T, der []byte) string {
	t.Helper()
	result, err := certinspect.Inspect(der)
	if err != nil {
		t.Fatal(err)
	}
	return result.SHA256Fingerprint
}
