package certificatepair

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/publicinventory"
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
