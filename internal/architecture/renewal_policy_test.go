package architecture

import (
	"go/ast"
	"slices"
	"strings"
	"testing"
)

// The rules for when to renew only count: they read no clock but the time they are
// given, and hold no network, storage or key.
func TestRenewalPolicyCannotAcquireRuntimeOrNetworkAuthority(t *testing.T) {
	allowed := []string{"bytes", "encoding/json", "errors", "io", "regexp", "strconv", "strings", "time", "unicode/utf8",
		"encoding/asn1", "encoding/base64", "crypto/rand", "math/big", module + "internal/certinspect"}
	exports := []string{"CertificateID", "ParseInformation", "NextCheck", "ErrorCheckAt", "FallbackWindow", "Select"}
	found := 0
	sources(t, func(name string, file *ast.File) {
		if !strings.HasPrefix(name, "internal/renewalpolicy/") {
			return
		}
		found++
		for _, path := range imports(t, file) {
			if !slices.Contains(allowed, path) {
				t.Errorf("%s imports %s", name, path)
			}
		}
		for _, declared := range file.Decls {
			if fn, ok := declared.(*ast.FuncDecl); ok && fn.Name.IsExported() && !slices.Contains(exports, fn.Name.Name) {
				t.Errorf("%s offers %s", name, fn.Name.Name)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok && s.Sel.Name == "Now" {
				t.Errorf("%s reads the clock itself", name)
			}
			return true
		})
	})
	if found == 0 {
		t.Error("the renewal policy moved; update this guard")
	}
}
