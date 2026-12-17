package architecture

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// Every certificate and request Rootwell reads goes through certinspect,
// which refuses an RSA key larger than limits.MaxRSAKeyBits, so no signature
// is ever checked against one: a check costs the square of the key's size.
func TestEveryCertificateIsReadWhereItsKeyIsBounded(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not locate architecture test")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(current), "..", ".."))
	readers := map[string]bool{"ParseCertificate": true, "ParseCertificates": true, "ParseCertificateRequest": true}
	found := 0
	for _, directory := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, directory), func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				return nil
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			relative = filepath.ToSlash(relative)
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			// The names crypto/x509 has in this file; a dot import hides them.
			names := map[string]bool{}
			for _, imported := range file.Imports {
				value, err := strconv.Unquote(imported.Path.Value)
				if err != nil || value != "crypto/x509" {
					continue
				}
				switch {
				case imported.Name == nil:
					names["x509"] = true
				case imported.Name.Name == ".":
					t.Errorf("%s imports crypto/x509 with a dot", relative)
				case imported.Name.Name != "_":
					names[imported.Name.Name] = true
				}
			}
			ast.Inspect(file, func(n ast.Node) bool {
				selector, ok := n.(*ast.SelectorExpr)
				if !ok || !readers[selector.Sel.Name] {
					return true
				}
				if pkg, ok := selector.X.(*ast.Ident); ok && names[pkg.Name] {
					if relative == "internal/certinspect/inspect.go" {
						found++
					} else {
						t.Errorf("%s reads a certificate with x509.%s; use certinspect.ParseDER or ParseRequestDER", relative, selector.Sel.Name)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if found != 2 {
		t.Fatalf("certinspect reads with crypto/x509 %d times; want ParseDER and ParseRequestDER", found)
	}
}
