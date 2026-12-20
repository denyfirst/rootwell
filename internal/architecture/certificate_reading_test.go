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

// boundedReader is a function outside Rootwell that reads a certificate or a
// private key, and how often each file may call it, with the reason no file
// from outside can make that call costly.
type boundedReader struct {
	path, name string
	allowed    map[string]int
}

// Every certificate and request Rootwell reads goes through certinspect,
// which counts what it is made of first and refuses an RSA key larger than
// limits.MaxRSAKeyBits, so no signature is ever checked against one: a check
// costs the square of the key's size. Every private key goes through
// keymatch, which measures each number of an RSA key before crypto/x509
// calculates with it: those calculations cost the square of the size too.
var boundedReaders = []boundedReader{
	{"crypto/x509", "ParseCertificate", map[string]int{"internal/certinspect/inspect.go": 1}},
	{"crypto/x509", "ParseCertificates", nil},
	{"crypto/x509", "ParseCertificateRequest", map[string]int{"internal/certinspect/inspect.go": 1}},
	// The image's own list of authorities, when an image is built.
	{"crypto/x509", "AppendCertsFromPEM", map[string]int{"internal/ociimage/rootwell.go": 1}},
	{"crypto/x509", "ParsePKCS1PrivateKey", map[string]int{
		"internal/keymatch/match.go":       1,
		"internal/legacypemkey/decrypt.go": 1, // after keymatch.CheckPKCS1Size
		"internal/pfxinspect/inspect.go":   1, // after keymatch.CheckPKCS1Size
	}},
	{"crypto/x509", "ParsePKCS8PrivateKey", map[string]int{
		"internal/keymatch/match.go":                  1,
		"internal/browserprivateconvert/encrypted.go": 1, // after keymatch.CheckPKCS8Size
		"internal/acmecertrequest/request.go":         1, // at most 512 bytes, made here
		"internal/certstore/requests.go":              1, // at most 64 KiB, made here
		"internal/servingstore/store.go":              2, // made here, read from the vault
	}},
	// A curve is one of four, so an EC key has no size to choose.
	{"crypto/x509", "ParseECPrivateKey", map[string]int{
		"internal/keymatch/match.go":       1,
		"internal/legacypemkey/decrypt.go": 1,
		"internal/pfxinspect/inspect.go":   1,
	}},
	{"crypto/x509", "DecryptPEMBlock", map[string]int{"internal/legacypemkey/decrypt.go": 1}},
	{"crypto/tls", "X509KeyPair", nil},
	{"crypto/tls", "LoadX509KeyPair", nil},
	// youmark/pkcs8 and go-pkcs12 read a key themselves, with no limit. The
	// first only reads back what Rootwell has just written. The second gets
	// a file pfxinspect.Preflight has bounded, or Rootwell's own.
	{"github.com/youmark/pkcs8", "ParsePrivateKey", nil},
	{"github.com/youmark/pkcs8", "ParsePKCS8PrivateKey", map[string]int{"internal/browserprivateconvert/convert.go": 1, "internal/pfxkeyexport/export.go": 1}},
	{"github.com/youmark/pkcs8", "ParsePKCS8PrivateKeyRSA", nil},
	{"github.com/youmark/pkcs8", "ParsePKCS8PrivateKeyECDSA", nil},
	{"software.sslmate.com/src/go-pkcs12", "Decode", nil},
	{"software.sslmate.com/src/go-pkcs12", "DecodeTrustStore", nil},
	{"software.sslmate.com/src/go-pkcs12", "ToPEM", map[string]int{"internal/pfxinspect/inspect.go": 1}},
	{"software.sslmate.com/src/go-pkcs12", "DecodeChain", map[string]int{"internal/pfxinspect/inspect.go": 1, "internal/pfxcreate/create.go": 1}},
}

// readerPackages are the packages those functions are in, with the name each
// has where an import gives it none.
var readerPackages = map[string]string{"crypto/x509": "x509", "crypto/tls": "tls", "github.com/youmark/pkcs8": "pkcs8", "software.sslmate.com/src/go-pkcs12": "pkcs12"}

func TestEveryCertificateAndKeyIsReadWhereItsSizeIsBounded(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not locate architecture test")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(current), "..", ".."))
	found := make([]map[string]int, len(boundedReaders))
	for i := range found {
		found[i] = map[string]int{}
	}
	files := 0
	for _, directory := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, directory), func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				return nil
			}
			files++
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			relative = filepath.ToSlash(relative)
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ParseComments)
			if err != nil {
				return err
			}
			// A linkname reaches a library's inner reader without naming it.
			for _, group := range file.Comments {
				for _, comment := range group.List {
					if strings.HasPrefix(comment.Text, "//go:linkname") {
						t.Errorf("%s uses go:linkname", relative)
					}
				}
			}
			// The names those packages have in this file; a dot import hides
			// them.
			names := map[string]string{}
			for _, imported := range file.Imports {
				value, err := strconv.Unquote(imported.Path.Value)
				if err != nil || readerPackages[value] == "" {
					continue
				}
				switch {
				case imported.Name == nil:
					names[readerPackages[value]] = value
				case imported.Name.Name == ".":
					t.Errorf("%s imports %s with a dot", relative, value)
				case imported.Name.Name != "_":
					names[imported.Name.Name] = value
				}
			}
			ast.Inspect(file, func(n ast.Node) bool {
				selector, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				for i, reader := range boundedReaders {
					if selector.Sel.Name != reader.name {
						continue
					}
					// AppendCertsFromPEM is a method, so any receiver counts.
					pkg, _ := selector.X.(*ast.Ident)
					if reader.name == "AppendCertsFromPEM" || pkg != nil && names[pkg.Name] == reader.path {
						found[i][relative]++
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
	if files < 100 {
		t.Fatalf("%d files were read", files)
	}
	for i, reader := range boundedReaders {
		for file, times := range found[i] {
			if times != reader.allowed[file] {
				t.Errorf("%s calls %s.%s %d times, want %d; read certificates with certinspect and private keys with keymatch", file, reader.path, reader.name, times, reader.allowed[file])
			}
		}
		for file := range reader.allowed {
			if found[i][file] == 0 {
				t.Errorf("%s no longer calls %s.%s; take it off the list", file, reader.path, reader.name)
			}
		}
	}
}
