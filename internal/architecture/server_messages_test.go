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

// An HTTP server writes a message for every connection that fails its
// handshake, so every server Rootwell runs is made where its messages are
// bounded: a literal that sets ErrorLog, which cmd/rootwelld's newServer
// points at loglimit. net/http's own ListenAndServe and Serve make a server
// with none, and new(http.Server) or a server variable starts with none.
func TestEveryHTTPServerBoundsItsMessages(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not locate architecture test")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(current), "..", ".."))
	unbounded := map[string]bool{"ListenAndServe": true, "ListenAndServeTLS": true, "Serve": true, "ServeTLS": true}
	servers := 0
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
			// The names net/http has in this file; a dot import hides them.
			names := map[string]bool{}
			for _, imported := range file.Imports {
				value, err := strconv.Unquote(imported.Path.Value)
				if err != nil || value != "net/http" {
					continue
				}
				switch {
				case imported.Name == nil:
					names["http"] = true
				case imported.Name.Name == ".":
					t.Errorf("%s imports net/http with a dot", relative)
				case imported.Name.Name != "_":
					names[imported.Name.Name] = true
				}
			}
			isHTTP := func(expr ast.Expr, name string) bool {
				selector, ok := expr.(*ast.SelectorExpr)
				if !ok || selector.Sel.Name != name {
					return false
				}
				pkg, ok := selector.X.(*ast.Ident)
				return ok && names[pkg.Name]
			}
			// A pointer to a server is only a type: something else made it.
			// A literal must set ErrorLog. Any other use makes a server.
			allowed := map[ast.Expr]bool{}
			ast.Inspect(file, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.StarExpr:
					if isHTTP(node.X, "Server") {
						allowed[node.X] = true
					}
				case *ast.CompositeLit:
					if !isHTTP(node.Type, "Server") {
						return true
					}
					allowed[node.Type] = true
					servers++
					logged := false
					for _, element := range node.Elts {
						if pair, ok := element.(*ast.KeyValueExpr); ok {
							if key, ok := pair.Key.(*ast.Ident); ok && key.Name == "ErrorLog" {
								logged = true
							}
						}
					}
					if !logged {
						t.Errorf("%s makes an http.Server without ErrorLog; make it with newServer", relative)
					}
				case *ast.SelectorExpr:
					if pkg, ok := node.X.(*ast.Ident); ok && names[pkg.Name] && unbounded[node.Sel.Name] {
						t.Errorf("%s calls http.%s, whose server has no ErrorLog", relative, node.Sel.Name)
					}
					if isHTTP(node, "Server") && !allowed[node] {
						t.Errorf("%s makes an http.Server other than by a literal that sets ErrorLog", relative)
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
	if servers != 1 {
		t.Fatalf("found %d http.Server literals; want the one in cmd/rootwelld's newServer", servers)
	}
}
