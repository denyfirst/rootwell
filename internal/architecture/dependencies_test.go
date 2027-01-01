package architecture

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/denyfirst/rootwell/"

// sources calls look with every Go file of Rootwell that is not a test, parsed,
// under the name it has in the repository.
func sources(t *testing.T, look func(name string, file *ast.File)) {
	t.Helper()
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not locate the architecture test")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(current), "..", ".."))
	files := 0
	for _, directory := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, directory), func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			files++
			look(filepath.ToSlash(relative), file)
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", directory, err)
		}
	}
	if files < 100 {
		t.Fatalf("only %d files were read", files)
	}
}

// imports are the packages file imports.
func imports(t *testing.T, file *ast.File) []string {
	t.Helper()
	var all []string
	for _, i := range file.Imports {
		path, err := strconv.Unquote(i.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, path)
	}
	return all
}

// reaching are the files that import something with which a program can reach a
// network or another program, and what each imports. net/netip only reads
// addresses, and net/url only their written form.
var reaching = map[string][]string{
	// A probe of its own, which the person runs.
	"cmd/rootwell-probe/main.go": {"net"},

	// The service: the address it listens on, and what it answers. None of these
	// calls anywhere, but for website_check_api.go, on a person's word.
	"cmd/rootwelld/main.go":              {"net", "net/http"},
	"cmd/rootwelld/gate.go":              {"net/http"},
	"cmd/rootwelld/session.go":           {"net", "net/http", "net/netip"},
	"cmd/rootwelld/static.go":            {"net/http"},
	"cmd/rootwelld/page_key.go":          {"net/http"},
	"cmd/rootwelld/device.go":            {"net/http"},
	"cmd/rootwelld/account_api.go":       {"net/http"},
	"cmd/rootwelld/passkey_api.go":       {"net/http"},
	"cmd/rootwelld/installation_api.go":  {"net/http"},
	"cmd/rootwelld/own_certificate.go":   {"net/http"},
	"cmd/rootwelld/inventory_api.go":     {"net/http"},
	"cmd/rootwelld/certificate_api.go":   {"net/http"},
	"cmd/rootwelld/request_api.go":       {"net/http"},
	"cmd/rootwelld/alerts_api.go":        {"net/http"},
	"cmd/rootwelld/renewals_api.go":      {"net/http"},
	"cmd/rootwelld/watch_api.go":         {"net/http"},
	"cmd/rootwelld/website_check_api.go": {"net/http"},

	// Addresses as values, with no socket.
	"internal/csrworkbench/request.go": {"net/netip"},
	"internal/netpolicy/policy.go":     {"net/netip"},
	"internal/servecert/servecert.go":  {"net", "net/netip"},

	// Website check (ADR 0090).
	"internal/websiteprobe/probe.go":  {"net", "net/netip"},
	"internal/websiteprobe/target.go": {"net/netip", "net/url"},

	// Alerts, to the person's mail server and Telegram alone (ADR 0092).
	"internal/alerts/email.go":    {"net", "net/mail", "net/netip", "net/smtp"},
	"internal/alerts/telegram.go": {"net", "net/http"},

	// Renewals, to Let's Encrypt, the places for proofs and the DNS alone (ADR 0135).
	"internal/letsencrypt/letsencrypt.go": {"net/http", "net/url"},
	"internal/letsencrypt/renewal.go":     {"net/http"},
	"internal/dnsplace/calls.go":          {"net/http"},
	"internal/desec/desec.go":             {"net/http", "net/url"},
	"internal/route53/route53.go":         {"net/http", "net/url"},
	"internal/azuredns/azuredns.go":       {"net/http", "net/url"},
	"internal/dnsupdate/dnsupdate.go":     {"net", "net/netip"},
	"internal/dnslook/dnslook.go":         {"net", "net/netip"},
	// Their engine calls through these alone, and holds addresses as values.
	"internal/renewal/engine.go": {"net/netip"},
	"internal/renewal/order.go":  {"net/netip"},

	// Delivery on Rootwell's own server (ADR 0136). Rootwell asks through a socket on
	// that server, and opens no other connection for it.
	"internal/handover/call.go": {"net"},
	// The program it asks runs there as root, beside Rootwell and never within it: it
	// has systemd or Docker tell the web server, and looks at what that one shows.
	"internal/onserver/place.go":         {"net/netip"},
	"internal/onserver/units_linux.go":   {"net/netip"},
	"internal/onserver/add_linux.go":     {"net", "net/netip"},
	"internal/onserver/serve_linux.go":   {"net"},
	"internal/onserver/program_linux.go": {"net", "os/exec"},

	// The release tool publishes and reads back the image (ADR 0094). Nothing the
	// service runs imports it.
	"internal/ociimage/registry.go": {"net", "net/http", "net/url"},

	// For tests alone (TestWhatIsForTestsStaysInTests).
	"internal/desec/desectest/desectest.go": {"net/http", "net/http/httptest"},
	"internal/acmelab/acmelab.go":           {"net", "net/http", "net/netip", "os/exec"},
}

func reaches(path string) bool {
	return path == "net" || strings.HasPrefix(path, "net/") || path == "os/exec" || path == "plugin" || path == "unsafe" ||
		path == "golang.org/x/crypto/openpgp" || strings.HasPrefix(path, "golang.org/x/crypto/openpgp/") ||
		path == "golang.org/x/net" || strings.HasPrefix(path, "golang.org/x/net/")
}

// onlyFrom are packages that only the files named may import.
var onlyFrom = map[string][]string{
	module + "internal/ociimage":         {"internal/ociimage/rootwell-image/main.go"},
	module + "internal/websiteprobe":     {"cmd/rootwelld/website_check_api.go"},
	module + "internal/browserpfximport": {"cmd/rootwell-browser/pfx_import_js.go"},
	// The Go team's ACME client, and their reader of DNS messages, stay where what
	// they are given and give back is held to Rootwell's own rules.
	"golang.org/x/crypto/acme":        {"internal/letsencrypt/account.go", "internal/letsencrypt/letsencrypt.go", "internal/letsencrypt/order.go", "internal/letsencrypt/revoke.go"},
	"golang.org/x/net/dns/dnsmessage": {"internal/dnslook/dnslook.go"},
	// The engine of the renewals alone uses these.
	module + "internal/letsencrypt": {"internal/renewal/account.go", "internal/renewal/engine.go", "internal/renewal/given.go", "internal/renewal/order.go", "internal/renewal/reasons.go"},
	module + "internal/desec":       {"internal/renewal/given.go", "internal/renewal/places.go", "internal/renewal/reasons.go"},
	module + "internal/route53":     {"internal/renewal/given.go", "internal/renewal/places.go"},
	module + "internal/azuredns":    {"internal/renewal/given.go", "internal/renewal/places.go"},
	module + "internal/dnsupdate":   {"internal/renewal/given.go", "internal/renewal/places.go"},
	module + "internal/dnsplace": {"internal/desec/desec.go", "internal/route53/route53.go", "internal/azuredns/azuredns.go",
		"internal/dnsupdate/dnsupdate.go", "internal/dnsupdate/message.go", "internal/renewal/given.go", "internal/renewal/paths.go", "internal/renewal/people.go", "internal/renewal/places.go", "internal/renewal/reasons.go"},
	module + "internal/dnslook":       {"internal/renewal/engine.go", "internal/renewal/order.go", "internal/renewal/paths.go", "internal/renewal/places.go", "internal/renewal/reasons.go"},
	module + "internal/renewalpolicy": {"internal/letsencrypt/renewal.go", "internal/renewal/engine.go"},
	// What Rootwell says to the program beside it, and what each side makes of it.
	module + "internal/handover": {"internal/delivery/delivery.go", "internal/delivery/reasons.go", "internal/delivery/run.go",
		"internal/onserver/add_linux.go", "internal/onserver/place.go", "internal/onserver/serve_linux.go", "internal/onserver/server_linux.go"},
	module + "internal/delivery": {"internal/renewal/engine.go", "internal/renewal/installed.go", "internal/renewal/revoke.go", "cmd/rootwelld/gate.go", "cmd/rootwelld/renewals_api.go"},
	// What it does as root is in no other program.
	module + "internal/onserver": {"cmd/rootwell-deliver/main_linux.go"},
	// The service alone runs it. A restore is where its hold begins.
	module + "internal/renewal": {"cmd/rootwelld/gate.go", "cmd/rootwelld/renewals_api.go", "cmd/rootwelld/keys_linux.go"},
	// The lines a person runs at Amazon or Azure are made there, and nowhere else.
	module + "internal/narrowkey": {"internal/renewal/given.go"},
}

func TestWorkbenchHasNoNetworkOrProcessImports(t *testing.T) {
	used := map[string]bool{}
	sources(t, func(name string, file *ast.File) {
		for _, path := range imports(t, file) {
			if files, held := onlyFrom[path]; held {
				if !slices.Contains(files, name) {
					t.Errorf("%s imports %s, which is not for it", name, path)
				}
				used[name+" "+path] = true
				continue
			}
			if !reaches(path) {
				continue
			}
			if !slices.Contains(reaching[name], path) {
				t.Errorf("%s imports %s and is not on the list of files that may", name, path)
			}
			used[name+" "+path] = true
		}
	})
	// A line for a file that is gone, or no longer needs it, would let a later one
	// of that name through unread.
	for name, paths := range reaching {
		for _, path := range paths {
			if !used[name+" "+path] {
				t.Errorf("%s no longer imports %s; take it off the list", name, path)
			}
		}
	}
	for path, files := range onlyFrom {
		for _, name := range files {
			if !used[name+" "+path] {
				t.Errorf("%s no longer imports %s; take it off the list", name, path)
			}
		}
	}
}

// Each connector can be pointed at a server of a test's own, by NewAt. No program
// may do so: where a key, a token or a question goes is not a setting.
func TestConnectorsReachTheirOwnHostsAlone(t *testing.T) {
	// What New gives NewAt first, in each: who is asked. The one for the DNS is given
	// the servers a domain names, and calls nothing by itself.
	hosts := map[string][]string{
		"internal/letsencrypt": {"Directory"}, "internal/desec": {"Endpoint"}, "internal/route53": {"Endpoint"},
		"internal/azuredns": {"Login", "Manager"}, "internal/dnsupdate": {"Port"}, "internal/dnslook": nil,
	}
	calls := map[string]int{}
	sources(t, func(name string, file *ast.File) {
		ast.Inspect(file, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok && s.Sel.Name == "NewAt" {
				if pkg, ok := s.X.(*ast.Ident); ok {
					if _, connector := hosts["internal/"+pkg.Name]; connector {
						t.Errorf("%s points a connector at a host of its own", name)
					}
				}
			}
			return true
		})
		at := name[:strings.LastIndexByte(name, '/')]
		want, connector := hosts[at]
		if !connector {
			return
		}
		for _, declared := range file.Decls {
			fn, _ := declared.(*ast.FuncDecl)
			ast.Inspect(declared, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				id, ok := call.Fun.(*ast.Ident)
				if ok && id.Name == "newClient" && (fn == nil || fn.Name.Name != "NewAt") {
					t.Errorf("%s makes a client beside NewAt", name)
				}
				if !ok || id.Name != "NewAt" {
					return true
				}
				calls[at]++
				for i, host := range want {
					if own, _ := call.Args[i].(*ast.Ident); fn == nil || fn.Name.Name != "New" || own == nil || own.Name != host {
						t.Errorf("%s calls NewAt with something else than its own host", name)
					}
				}
				return true
			})
		}
	})
	for at, want := range hosts {
		if n := min(len(want), 1); calls[at] != n {
			t.Errorf("%s calls NewAt %d times, not %d; update this guard", at, calls[at], n)
		}
	}
}

// What is for tests alone runs programs, makes weak keys or stands in for somebody
// else. No program may hold it.
func TestWhatIsForTestsStaysInTests(t *testing.T) {
	packages := map[string]bool{"internal/pfxfixture": false, "internal/acmelab": false, "internal/desec/desectest": false}
	sources(t, func(name string, file *ast.File) {
		at := name[:strings.LastIndexByte(name, '/')]
		if _, forTests := packages[at]; forTests {
			packages[at] = true
			return // one may use another
		}
		for _, path := range imports(t, file) {
			if _, forTests := packages[strings.TrimPrefix(path, module)]; forTests {
				t.Errorf("%s holds %s, which is for tests alone", name, path)
			}
		}
	})
	for name, found := range packages {
		if !found {
			t.Errorf("%s moved; update this guard", name)
		}
	}
}

// rootwell-deliver runs as root on the server. It is handed one certificate at a time,
// and holds nothing that opens the vault, asks an authority or shows a page.
func TestWhatRunsAsRootHoldsLittle(t *testing.T) {
	holds := map[string][]string{}
	sources(t, func(name string, file *ast.File) {
		at := name[:strings.LastIndexByte(name, '/')]
		for _, path := range imports(t, file) {
			if own, ok := strings.CutPrefix(path, module); ok {
				holds[at] = append(holds[at], own)
			}
		}
	})
	found := map[string]bool{}
	next := []string{"cmd/rootwell-deliver"}
	for len(next) > 0 {
		at := next[0]
		next = next[1:]
		if !found[at] {
			found[at] = true
			next = append(next, holds[at]...)
		}
	}
	want := []string{"cmd/rootwell-deliver", "internal/certinspect", "internal/handover", "internal/keymatch", "internal/limits", "internal/onserver",
		"internal/publicbundle", "internal/publicinventory", "internal/signaturecost", "internal/version"}
	if got := slices.Sorted(maps.Keys(found)); !slices.Equal(got, want) {
		t.Errorf("it holds %q, not %q", got, want)
	}
}

func TestPFXImportPreparationHasNoNetworkOrCustodyAuthority(t *testing.T) {
	_, current, _, _ := runtime.Caller(0)
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(filepath.Dir(current), "..", "browserpfximport", "prepare.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"bytes": true, "crypto/rand": true, "crypto/subtle": true, "encoding/base64": true, "errors": true, "github.com/denyfirst/rootwell/internal/certificatepair": true, "github.com/denyfirst/rootwell/internal/pfxinspect": true, "github.com/denyfirst/rootwell/internal/pfxkeyexport": true}
	for _, i := range file.Imports {
		path, err := strconv.Unquote(i.Path.Value)
		if err != nil || !allowed[path] || i.Name != nil {
			t.Errorf("unreviewed PFX preparation import: %s", i.Path.Value)
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		s, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := s.X.(*ast.Ident)
		if !ok {
			return true
		}
		// ErrTooMuch only names a refusal.
		if id.Name == "certificatepair" && s.Sel.Name != "PrepareBundle" && s.Sel.Name != "PublicPEM" && s.Sel.Name != "ErrTooMuch" {
			t.Error("PFX preparation gained extra material authority", s.Sel.Name)
		}
		if id.Name == "pfxkeyexport" && s.Sel.Name != "Export" {
			t.Error("PFX preparation gained plaintext export", s.Sel.Name)
		}
		return true
	})
}
