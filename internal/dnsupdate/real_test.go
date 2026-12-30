package dnsupdate

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/dnsplace"
)

// Against BIND, Knot DNS and PowerDNS themselves, where they are installed:
// ROOTWELL_NAMED, ROOTWELL_KNOTD and ROOTWELL_PDNS name the programs. The keys are
// limited as the guide of each says. PowerDNS gives a key a whole zone or none.

const (
	realZone   = "example.com"
	realRecord = "_acme-challenge.shop.example.com"
)

// realKeys are the keys of a server: what each may write is in its setup.
var realKeys = []string{"narrow", "alltxt", "alltypes", "addresses", "nothing", "whole"}

func secretOf(key string) string {
	return base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("%-32s", key)))
}

func setupBIND(dir string, port int) (string, []string) {
	var b strings.Builder
	for _, k := range realKeys {
		fmt.Fprintf(&b, "key \"%s\" { algorithm hmac-sha256; secret \"%s\"; };\n", k, secretOf(k))
	}
	fmt.Fprintf(&b, `options { directory "%s"; listen-on port %d { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none; recursion no; dnssec-validation no; };
controls { };
zone "%s" { type primary; file "zone"; update-policy {
	grant narrow name %s TXT;
	grant alltxt zonesub TXT;
	grant alltypes name %s ANY;
	grant addresses name %s TXT;
	grant addresses zonesub A;
}; };
zone "_acme-challenge.whole.example.com" { type primary; file "whole"; allow-update { key whole; }; };
`, dir, port, realZone, realRecord, realRecord, realRecord)
	conf := filepath.Join(dir, "named.conf")
	return b.String(), []string{"-g", "-c", conf}
}

func setupKnot(dir string, port int) (string, []string) {
	var b strings.Builder
	fmt.Fprintf(&b, "server:\n    rundir: \"%s\"\n    listen: 127.0.0.1@%d\ndatabase:\n    storage: \"%s\"\nlog:\n  - target: stderr\n    any: info\nkey:\n", dir, port, dir)
	for _, k := range realKeys {
		fmt.Fprintf(&b, "  - id: %s\n    algorithm: hmac-sha256\n    secret: %s\n", k, secretOf(k))
	}
	fmt.Fprintf(&b, `acl:
  - id: narrow
    key: narrow
    action: update
    update-type: TXT
    update-owner: name
    update-owner-match: equal
    update-owner-name: %[1]s.
  - id: alltxt
    key: alltxt
    action: update
    update-type: TXT
  - id: alltypes
    key: alltypes
    action: update
    update-owner: name
    update-owner-match: equal
    update-owner-name: %[1]s.
  - id: addresses
    key: addresses
    action: update
    update-type: A
  - id: whole
    key: whole
    action: update
zone:
  - domain: %[2]s
    storage: "%[3]s"
    file: zone
    acl: [narrow, alltxt, alltypes, addresses]
  - domain: _acme-challenge.whole.example.com
    storage: "%[3]s"
    file: whole
    acl: whole
`, realRecord, realZone, dir)
	conf := filepath.Join(dir, "knot.conf")
	return b.String(), []string{"-c", conf}
}

func setupPowerDNS(dir string, port int) (string, []string) {
	return fmt.Sprintf(`launch=gsqlite3
gsqlite3-database=%[1]s/db
config-dir=%[1]s
socket-dir=%[1]s
local-address=127.0.0.1
local-port=%[2]d
setuid=
setgid=
dnsupdate=yes
allow-dnsupdate-from=127.0.0.0/8
cache-ttl=0
query-cache-ttl=0
negquery-cache-ttl=0
`, dir, port), []string{"--config-dir=" + dir, "--daemon=no", "--guardian=no"}
}

// fillPowerDNS makes its database, as a person does with its own tool.
func fillPowerDNS(t *testing.T, dir string) {
	t.Helper()
	const whole = "_acme-challenge.whole.example.com"
	run := func(program string, arguments ...string) {
		if out, err := exec.Command(program, arguments...).CombinedOutput(); err != nil {
			t.Fatalf("%s %q: %v\n%s", program, arguments, err, out)
		}
	}
	run("sqlite3", dir+"/db", ".read /usr/share/doc/pdns-backend-sqlite3/schema.sqlite3.sql")
	tool := func(arguments ...string) { run("pdnsutil", append([]string{"--config-dir=" + dir}, arguments...)...) }
	for zone, file := range map[string]string{realZone: "zone", whole: "whole"} {
		tool("load-zone", zone, dir+"/"+file)
	}
	for _, k := range realKeys {
		tool("import-tsig-key", k, "hmac-sha256", secretOf(k))
	}
	tool("add-meta", realZone, "TSIG-ALLOW-DNSUPDATE", "alltypes")
	tool("add-meta", whole, "TSIG-ALLOW-DNSUPDATE", "whole")
}

func TestRealServersHoldAKeyToProofs(t *testing.T) {
	const wide, elsewhere, noKey, noZone = "wide", "elsewhere", "key", "zone"
	for name, server := range map[string]struct {
		program, conf string
		setup         func(dir string, port int) (string, []string)
		want          map[string]string // by key and what is asked, with "" for no error
	}{
		"BIND": {os.Getenv("ROOTWELL_NAMED"), "named.conf", setupBIND, map[string]string{
			"narrow": "", "alltxt": wide, "addresses": wide, "nothing": "", "whole": "",
			"narrow at": "", "alltypes at": wide, "nothing at": elsewhere, "zone": noZone,
		}},
		"Knot": {os.Getenv("ROOTWELL_KNOTD"), "knot.conf", setupKnot, map[string]string{
			"narrow": "", "alltxt": wide, "addresses": wide, "nothing": noKey, "whole": noKey,
			"narrow at": "", "alltypes at": wide, "nothing at": noKey, "zone": noZone,
		}},
		"PowerDNS": {os.Getenv("ROOTWELL_PDNS"), "pdns.conf", setupPowerDNS, map[string]string{
			"narrow": elsewhere, "alltxt": elsewhere, "addresses": elsewhere, "nothing": elsewhere, "whole": elsewhere,
			"narrow at": elsewhere, "alltypes at": wide, "nothing at": elsewhere, "zone": noZone,
		}},
	} {
		t.Run(name, func(t *testing.T) {
			if server.program == "" {
				t.Skip("the server is not installed")
			}
			at := startServer(t, server.program, server.conf, server.setup)
			tryServer(t, at, func(what string) error {
				why, known := server.want[what]
				if !known {
					t.Fatalf("what is wanted of %q?", what)
				}
				return map[string]error{wide: dnsplace.ErrWide, elsewhere: dnsplace.ErrElsewhere, noKey: dnsplace.ErrKey, noZone: dnsplace.ErrNoZone}[why]
			}, name != "PowerDNS")
		})
	}
}

func startServer(t *testing.T, program, name string, setup func(string, int) (string, []string)) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	at := l.Addr().(*net.TCPAddr).AddrPort()
	_ = l.Close()
	dir := t.TempDir()
	const zone = "$TTL 300\n@ SOA ns1.example.com. admin.example.com. 1 3600 600 86400 60\n@ NS ns1.example.com.\n"
	conf, arguments := setup(dir, int(at.Port()))
	for file, content := range map[string]string{name: conf, "zone": zone + "ns1 A 192.0.2.53\nwww A 192.0.2.80\n", "whole": zone} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if name == "pdns.conf" {
		fillPowerDNS(t, dir)
	}
	cmd := exec.Command(program, arguments...)
	log := &strings.Builder{}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	})
	for range 100 {
		if c, err := net.Dial("tcp", at.String()); err == nil {
			_ = c.Close()
			time.Sleep(500 * time.Millisecond) // the zones are read after the port is open
			return at
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("it did not start")
	return at
}

func tryServer(t *testing.T, at netip.AddrPort, wanted func(string) error, names bool) {
	ctx := context.Background()
	dial := func(ctx context.Context, _ string, _ uint16) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", at.String())
	}
	open := func(zone, key, secret string) *dnsplace.Place {
		p, err := NewAt(at.Port(), Zone{Server: "ns1.example.com", Name: zone, Key: key, Algorithm: "hmac-sha256"}, secret, dial)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	shown := func(record string) []string {
		r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx, "", 0) }}
		values, _ := r.LookupTXT(ctx, record+".")
		slices.Sort(values)
		return values
	}
	for _, key := range []string{"narrow", "alltxt", "addresses", "nothing", "whole"} {
		if _, err := open(realZone, key, secretOf(key)).Grants(ctx); !errors.Is(err, wanted(key)) {
			t.Errorf("the key %q: %v, not %v", key, err, wanted(key))
		}
	}
	for _, key := range []string{"narrow", "alltypes", "nothing"} {
		if _, err := open(realZone, key, secretOf(key)).Zone(ctx, realRecord); !errors.Is(err, wanted(key+" at")) {
			t.Errorf("the key %q at %s: %v, not %v", key, realRecord, err, wanted(key+" at"))
		}
	}
	if names {
		if _, err := open(realZone, "narrow", secretOf("narrow")).Zone(ctx, "_acme-challenge.www.example.com"); !errors.Is(err, dnsplace.ErrElsewhere) {
			t.Errorf("a name the key is not for: %v", err)
		}
	}
	for what, p := range map[string]*dnsplace.Place{
		"a wrong secret": open(realZone, "narrow", secretOf("another")), "a key it does not know": open(realZone, "stranger", secretOf("stranger")),
	} {
		if _, err := p.Grants(ctx); !errors.Is(err, dnsplace.ErrKey) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if _, err := open("example.org", "narrow", secretOf("narrow")).Grants(ctx); !errors.Is(err, wanted("zone")) {
		t.Errorf("a zone it does not have: %v", err)
	}
	late, err := newClient(at.Port(), Zone{Server: "ns1.example.com", Name: realZone, Key: "narrow", Algorithm: "hmac-sha256"}, secretOf("narrow"), dial)
	if err != nil {
		t.Fatal(err)
	}
	late.now = func() time.Time { return time.Now().Add(-time.Hour) }
	// PowerDNS says only that it refuses.
	if _, err := late.May(ctx, realRecord, "TXT"); !errors.Is(err, dnsplace.ErrClock) && (names || !errors.Is(err, dnsplace.ErrKey)) {
		t.Errorf("a clock an hour behind: %v", err)
	}

	for zone, record := range map[string]string{realZone: realRecord, "_acme-challenge.whole.example.com": "shop.example.org._acme-challenge.whole.example.com"} {
		key := "whole"
		if zone == realZone {
			if key = "narrow"; !names {
				continue
			}
		}
		p := open(zone, key, secretOf(key))
		if got, err := p.Zone(ctx, record); err != nil || got != zone {
			t.Errorf("%s: %q %v", record, got, err)
			continue
		}
		one, two := dnsplace.Proof{Record: record, Value: proof1}, dnsplace.Proof{Record: record, Value: proof2}
		for _, step := range []struct {
			do     func(context.Context, string, []dnsplace.Proof) error
			proofs []dnsplace.Proof
			left   []string
		}{
			{p.Add, []dnsplace.Proof{one}, []string{proof1}},
			{p.Add, []dnsplace.Proof{one, two}, []string{proof1, proof2}},
			{p.Remove, []dnsplace.Proof{one}, []string{proof2}},
			{p.Remove, []dnsplace.Proof{one, two}, nil},
			{p.Remove, []dnsplace.Proof{two}, nil},
		} {
			if err := step.do(ctx, zone, step.proofs); err != nil {
				t.Errorf("%s: %v", record, err)
			}
			if got := shown(record); !slices.Equal(got, step.left) {
				t.Errorf("%s shows %q, not %q", record, got, step.left)
			}
		}
	}
	if err := open(realZone, "nothing", secretOf("nothing")).Add(ctx, realZone, []dnsplace.Proof{{Record: realRecord, Value: proof1}}); !errors.Is(err, wanted("nothing at")) {
		t.Errorf("a key without a right wrote: %v", err)
	}
}
