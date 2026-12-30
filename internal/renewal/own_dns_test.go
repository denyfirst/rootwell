package renewal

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
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/acmelab"
	"github.com/denyfirst/rootwell/internal/dnsplace"
	"github.com/denyfirst/rootwell/internal/dnsupdate"
)

// BIND itself is the DNS of the domain, with a key that its rules hold to proofs, and
// Let's Encrypt's test authority looks for them there. ROOTWELL_NAMED names BIND.
func TestBINDProvesANameFromEndToEnd(t *testing.T) {
	named := os.Getenv("ROOTWELL_NAMED")
	if named == "" {
		t.Skip("ROOTWELL_NAMED is not set: this needs BIND")
	}
	secret := base64.StdEncoding.EncodeToString([]byte("thirty-two bytes that nobody has"))
	at := startBIND(t, named, secret)
	l := acmelab.StartAt(t, at)
	w := newWorldAt(t, time.Now())
	e := labEngine(w, l)
	e.place = func(p Place, k placeKey) (place, error) {
		at, err := dnsupdate.NewAt(at.Port(), *p.Own, k.Secret, func(ctx context.Context, _ string, _ uint16) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", at.String())
		})
		return written{w, at}, err
	}
	ctx := context.Background()
	if err := e.Agree(ctx, acmelab.Terms); err != nil {
		t.Fatal(err)
	}
	own := dnsupdate.Zone{Server: "ns1.rootwell.test", Name: "rootwell.test", Key: "wide", Algorithm: "hmac-sha256"}
	if _, err := e.SetPlace(ctx, "", At{Own: &own}, secret); !errors.Is(err, dnsplace.ErrWide) {
		t.Fatalf("a key that may write anything: %v", err)
	}
	own.Key = "narrow"
	if _, err := e.SetPlace(ctx, "", At{Own: &own}, secret); err != nil {
		t.Fatal(err)
	}
	old := w.save(-time.Minute, nil, "", "*.shop.rootwell.test", "shop.rootwell.test")
	if _, err := e.TurnOn(old); err != nil {
		t.Fatal(err)
	}
	w.lab(e, func() bool { r := w.only(e); return r.Trouble != nil || w.renewed(e, old)() })
	if r := w.only(e); r.Trouble != nil {
		t.Fatalf("%+v", r.Trouble)
	}
	w.lab(e, func() bool { return w.count("remove") > 0 })
	r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, at.String())
	}}
	if left, err := r.LookupTXT(ctx, "_acme-challenge.shop.rootwell.test."); err == nil {
		t.Errorf("left in the DNS is %q", left)
	}
	w.clean()
}

func startBIND(t *testing.T, named, secret string) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	at := l.Addr().(*net.TCPAddr).AddrPort()
	_ = l.Close()
	dir := t.TempDir()
	conf := fmt.Sprintf(`key "narrow" { algorithm hmac-sha256; secret "%[1]s"; };
key "wide" { algorithm hmac-sha256; secret "%[1]s"; };
options { directory "%[2]s"; listen-on port %[3]d { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none; recursion no; dnssec-validation no; };
controls { };
zone "test" { type primary; file "top"; };
zone "rootwell.test" { type primary; file "zone"; update-policy {
	grant narrow name _acme-challenge.shop.rootwell.test TXT;
	grant wide zonesub ANY;
}; };
`, secret, dir, at.Port())
	const zone = "$TTL 300\n@ SOA ns1.rootwell.test. admin.rootwell.test. 1 3600 600 86400 60\n@ NS ns1.rootwell.test.\n"
	for file, content := range map[string]string{"named.conf": conf, "top": zone, "zone": zone + "ns1 A 127.0.0.1\n"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(named, "-g", "-c", filepath.Join(dir, "named.conf"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for range 100 {
		if c, err := net.Dial("tcp", at.String()); err == nil {
			_ = c.Close()
			time.Sleep(500 * time.Millisecond) // the zones are read after the port is open
			return at
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("BIND did not start")
	return at
}
