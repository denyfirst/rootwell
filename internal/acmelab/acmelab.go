// Package acmelab runs Pebble, Let's Encrypt's own test authority, with its DNS
// test server and a stand-in for deSEC that writes into that server, for tests
// alone (ADR 0135).
//
// ROOTWELL_PEBBLE names the folder that holds pebble and pebble-challtestsrv, at
// the versions CI pins. Without it a test that needs the lab is skipped, and CI
// fails a run in which one was.
package acmelab

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/certinspect"
	"github.com/denyfirst/rootwell/internal/desec/desectest"
)

const (
	// Terms is the agreement the lab shows. Pebble's own is no address of a page.
	Terms = "https://ca.test/agreement"
	// Refused is a name Pebble gives no certificate for. It has two labels, since
	// Pebble 2.10.3 fails on every name with fewer than a refused one has.
	Refused = "refused.test"
	// Token is the stand-in deSEC's one token, and TokenID its ID.
	Token   = "labTokenOfTheStandInForDeSEC"
	TokenID = "1ab70ce0-de5e-4c00-8000-00000000000b"
)

// Lab is Pebble, its DNS test server and a stand-in for deSEC, for one test.
type Lab struct {
	Directory string         // the authority's address
	DNS       netip.AddrPort // the server that answers for every zone
	DeSEC     *desectest.DeSEC

	t      testing.TB
	manage string // the DNS test server's management address
	pebble string // Pebble's
	client *http.Client
}

// output is what both programs write, shown when the test fails.
type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// Start runs the lab until the test ends. deSEC holds zones, with a token that may
// write what policies say.
func Start(t testing.TB, zones []string, policies []desectest.Policy) *Lab {
	t.Helper()
	l, start := begin(t)
	dns, manage := freePort(t), freePort(t)
	l.DNS = netip.MustParseAddrPort(at(dns))
	l.manage = "http://" + at(manage)
	start("pebble-challtestsrv", []string{
		"-dnsserver", at(dns), "-management", at(manage), "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "",
		"-defaultIPv4", "127.0.0.1", "-defaultIPv6", "",
	})
	l.pebbles(start)
	l.DeSEC = desectest.Start(t, &desectest.DeSEC{Token: Token, ID: TokenID, Zones: zones, Policies: policies, Changed: l.mirror})
	l.wait(func() error { return l.change("clear-txt", map[string]string{"host": "ready.test."}) })
	return l
}

// StartAt runs Pebble alone until the test ends. It looks for proofs at dns, a DNS
// server of the test's own.
func StartAt(t testing.TB, dns netip.AddrPort) *Lab {
	t.Helper()
	l, start := begin(t)
	l.DNS = dns
	l.pebbles(start)
	l.wait(func() error { return nil })
	return l
}

type starter func(name string, args []string, env ...string)

// begin returns a lab without anything in it, and what starts its programs.
func begin(t testing.TB) (*Lab, starter) {
	t.Helper()
	bin := os.Getenv("ROOTWELL_PEBBLE")
	if bin == "" {
		t.Skip("ROOTWELL_PEBBLE is not set: the lab needs Pebble")
	}
	out := &output{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the lab wrote:\n%s", out)
		}
	})
	return &Lab{t: t}, func(name string, args []string, env ...string) {
		path, err := exec.LookPath(filepath.Join(bin, name))
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(path, args...) // #nosec G204 G702 -- the lab's own programs, in tests alone.
		cmd.Stdout, cmd.Stderr, cmd.Env = out, out, append(os.Environ(), env...)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
}

// pebbles starts Pebble, which asks l.DNS.
func (l *Lab) pebbles(start starter) {
	t := l.t
	t.Helper()
	dir := t.TempDir()
	roots := serveCertificate(t, dir)
	acme, pebble := freePort(t), freePort(t)
	config, err := json.Marshal(map[string]any{"pebble": map[string]any{
		"listenAddress": at(acme), "managementListenAddress": at(pebble),
		"certificate": filepath.Join(dir, "pebble.crt"), "privateKey": filepath.Join(dir, "pebble.key"),
		"httpPort": 5002, "tlsPort": 5001, "ocspResponderURL": "", "externalAccountBindingRequired": false,
		"domainBlocklist": []string{Refused}, "retryAfter": map[string]int{"authz": 1, "order": 1}, "keyAlgorithm": "ecdsa",
		"profiles": map[string]any{"default": map[string]any{"description": "90 days", "validityPeriod": 7776000}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pebble.json"), config, 0o600); err != nil {
		t.Fatal(err)
	}
	// No sleeping before it looks, no answers refused at random, and proofs asked
	// for anew.
	start("pebble", []string{"-config", filepath.Join(dir, "pebble.json"), "-dnsserver", l.DNS.String()},
		"PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", "PEBBLE_AUTHZREUSE=0")
	l.Directory, l.pebble = "https://"+at(acme)+"/dir", "https://"+at(pebble)
	l.client = &http.Client{Timeout: 10 * time.Second, Transport: &withTerms{&http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}}
}

func at(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }

// withTerms puts Terms where Pebble has words in place of an address.
type withTerms struct{ base http.RoundTripper }

func (w *withTerms) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := w.base.RoundTrip(r)
	if err != nil || !strings.HasSuffix(r.URL.Path, "/dir") {
		return res, err
	}
	var d map[string]any
	err = json.NewDecoder(res.Body).Decode(&d)
	_ = res.Body.Close()
	if err != nil {
		return nil, err
	}
	meta, ok := d["meta"].(map[string]any)
	if !ok {
		return nil, errors.New("acmelab: the directory has no meta")
	}
	meta["termsOfService"] = Terms
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	res.Body, res.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
	res.Header.Del("Content-Length")
	return res, nil
}

// Client is an HTTP client that believes Pebble's certificate.
func (l *Lab) Client() *http.Client { return l.client }

// Roots are the roots Pebble's certificates lead to. It makes them new each time
// it starts.
func (l *Lab) Roots() (*x509.CertPool, error) {
	res, err := l.client.Get(l.pebble + "/roots/0")
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("acmelab: Pebble gave no root")
	}
	root, err := certinspect.ParseDER(block.Bytes)
	if err != nil {
		return nil, err
	}
	pool.AddCert(root)
	return pool, nil
}

// Revoked says for which reason Pebble revoked the certificate in der, or -1 when it
// did not.
func (l *Lab) Revoked(der []byte) int {
	l.t.Helper()
	c, err := certinspect.ParseDER(der)
	if err != nil {
		l.t.Fatal(err)
	}
	res, err := l.client.Get(l.pebble + "/cert-status-by-serial/" + c.SerialNumber.Text(16))
	if err != nil {
		l.t.Fatal(err)
	}
	defer res.Body.Close()
	said := struct {
		Status string
		Reason int
	}{}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&said); err != nil || said.Status != "Revoked" && said.Status != "Valid" {
		l.t.Fatalf("the state of a certificate: %+v, %v", said, err)
	}
	if said.Status == "Valid" {
		return -1
	}
	return said.Reason
}

// Point makes from a CNAME to to.
func (l *Lab) Point(from, to string) {
	l.t.Helper()
	if err := l.change("set-cname", map[string]string{"host": from + ".", "target": to + "."}); err != nil {
		l.t.Fatal(err)
	}
}

func (l *Lab) change(what string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	res, err := http.Post(l.manage+"/"+what, "application/json", bytes.NewReader(b)) // #nosec G107 -- the lab's own server.
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("acmelab: %s: %d", what, res.StatusCode)
	}
	return nil
}

// mirror shows in the DNS what deSEC took.
func (l *Lab) mirror(changes []desectest.Change) error {
	for _, c := range changes {
		host := c.Zone + "."
		if c.Sub != "" {
			host = c.Sub + "." + host
		}
		if err := l.change("clear-txt", map[string]string{"host": host}); err != nil {
			return err
		}
		for _, r := range c.Records {
			if err := l.change("set-txt", map[string]string{"host": host, "value": strings.Trim(r, `"`)}); err != nil {
				return err
			}
		}
	}
	return nil
}

// wait returns once Pebble answers, and so does what also asks.
func (l *Lab) wait(also func() error) {
	l.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		res, err := l.client.Get(l.Directory)
		if err == nil {
			_ = res.Body.Close()
			if err = also(); err == nil && res.StatusCode == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			l.t.Fatalf("the lab did not start: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// serveCertificate writes the certificate Pebble serves HTTPS with, and its key,
// into dir.
func serveCertificate(t testing.TB, dir string) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Rootwell lab"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := certinspect.ParseDER(der)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{
		"pebble.crt": {Type: "CERTIFICATE", Bytes: der}, "pebble.key": {Type: "PRIVATE KEY", Bytes: private},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return pool
}

// ports is the next port freePort tries; it never gives one twice.
var ports struct {
	sync.Mutex
	next int
}

// lowestChosen is where Linux starts choosing ports by itself, for a listener that
// names none and for the source of a connection.
const lowestChosen = 32768

// freePort finds a port that is free over TCP and UDP for one of the lab's
// programs. The program takes it only later, so it is one Linux does not choose by
// itself: nothing else can take it meanwhile.
func freePort(t testing.TB) int {
	t.Helper()
	if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		low, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\t")
		if n, err := strconv.Atoi(low); err != nil || n < lowestChosen {
			t.Fatalf("Linux chooses its ports from %q, and the lab needs %d or higher", low, lowestChosen)
		}
	}
	ports.Lock()
	defer ports.Unlock()
	if ports.next == 0 {
		n, err := rand.Int(rand.Reader, big.NewInt(8000))
		if err != nil {
			t.Fatal(err)
		}
		ports.next = 20000 + int(n.Int64())
	}
	for ; ports.next < lowestChosen; ports.next++ {
		tcp, err := net.Listen("tcp4", at(ports.next))
		if err != nil {
			continue
		}
		udp, err := net.ListenPacket("udp4", at(ports.next))
		_ = tcp.Close()
		if err != nil {
			continue
		}
		_ = udp.Close()
		ports.next++
		return ports.next - 1
	}
	t.Fatal("no port is free")
	return 0
}
