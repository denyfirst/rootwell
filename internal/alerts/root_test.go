package alerts

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// testRoot is a well-formed fingerprint of no real authority.
var testRoot = strings.TrimSuffix(strings.Repeat("AB:", 32), ":")

func noRoots(string) (*x509.CertPool, error) { return x509.NewCertPool(), nil }

// The mail server is vouched for by the public roots ("") or by one saved
// authority, named by its SHA-256 fingerprint as Certificates shows it
// (ADR 0102).
func TestTheMailAuthorityIsAFingerprintOrNone(t *testing.T) {
	for _, root := range []string{"", testRoot} {
		e := settings("starttls", 587)
		e.Root = root
		if err := e.Check(); err != nil {
			t.Fatalf("%q refused: %v", root, err)
		}
	}
	for _, root := range []string{strings.ToLower(testRoot), testRoot[3:], testRoot + ":AB", strings.ReplaceAll(testRoot, ":", ""),
		testRoot + "\n", " " + testRoot, strings.Replace(testRoot, "AB", "GZ", 1), "public"} {
		e := settings("starttls", 587)
		e.Root = root
		if !errors.Is(e.Check(), ErrEmailSettings) {
			t.Fatalf("%q accepted", root)
		}
	}
}

// Each send asks for the roots of the authority chosen for the mail server,
// and only those. When that authority is gone from Certificates, nothing is
// looked up or dialled, and the log says why.
func TestMailIsCheckedOnlyAgainstTheAuthorityChosenForIt(t *testing.T) {
	refuse := func(context.Context, string) (net.Conn, error) { return nil, errors.New("not here") }
	for _, root := range []string{"", testRoot} {
		var asked []string
		looked := false
		s := &Service{
			roots: func(r string) (*x509.CertPool, error) { asked = append(asked, r); return x509.NewCertPool(), nil },
			email: emailSender{lookup: func(context.Context, string) ([]netip.Addr, error) {
				looked = true
				return nil, errors.New("no answer")
			}, dial: refuse},
		}
		e := settings("starttls", 587)
		e.Root = root
		entry := s.deliver(context.Background(), &e, nil, "Rootwell test", "x", time.Now())
		if len(asked) != 1 || asked[0] != root || !looked || entry.Results["email"] != Explain(ErrEmailUnreachable) {
			t.Fatalf("root %q: asked %q, looked up %v, %+v", root, asked, looked, entry.Results)
		}
	}
	reached := false
	s := &Service{
		roots: func(string) (*x509.CertPool, error) { return nil, ErrEmailRoot },
		email: emailSender{
			lookup: func(context.Context, string) ([]netip.Addr, error) {
				reached = true
				return nil, errors.New("no answer")
			},
			dial: func(context.Context, string) (net.Conn, error) { reached = true; return nil, errors.New("not here") },
		},
	}
	e := settings("starttls", 587)
	e.Root = testRoot
	entry := s.deliver(context.Background(), &e, nil, "Rootwell test", "x", time.Now())
	if reached || entry.Results["email"] != Explain(ErrEmailRoot) || !strings.Contains(Explain(ErrEmailRoot), "Choose another, or a public authority") {
		t.Fatalf("with the authority gone: reached %v, %+v", reached, entry.Results)
	}
}
