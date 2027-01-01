package letsencrypt_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/acmelab"
	"github.com/denyfirst/rootwell/internal/desec"
	"github.com/denyfirst/rootwell/internal/desec/desectest"
	"github.com/denyfirst/rootwell/internal/dnslook"
	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/letsencrypt"
)

const proofZone = "proofs.rootwell.test"

func labKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func labClient(t *testing.T, l *acmelab.Lab, key *ecdsa.PrivateKey) *letsencrypt.Client {
	t.Helper()
	c, err := letsencrypt.NewAt(l.Directory, key, l.Client(), l.Roots)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func labRequest(t *testing.T, key *ecdsa.PrivateKey, names []string) []byte {
	t.Helper()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, key)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

// show writes order's proofs through deSEC where the CNAMEs of their records lead,
// waits until the DNS shows them, and returns what has to be removed.
func show(t *testing.T, l *acmelab.Lab, order letsencrypt.Order) (zone string, proofs []desec.Proof) {
	t.Helper()
	ctx := context.Background()
	provider, err := desec.NewAt(l.DeSEC.Endpoint(), acmelab.TokenID, acmelab.Token, l.DeSEC.Client())
	if err != nil {
		t.Fatal(err)
	}
	grants, err := provider.Grants(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dns := dnslook.NewAt(l.DNS)
	for _, p := range order.Proofs {
		record, err := dns.Follow(ctx, p.Record)
		if err != nil {
			t.Fatal(err)
		}
		if zone, err = provider.Zone(ctx, grants, record); err != nil {
			t.Fatal(err)
		}
		proofs = append(proofs, desec.Proof{Record: record, Value: p.Value})
	}
	if err := provider.Add(ctx, zone, proofs); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := provider.Remove(context.Background(), zone, proofs); err != nil {
			t.Error(err)
		}
		for _, p := range proofs {
			sub, _ := dnsname.Under(p.Record, zone)
			if left := l.DeSEC.Records(zone, sub); left != nil {
				t.Errorf("%s still holds %q", p.Record, left)
			}
		}
	})
	return zone, proofs
}

// TestLabCertificateFromEndToEnd takes every connector through one certificate
// against Let's Encrypt's own test authority: a name and its wildcard, proven in
// a zone that a CNAME leads to.
func TestLabCertificateFromEndToEnd(t *testing.T) {
	ctx := context.Background()
	l := acmelab.Start(t, []string{proofZone}, desectest.Zone(proofZone))
	names := []string{"*.rootwell.test", "rootwell.test", "www.shop.rootwell.test"}
	l.Point("_acme-challenge.rootwell.test", "rootwell.test."+proofZone)
	l.Point("_acme-challenge.www.shop.rootwell.test", "shop.rootwell.test."+proofZone)
	account := labKey(t)
	c := labClient(t, l, account)

	if _, err := c.Account(ctx); !errors.Is(err, letsencrypt.ErrAccount) {
		t.Fatalf("a key nobody registered: %v", err)
	}
	if _, err := c.Place(ctx, names); !errors.Is(err, letsencrypt.ErrAccount) {
		t.Fatalf("an order without an account: %v", err)
	}
	terms, err := c.Terms(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // a second time finds the first account
		if err := c.Register(ctx, terms); err != nil {
			t.Fatal(err)
		}
	}
	address, err := c.Place(ctx, names)
	if err != nil {
		t.Fatal(err)
	}
	order, err := c.Look(ctx, address, names)
	if err != nil || order.State != letsencrypt.Pending || len(order.Proofs) != len(names) || time.Until(order.Expires) <= 0 {
		t.Fatalf("the order: %+v, %v", order, err)
	}
	zone, proofs := show(t, l, order)
	servers := dnslook.NewAt(l.DNS)
	for _, p := range proofs {
		// A name and its wildcard are proven at one record, by two values.
		if got, err := servers.Look(ctx, oneServer(l), p.Record, p.Value); err != nil || !got.Everywhere() {
			t.Fatalf("%s in %s: %+v, %v", p.Record, zone, got, err)
		}
	}
	if err := c.Check(ctx, order); err != nil {
		t.Fatal(err)
	}

	// As after a crash: another client, and nothing but the address and the request.
	key := labKey(t)
	csr := labRequest(t, key, names)
	c = labClient(t, l, account)
	if order, err = c.Look(ctx, address, names); err != nil || order.State != letsencrypt.Ready {
		t.Fatalf("after the check: %+v, %v", order, err)
	}
	chain, err := c.Finish(ctx, order, csr)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil || !key.PublicKey.Equal(leaf.PublicKey) || !slices.Equal(dnsname.Sorted(leaf.DNSNames), names) {
		t.Fatalf("the certificate: %v", err)
	}
	if order, err = c.Look(ctx, address, names); err != nil || order.State != letsencrypt.Issued {
		t.Fatalf("after it was issued: %+v, %v", order, err)
	}
	if again, err := c.Finish(ctx, order, csr); err != nil || !slices.Equal(again[0], chain[0]) {
		t.Errorf("the same order gave another certificate, or none: %v", err)
	}
	info, err := c.RenewalInfo(ctx, chain[0])
	if err != nil || info.Window.Start.Before(leaf.NotBefore) || info.Window.End.After(leaf.NotAfter) {
		t.Errorf("when to renew: %+v, %v", info, err)
	}

	// Only the account that got it has it revoked, and once is enough.
	other := labClient(t, l, labKey(t))
	if err := other.Register(ctx, terms); err != nil {
		t.Fatal(err)
	}
	if err := other.Revoke(ctx, chain[0]); !errors.Is(err, letsencrypt.ErrAnswer) || l.Revoked(chain[0]) != -1 {
		t.Errorf("another account revoked it: %v", err)
	}
	for range 2 {
		if err := c.Revoke(ctx, chain[0]); err != nil || l.Revoked(chain[0]) != 1 {
			t.Errorf("revoked: %v, for reason %d", err, l.Revoked(chain[0]))
		}
	}
}

func oneServer(l *acmelab.Lab) [][]netip.AddrPort { return [][]netip.AddrPort{{l.DNS}} }

func TestLabFailuresSayWhatFailed(t *testing.T) {
	ctx := context.Background()
	l := acmelab.Start(t, []string{"rootwell.test"}, desectest.Record("rootwell.test", "_acme-challenge.shop"))
	c := labClient(t, l, labKey(t))
	if err := c.Register(ctx, "https://ca.test/an-older-one"); !errors.Is(err, letsencrypt.ErrTerms) {
		t.Fatalf("an agreement nobody shows: %v", err)
	}
	if err := c.Register(ctx, acmelab.Terms); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Place(ctx, []string{acmelab.Refused}); !errors.Is(err, letsencrypt.ErrName) {
		t.Errorf("a name it gives no certificate for: %v", err)
	}
	var f *letsencrypt.Failure
	names := []string{"shop.rootwell.test"}
	address, err := c.Place(ctx, names)
	if err != nil {
		t.Fatal(err)
	}
	missing, err := c.Look(ctx, address, names)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Check(ctx, missing); !errors.Is(err, letsencrypt.ErrProof) || !errors.As(err, &f) || !slices.Equal(f.Names, names) {
		t.Errorf("a proof that is not there: %v, %+v", err, f)
	}
	if order, err := c.Look(ctx, address, names); err != nil || order.State != letsencrypt.Over {
		t.Errorf("the order it was for: %+v, %v", order, err)
	}
}

func TestLabAccountKeyIsChanged(t *testing.T) {
	ctx := context.Background()
	l := acmelab.Start(t, []string{"rootwell.test"}, desectest.Zone("rootwell.test"))
	old, next := labKey(t), labKey(t)
	c := labClient(t, l, old)
	if err := c.Register(ctx, acmelab.Terms); err != nil {
		t.Fatal(err)
	}
	before, err := c.Account(ctx)
	if err != nil || !strings.HasPrefix(before, "https://") {
		t.Fatalf("the account's address: %q %v", before, err)
	}
	if err := c.ChangeKey(ctx, next); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Place(ctx, []string{"shop.rootwell.test"}); err != nil {
		t.Errorf("the client goes on with the new key: %v", err)
	}
	if after, err := labClient(t, l, next).Account(ctx); err != nil || after != before {
		t.Errorf("the new key has %q, not %q: %v", after, before, err)
	}
	if _, err := labClient(t, l, old).Account(ctx); !errors.Is(err, letsencrypt.ErrAccount) {
		t.Errorf("the old key still has the account: %v", err)
	}
}
