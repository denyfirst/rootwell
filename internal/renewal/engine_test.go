package renewal

import (
	"context"
	"crypto/x509"
	"slices"
	"strings"
	"testing"
	"time"
)

var shop = []string{"*.shop.example.com", "example.com", "shop.example.com"}

// proven is done once the names of the one renewal were proven and nothing is left
// of it.
func (w *world) proven(e *Engine) func() bool {
	return func() bool { r := w.only(e); return !r.Prove && r.Order == nil && w.left() == 0 }
}

// renewed is done once the certificate that was called old has a newer one in its
// place, and nothing is left of the order.
func (w *world) renewed(e *Engine, old string) func() bool {
	return func() bool { r := w.only(e); return r.Certificate != old && r.Order == nil && w.left() == 0 }
}

func TestACertificateRenewsWithNobodySignedIn(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.lead(shop...)
	e := w.engine()
	old := w.save(90*day, nil, "", "shop.example.com", "*.shop.example.com", "Example.com")
	w.ready(e)
	began := w.now
	if _, err := e.TurnOn(old); err != nil {
		t.Fatal(err)
	}

	// The names are proven at once, and no certificate is asked for.
	w.run(e, w.proven(e))
	r := w.only(e)
	if !slices.Equal(r.Names, shop) || r.Certificate != old || r.Trouble != nil || r.Proven.IsZero() || w.now.Sub(began) > 10*time.Minute {
		t.Fatalf("after the proof: %+v", r)
	}
	if w.issued != 0 || w.count("finish") != 0 || w.count("place") != 1 || w.count("check") != 1 {
		t.Fatalf("a proof of the names did more than that:\n%s", strings.Join(w.log, "\n"))
	}
	w.clean()

	// Then it waits for the moment that was picked, and asks for the time again
	// every six hours without picking another.
	w.run(e, func() bool { return !w.only(e).At.IsZero() })
	w.nap = 3 * time.Hour
	at := w.only(e).At
	from, to := began.Add(60*day-2*day), began.Add(60*day+2*day)
	if at.Before(from) || at.After(to) {
		t.Fatalf("it would renew at %s, not between %s and %s", at, from, to)
	}
	w.run(e, func() bool { return w.now.After(at.Add(-w.nap)) })
	if r := w.only(e); !r.At.Equal(at) || w.issued != 0 {
		t.Fatalf("the moment moved from %s to %s, %d certificates", at, r.At, w.issued)
	}
	if asked := w.count("when"); asked < 200 || asked > 260 {
		t.Errorf("the time was asked for %d times in two months", asked)
	}
	w.run(e, w.renewed(e, old))
	if late := w.now.Sub(at); late > 10*time.Minute+w.nap {
		t.Errorf("the renewal took %s", late)
	}

	next := w.only(e).Certificate
	was, _ := w.saved(old)
	is, ok := w.saved(next)
	if !ok || was.ReplacedBy != next || is.Replaces != old || is.Owner != "Ada" || !slices.Equal(is.Locations, []string{"web-1"}) ||
		is.KeyStatus != "matched" || !is.HasPrivateKey || len(is.IssuerDER) != 1 || w.issued != 1 {
		t.Fatalf("the new certificate: %+v\nthe old one: %+v", is, was)
	}
	leaf, err := x509.ParseCertificate(is.DER)
	if err != nil || !slices.Equal(leaf.DNSNames, shop) {
		t.Fatalf("its names: %v %v", leaf.DNSNames, err)
	}
	w.clean()

	// And again, and again.
	w.nap = 6 * time.Hour
	for range 2 {
		before := w.only(e).Certificate
		w.run(e, w.renewed(e, before))
	}
	if w.issued != 3 {
		t.Errorf("%d certificates after three renewals", w.issued)
	}
}

// After a crash at any point the same order goes on: one certificate comes, and
// nothing is left in the DNS or in the vault.
func TestARenewalGoesOnAfterItWasSwitchedOffAnywhere(t *testing.T) {
	t.Parallel()
	start := func(t *testing.T, cutAt int) (w *world, old string) {
		w, _, old = dueWorld(t)
		w.cutAt = cutAt
		return w, old
	}
	whole, old := start(t, 0)
	e := whole.engine()
	whole.run(e, whole.renewed(e, old))
	all := whole.points
	if all < 25 {
		t.Fatalf("only %d points were passed", all)
	}
	for cut := 1; cut <= all; cut++ {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			w, old := start(t, cut)
			func() {
				defer func() {
					if r := recover(); r != nil && r != (off{}) {
						panic(r)
					}
				}()
				e := w.engine()
				w.run(e, w.renewed(e, old))
			}()
			w.reopen()
			e := w.engine()
			w.run(e, w.renewed(e, old))
			w.clean()
			if w.issued != 1 {
				t.Errorf("%d certificates were made", w.issued)
			}
			placed := w.count("place")
			if wrote := slices.ContainsFunc(w.log, func(l string) bool {
				return strings.HasPrefix(l, "off after: place") || l == "off after: written"
			}); placed != 1 && !(placed == 2 && wrote) {
				t.Errorf("%d orders were placed", placed)
			}
			if r := w.only(e); r.Trouble != nil {
				t.Errorf("a crash was taken for trouble: %+v", r.Trouble)
			}
			if was, _ := w.saved(old); was.ReplacedBy != w.only(e).Certificate {
				t.Errorf("the old one leads to %q", was.ReplacedBy)
			}
			if waits := w.state(e).Waiting; len(waits) != 1 || waits[0].Before != old {
				t.Errorf("waiting to be installed: %+v", waits)
			}
			if t.Failed() {
				t.Logf("%s", strings.Join(w.log, "\n"))
			}
		})
	}
}

// reopen closes the vault and opens it again, as a start does.
func (w *world) reopen() {
	w.t.Helper()
	if err := w.v.Close(); err != nil {
		w.t.Fatal(err)
	}
	w.open()
}

func TestNothingRunsOnceItIsToldToStop(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e := w.engine()
	ctx, stop := context.WithCancel(context.Background())
	stop()
	for range 50 { // the turn is free as well, so it is chance which of the two is seen
		if _, err := e.once(ctx); err == nil {
			t.Fatal("a step was taken after the stop")
		}
	}
}
