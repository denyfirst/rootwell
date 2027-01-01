package renewal

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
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
	"github.com/denyfirst/rootwell/internal/renewalpolicy"
)

const labZone = "proofs.rootwell.test"

// real is Let's Encrypt's test authority through Rootwell's own connector. It can
// be switched off before and after each thing it is asked.
type real struct {
	w *world
	c *letsencrypt.Client
}

func (r real) Terms(ctx context.Context) (string, error) { return r.c.Terms(ctx) }

func (r real) Register(ctx context.Context, terms string) error {
	return r.w.out("register", func() error { return r.c.Register(ctx, terms) })
}

func (r real) Account(ctx context.Context) (a string, err error) {
	err = r.w.out("account", func() (err error) { a, err = r.c.Account(ctx); return err })
	return a, err
}

func (r real) ChangeKey(ctx context.Context, next *ecdsa.PrivateKey) error {
	return r.w.out("change key", func() error { return r.c.ChangeKey(ctx, next) })
}

func (r real) Place(ctx context.Context, names []string) (a string, err error) {
	err = r.w.out("place", func() (err error) { a, err = r.c.Place(ctx, names); return err })
	return a, err
}

func (r real) Look(ctx context.Context, address string, names []string) (o letsencrypt.Order, err error) {
	err = r.w.out("look", func() (err error) { o, err = r.c.Look(ctx, address, names); return err })
	return o, err
}

func (r real) Check(ctx context.Context, o letsencrypt.Order) error {
	return r.w.out("check", func() error { return r.c.Check(ctx, o) })
}

func (r real) Finish(ctx context.Context, o letsencrypt.Order, request []byte) (chain [][]byte, err error) {
	err = r.w.out("finish", func() (err error) { chain, err = r.c.Finish(ctx, o, request); return err })
	return chain, err
}

func (r real) RenewalInfo(ctx context.Context, der []byte) (i renewalpolicy.Information, err error) {
	err = r.w.out("when", func() (err error) { i, err = r.c.RenewalInfo(ctx, der); return err })
	return i, err
}

func (r real) Revoke(ctx context.Context, der []byte) error {
	return r.w.out("revoke", func() error { return r.c.Revoke(ctx, der) })
}

// asked is the lab's one name server, which answers for every zone.
type asked struct {
	*dnslook.Asker
	at netip.AddrPort
}

func (a asked) Servers(context.Context, string) ([][]netip.AddrPort, error) {
	return [][]netip.AddrPort{{a.at}}, nil
}

// written is the stand-in for deSEC through Rootwell's own connector.
type written struct {
	w *world
	place
}

func (p written) Add(ctx context.Context, zone string, values []value) error {
	return p.w.out("add", func() error { return p.place.Add(ctx, zone, values) })
}

func (p written) Remove(ctx context.Context, zone string, values []value) error {
	return p.w.out("remove", func() error { return p.place.Remove(ctx, zone, values) })
}

// labEngine is an engine that lives in w and works with l. Its clock is ahead by
// what is added to w.now.
func labEngine(w *world, l *acmelab.Lab) *Engine {
	e := w.engine()
	began, at := time.Now(), w.now
	e.now = func() time.Time { return time.Now().Add(w.now.Sub(at)).Add(at.Sub(began)) }
	e.waits = waits{look: 20 * time.Millisecond, settle: 50 * time.Millisecond, blind: time.Minute, giveUp: 2 * time.Minute}
	e.authority = func(key *ecdsa.PrivateKey) (authority, error) {
		c, err := letsencrypt.NewAt(l.Directory, key, l.Client(), l.Roots)
		return real{w, c}, err
	}
	e.resolver = func() (resolver, error) { return asked{dnslook.NewAt(l.DNS), l.DNS}, nil }
	e.place = func(p Place, k placeKey) (place, error) {
		c, err := desec.NewAt(l.DeSEC.Endpoint(), p.DeSEC.TokenID, k.Secret, l.DeSEC.Client())
		return written{w, &atDeSEC{Client: c}}, err
	}
	return e
}

// lab runs e in real time until done.
func (w *world) lab(e *Engine, done func() bool) {
	w.t.Helper()
	end := time.Now().Add(time.Minute)
	for !done() {
		if time.Now().After(end) {
			w.t.Fatalf("it never came to that:\n%s\n%+v", strings.Join(w.log, "\n"), w.state(e))
		}
		pause, err := e.once(context.Background())
		if err != nil {
			w.t.Fatal(err)
		}
		time.Sleep(min(pause, 50*time.Millisecond))
	}
}

func (w *world) labReady(e *Engine) {
	w.t.Helper()
	if err := e.Agree(context.Background(), acmelab.Terms); err != nil {
		w.t.Fatal(err)
	}
	if _, err := e.SetPlace(context.Background(), "", atToken(acmelab.TokenID), acmelab.Token); err != nil {
		w.t.Fatal(err)
	}
}

// labLead makes the CNAMEs of names, and says whether deSEC holds a proof for them.
func labLead(l *acmelab.Lab, names []string) (holds func() bool) {
	for _, n := range names {
		l.Point(dnsname.Challenge(n), strings.TrimPrefix(n, "*.")+"."+labZone)
	}
	return func() bool {
		return slices.ContainsFunc(names, func(n string) bool { return l.DeSEC.Records(labZone, strings.TrimPrefix(n, "*.")) != nil })
	}
}

// The engine and every connector together, against Let's Encrypt's own test
// authority: the names are proven, the certificate is renewed when a person asks,
// the time of the next is known, and all of it works on with another account key.
func TestLabRenewalFromEndToEnd(t *testing.T) {
	l := acmelab.Start(t, []string{labZone}, desectest.Zone(labZone))
	w := newWorldAt(t, time.Now())
	// The wildcard speaks for one of them, which Let's Encrypt refuses beside it.
	names := []string{"*.rootwell.test", "rootwell.test", "shop.rootwell.test", "www.shop.rootwell.test"}
	asked := []string{"*.rootwell.test", "rootwell.test", "www.shop.rootwell.test"}
	holds := labLead(l, names)
	e := labEngine(w, l)
	w.labReady(e)
	old := w.save(90*day, nil, "", names...)
	id, err := e.TurnOn(old)
	if err != nil {
		t.Fatal(err)
	}
	w.lab(e, w.proven(e))
	if r := w.only(e); r.Certificate != old || r.Trouble != nil || w.count("finish") != 0 || holds() {
		t.Fatalf("the proof: %+v", r)
	}
	for range 2 {
		w.now = w.now.Add(between)
		if err := e.Now(id); err != nil {
			t.Fatal(err)
		}
		before := w.only(e).Certificate
		w.lab(e, func() bool { r := w.only(e); return r.Trouble != nil || w.renewed(e, before)() })
		r := w.only(e)
		c, _ := w.saved(r.Certificate)
		leaf, err := x509.ParseCertificate(c.DER)
		if err != nil || r.Trouble != nil || holds() {
			t.Fatalf("the renewal: %+v %v\n%s", r.Trouble, err, strings.Join(w.log, "\n"))
		}
		if c.Replaces != before || c.KeyStatus != "matched" || !slices.Equal(dnsname.Sorted(leaf.DNSNames), asked) {
			t.Errorf("the new certificate: %+v", c)
		}
		w.lab(e, func() bool { return !w.only(e).At.IsZero() })
		if at := w.only(e).At; at.Before(leaf.NotBefore) || at.After(leaf.NotAfter) || w.count("when") == 0 {
			t.Errorf("the next would come at %s, of a certificate until %s", at, leaf.NotAfter)
		}
		if err := e.NewAccountKey(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	w.clean()

	// Somebody may have the key: another comes, and the one before it is revoked once it is
	// installed. The one that was there first was never Rootwell's to revoke.
	stolen, _ := w.saved(w.only(e).Certificate)
	if err := e.Stolen(""); err != nil {
		t.Fatal(err)
	}
	w.lab(e, w.renewed(e, stolen.Fingerprint))
	w.lab(e, func() bool { return !w.only(e).At.IsZero() })
	if l.Revoked(stolen.DER) != -1 {
		t.Error("revoked before the new one was installed")
	}
	if err := e.Installed(w.only(e).Certificate); err != nil {
		t.Fatal(err)
	}
	all := func() (done int) {
		for _, r := range w.state(e).Revocations {
			if !r.Done.IsZero() {
				done++
			}
		}
		return done
	}
	w.lab(e, func() bool { return all() == 2 })
	is, _ := w.saved(w.only(e).Certificate)
	if l.Revoked(stolen.DER) != 1 || l.Revoked(is.DER) != -1 || len(w.state(e).Revocations) != 2 {
		t.Errorf("revoked: the old one for %d, the new one for %d", l.Revoked(stolen.DER), l.Revoked(is.DER))
	}
	w.clean()
}

// Switched off at any point, the renewal ends with one new certificate, and with no
// proof left in the DNS.
func TestLabRenewalGoesOnAfterItWasSwitchedOff(t *testing.T) {
	l := acmelab.Start(t, []string{labZone}, desectest.Zone(labZone))
	renew := func(t *testing.T, name string, cut int) *world {
		w := newWorldAt(t, time.Now())
		names := []string{"*." + name + ".rootwell.test", name + ".rootwell.test"}
		holds := labLead(l, names)
		e := labEngine(w, l)
		w.labReady(e)
		old := w.save(-time.Minute, nil, "", names...) // it ended, and is due at once
		if _, err := e.TurnOn(old); err != nil {
			t.Fatal(err)
		}
		w.log, w.points, w.cutAt = nil, 0, cut
		func() {
			defer func() {
				if r := recover(); r != nil && r != (off{}) {
					panic(r)
				}
			}()
			w.lab(e, w.renewed(e, old))
		}()
		w.reopen()
		e = labEngine(w, l)
		w.lab(e, func() bool { return w.only(e).Trouble != nil || w.renewed(e, old)() })
		w.clean()
		r := w.only(e)
		if was, _ := w.saved(old); r.Trouble != nil || was.ReplacedBy != r.Certificate || holds() {
			t.Errorf("switched off at %d: %+v, a proof is left: %v\n%s", cut, r.Trouble, holds(), strings.Join(w.log, "\n"))
		}
		return w
	}
	all := renew(t, "whole", 0).points
	if all < 20 {
		t.Fatalf("only %d points were passed", all)
	}
	for cut := 1; cut <= all; cut++ {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			renew(t, "s"+strings.Repeat("a", cut), cut)
		})
	}
}
