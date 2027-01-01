package renewal

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/certstore"
	"github.com/denyfirst/rootwell/internal/desec"
	"github.com/denyfirst/rootwell/internal/letsencrypt"
	"github.com/denyfirst/rootwell/internal/publicinventory"
	"github.com/denyfirst/rootwell/internal/renewalpolicy"
	"github.com/denyfirst/rootwell/internal/vault"
)

func (w *world) accountKeys(e *Engine) (a Account, k accountKey) {
	w.t.Helper()
	if err := e.read(func(t *vault.Tx) (err error) {
		a, k, _, err = e.keys(t)
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	return a, k
}

// cut runs do in an engine that is switched off at point n, and starts another. It
// says whether that point was reached.
func (w *world) cut(n int, do func(*Engine)) (e *Engine, reached bool) {
	w.t.Helper()
	w.points, w.cutAt = 0, n
	func() {
		defer func() {
			switch r := recover(); r {
			case nil:
			case off{}:
				reached = true
			default:
				panic(r)
			}
		}()
		do(w.engine())
	}()
	w.reopen()
	return w.engine(), reached
}

// An account is never opened with a key that is not kept, and never a second time
// because an answer was lost or Rootwell stopped.
func TestOneAccountIsOpenedWhateverHappens(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for n := 1; ; n++ {
		w := newWorld(t)
		e, reached := w.cut(n, func(e *Engine) {
			if err := e.Agree(ctx, agreement); err != nil {
				t.Error(err)
			}
		})
		if !reached {
			if n < 6 {
				t.Errorf("only %d points were passed", n)
			}
			break
		}
		if err := e.Agree(ctx, agreement); err != nil {
			t.Fatal(err)
		}
		a, k := w.accountKeys(e)
		key, err := readAccountKey(k.Key)
		if err != nil || len(w.accounts) != 1 || a.Address != w.accounts[thumb(key)] || a.Address == "" || a.Terms != agreement || !a.Agreed.Equal(w.now) {
			t.Errorf("point %d: %d accounts, %+v, %v", n, len(w.accounts), a, err)
		}
	}
	for _, what := range []string{"register", "account"} {
		w := newWorld(t)
		e := w.engine()
		w.lose = func(now string) error {
			if now == what {
				return fails(letsencrypt.ErrDown)
			}
			return nil
		}
		if err := e.Agree(ctx, agreement); !errors.Is(err, letsencrypt.ErrDown) || w.state(e).Account.Address != "" {
			t.Errorf("%q was lost: %v, %+v", what, err, w.state(e).Account)
		}
		if _, err := e.Get(shop); !errors.Is(err, ErrNoAccount) {
			t.Errorf("an account that is not known to be open was used: %v", err)
		}
		w.lose = nil
		if err := e.Agree(ctx, agreement); err != nil || len(w.accounts) != 1 || w.state(e).Account.Address == "" {
			t.Errorf("after %q was lost: %v, %d accounts", what, err, len(w.accounts))
		}
	}
}

func TestOnlyTheAgreementAPersonReadIsAgreedTo(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e, ctx := w.engine(), context.Background()
	if terms, err := e.Terms(ctx); err != nil || terms != agreement || len(w.accounts) != 0 {
		t.Fatalf("the terms: %q %v", terms, err)
	}
	if err := e.Agree(ctx, agreement+"/old"); !errors.Is(err, letsencrypt.ErrTerms) || len(w.accounts) != 0 {
		t.Errorf("an agreement that is not in force: %v", err)
	}
	if w.state(e).Account.Address != "" {
		t.Error("an account is shown that was never opened")
	}
}

// The account has exactly one key, and Rootwell has it, however the change ends.
func TestTheAccountsKeyChangesWhateverHappens(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	check := func(w *world, e *Engine, before *ecdsa.PrivateKey, changed bool) {
		t.Helper()
		if _, err := e.account(ctx); err != nil {
			t.Errorf("the account is lost: %v", err)
			return
		}
		_, k := w.accountKeys(e)
		key, err := readAccountKey(k.Key)
		if err != nil || k.Next != nil || w.accounts[thumb(key)] == "" || len(w.accounts) != 1 || changed && key.Equal(before) {
			t.Errorf("after the change: %v, %d accounts, a second key: %v", err, len(w.accounts), k.Next != nil)
		}
	}
	for n := 1; ; n++ {
		w := newWorld(t)
		w.ready(w.engine())
		_, k := w.accountKeys(w.engine())
		before, _ := readAccountKey(k.Key)
		e, reached := w.cut(n, func(e *Engine) {
			if err := e.NewAccountKey(ctx); err != nil {
				t.Error(err)
			}
		})
		check(w, e, before, !reached)
		if !reached {
			if n < 5 {
				t.Errorf("only %d points were passed", n)
			}
			break
		}
	}
	for _, lost := range []bool{false, true} {
		w := newWorld(t)
		e := w.engine()
		w.ready(e)
		_, k := w.accountKeys(e)
		before, _ := readAccountKey(k.Key)
		fail := func(what string) error {
			if what == "change key" {
				return fails(letsencrypt.ErrDown)
			}
			return nil
		}
		if lost {
			w.lose = fail
		} else {
			w.refuse = fail
		}
		if err := e.NewAccountKey(ctx); !errors.Is(err, letsencrypt.ErrDown) {
			t.Errorf("a change that failed says %v", err)
		}
		if _, k := w.accountKeys(e); k.Next == nil {
			t.Error("the key that may have been taken was thrown away")
		}
		w.lose, w.refuse = nil, nil
		check(w, e, before, lost)
		// Agreeing anew in between settles it too.
		w.lose = fail
		_ = e.NewAccountKey(ctx)
		w.lose = nil
		if err := e.Agree(ctx, agreement); err != nil {
			t.Error(err)
		}
		check(w, e, before, true)
	}
	w := newWorld(t)
	if err := w.engine().NewAccountKey(ctx); !NeedsTerms(err) || NeedsTerms(ErrNoPlace) || NeedsTerms(nil) {
		t.Errorf("without an account: %v", err)
	}
}

func TestWhatCannotRenewIsNotTurnedOn(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e, ctx := w.engine(), context.Background()
	good := w.save(90*day, nil, "", "example.com")
	if _, err := e.TurnOn(good); !errors.Is(err, ErrNoAccount) {
		t.Errorf("without an account: %v", err)
	}
	if err := e.Agree(ctx, agreement); err != nil {
		t.Fatal(err)
	}
	if _, err := e.TurnOn(good); !errors.Is(err, ErrNoPlace) {
		t.Errorf("without a DNS key: %v", err)
	}
	if _, err := e.SetPlace(ctx, "", atToken(tokenID), token); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	self := func(edit func(*x509.Certificate)) string {
		c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "example.com"},
			NotBefore: w.now.Add(-time.Hour), NotAfter: w.now.Add(90 * day), DNSNames: []string{"example.com"}, BasicConstraintsValid: true}
		edit(c)
		der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return w.keep(parsed, key, "")
	}
	many := make([]string, 26)
	for i := range many {
		many[i] = fmt.Sprintf("s%d.example.com", i)
	}
	for name, edit := range map[string]func(*x509.Certificate){
		"an address":        func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(192, 0, 2, 1)} },
		"a mail address":    func(c *x509.Certificate) { c.EmailAddresses = []string{"ada@example.com"} },
		"no name":           func(c *x509.Certificate) { c.DNSNames = nil },
		"a name of the LAN": func(c *x509.Certificate) { c.DNSNames = []string{"example.com", "printer"} },
		"too many names":    func(c *x509.Certificate) { c.DNSNames = many },
	} {
		if _, err := e.TurnOn(self(edit)); !errors.Is(err, ErrNames) {
			t.Errorf("%s: %v", name, err)
		}
	}
	authority := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "example.com"}, DNSNames: []string{"example.com"},
		NotBefore: w.now.Add(-time.Hour), NotAfter: w.now.Add(90 * day), BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, authority, authority, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Names(publicinventory.Record{DER: der}); !errors.Is(err, ErrNames) {
		t.Errorf("an authority: %v", err)
	}
	if _, err := Names(publicinventory.Record{DER: []byte("no certificate")}); !errors.Is(err, ErrNames) {
		t.Errorf("not a certificate: %v", err)
	}
	newer := w.save(100*day, nil, good, "example.com")
	for name, test := range map[string]struct {
		fingerprint string
		want        error
	}{
		"nothing":             {"", ErrNotFound},
		"one not in the list": {strings.Repeat("AB:", 31) + "AB", ErrNotFound},
		"one replaced":        {good, ErrReplaced},
	} {
		if _, err := e.TurnOn(test.fingerprint); !errors.Is(err, test.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(w.state(e).Renewals) != 0 {
		t.Fatal("a refused one renews")
	}
	id, err := e.TurnOn(newer)
	if r := w.only(e); err != nil || r.ID != id || !r.Prove || r.Certificate != newer {
		t.Errorf("a good one: %+v %v", r, err)
	}
	if _, err := e.TurnOn(newer); !errors.Is(err, ErrAlready) {
		t.Errorf("twice: %v", err)
	}
	for name, names := range map[string][]string{"none": nil, "an address": {"192.0.2.1"}, "a name of the LAN": {"printer"}, "too many": many, "two stars": {"*.*.example.com"}} {
		if _, err := e.Get(names); !errors.Is(err, ErrNames) {
			t.Errorf("a new one for %s: %v", name, err)
		}
	}
	if len(w.log) != 2 { // the account: opened, and its address read
		t.Errorf("something went out for them: %v", w.log)
	}
}

func TestANewCertificateFromNamesAlone(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.lead(shop...)
	e := w.engine()
	w.ready(e)
	id, err := e.Get([]string{"Shop.example.com", "*.shop.example.com", "example.com", "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Get(shop); !errors.Is(err, ErrAlready) {
		t.Errorf("the same names twice: %v", err)
	}
	began := w.now
	w.run(e, w.renewed(e, ""))
	r := w.only(e)
	c, ok := w.saved(r.Certificate)
	if !ok || r.ID != id || !slices.Equal(r.Names, shop) || c.Replaces != "" || c.KeyStatus != "matched" || w.issued != 1 || w.now.Sub(began) > 10*time.Minute {
		t.Errorf("the new one: %+v %+v", r, c)
	}
	w.clean()
	// It renews from then on.
	w.nap = 6 * time.Hour
	w.run(e, w.renewed(e, r.Certificate))
	if next, _ := w.saved(w.only(e).Certificate); next.Replaces != r.Certificate {
		t.Errorf("its renewal took the place of %q", next.Replaces)
	}
}

// One that ended already is renewed at once, without a proof of its own before.
func TestACertificateThatEndedIsRenewedAtOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.lead(shop...)
	e := w.engine()
	w.ready(e)
	old := w.save(-time.Minute, nil, "", shop...)
	if _, err := e.TurnOn(old); err != nil {
		t.Fatal(err)
	}
	began := w.now
	w.run(e, w.renewed(e, old))
	if took := w.now.Sub(began); took > 10*time.Minute || w.count("place") != 1 || w.only(e).Prove {
		t.Errorf("it took %s and %d orders: %+v", took, w.count("place"), w.only(e))
	}
}

// What a person waits for comes before any question about later.
func TestWhatAPersonWaitsForComesFirst(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.lead(shop...)
	e := w.engine()
	w.ready(e)
	if _, err := e.TurnOn(w.save(80*day, nil, "", "shop.example.com")); err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(time.Second)
	if _, err := e.Get([]string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	w.run(e, func() bool { return w.issued == 1 })
	if w.count("place") != 2 || w.count("when") != 0 {
		t.Errorf("it went so:\n%s", strings.Join(w.log, "\n"))
	}
}

// Other names have to be proven again, and a certificate Let's Encrypt cannot renew
// ends the renewal.
func TestARenewalFollowsWhatAPersonDid(t *testing.T) {
	t.Parallel()
	w, e, old := dueWorld(t)
	w.now = w.now.Add(-50 * day)
	middle := w.save(90*day, nil, old, "shop.example.com", "example.com", "*.shop.example.com")
	newest := w.save(91*day, nil, middle, "example.com", "*.shop.example.com", "new.example.com", "shop.example.com")
	w.lead("new.example.com")
	id := w.only(e).ID
	w.run(e, func() bool { return w.only(e).Certificate != old })
	r := w.only(e)
	if r.Certificate != newest || r.ID != id || !r.Prove || !slices.Equal(r.Names, []string{"*.shop.example.com", "example.com", "new.example.com", "shop.example.com"}) ||
		!r.At.IsZero() || r.Proven.IsZero() {
		t.Fatalf("it follows with %+v", r)
	}
	w.run(e, w.proven(e))
	if w.issued != 0 || !w.only(e).Proven.After(r.Proven) {
		t.Errorf("the new names were not proven: %+v", w.only(e))
	}

	// The same names again: there is nothing to prove.
	more := []string{"example.com", "*.shop.example.com", "new.example.com", "shop.example.com"}
	same := w.save(92*day, nil, newest, more...)
	w.run(e, func() bool { return w.only(e).Certificate == same })
	if w.only(e).Prove {
		t.Error("the same names are proven again")
	}

	// A person had the newest renewed by a second one: one of the two goes.
	last := w.save(93*day, nil, same, more...)
	if _, err := e.TurnOn(last); err != nil {
		t.Fatal(err)
	}
	w.run(e, func() bool { return len(w.state(e).Renewals) == 1 })
	if r := w.only(e); r.Certificate != last {
		t.Errorf("left is %+v", r)
	}

	// Not one Let's Encrypt can renew.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: w.now.Add(-time.Hour), NotAfter: w.now.Add(99 * day), DNSNames: more, IPAddresses: []net.IP{net.IPv4(192, 0, 2, 1)}}
	der, _ := x509.CreateCertificate(rand.Reader, c, w.middle, key.Public(), w.middleKey)
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	w.keep(parsed, key, last)
	w.run(e, func() bool { return len(w.state(e).Renewals) == 0 })
}

func TestTryNow(t *testing.T) {
	t.Parallel()
	w, e, old := dueWorld(t)
	id := w.only(e).ID
	w.refuse = func(string) error { return fails(letsencrypt.ErrDown) }
	w.run(e, w.troubled(e))
	if err := e.Now(id); !errors.Is(err, ErrSoon) {
		t.Errorf("a moment after a try: %v", err)
	}
	w.refuse, w.now = nil, w.now.Add(between)
	if err := e.Now(id); err != nil {
		t.Fatal(err)
	}
	w.run(e, func() bool { return w.only(e).Order != nil })
	if err := e.Now(id); !errors.Is(err, ErrRunning) {
		t.Errorf("while one runs: %v", err)
	}
	w.run(e, w.renewed(e, old))

	// One that is not due comes at once too, as after a stolen key.
	next := w.only(e).Certificate
	w.now = w.now.Add(day)
	if err := e.Now(id); err != nil {
		t.Fatal(err)
	}
	began := w.now
	w.run(e, w.renewed(e, next))
	if took := w.now.Sub(began); took > 10*time.Minute || w.only(e).Soon {
		t.Errorf("it took %s: %+v", took, w.only(e))
	}
	next = w.only(e).Certificate
	w.now = w.now.Add(day)
	w.run(e, func() bool { return !w.only(e).At.IsZero() })
	still := 0
	w.run(e, func() bool { still++; return still > 50 })
	if w.only(e).Certificate != next || w.issued != 2 {
		t.Errorf("asked for once, it was renewed %d times", w.issued)
	}

	// One whose certificate waits is asked for at once.
	w.lose = func(what string) error {
		if what == "finish" {
			return fails(letsencrypt.ErrDown)
		}
		return nil
	}
	if err := e.Now(id); err != nil {
		t.Fatal(err)
	}
	w.run(e, w.troubled(e))
	w.lose, w.now = nil, w.now.Add(between)
	if err := e.Now(id); err != nil {
		t.Fatal(err)
	}
	began = w.now
	w.run(e, w.renewed(e, next))
	if took := w.now.Sub(began); took > time.Minute || w.issued != 3 {
		t.Errorf("it took %s, %d made", took, w.issued)
	}
	// A proof that failed is only proven again.
	other := w.save(90*day, nil, "", "example.com")
	id, err := e.TurnOn(other)
	if err != nil {
		t.Fatal(err)
	}
	find := func() Renewal {
		for _, r := range w.state(e).Renewals {
			if r.ID == id {
				return r
			}
		}
		t.Fatal("it is gone")
		return Renewal{}
	}
	w.refuse = func(string) error { return fails(letsencrypt.ErrDown) }
	w.run(e, func() bool { return find().Trouble != nil })
	w.refuse, w.now = nil, w.now.Add(between)
	if err := e.Now(id); err != nil {
		t.Fatal(err)
	}
	w.run(e, func() bool { return !find().Prove })
	if r := find(); r.Certificate != other || r.Soon || r.Trouble != nil || w.issued != 3 {
		t.Errorf("a proof that was tried again: %+v, %d made", r, w.issued)
	}
	for _, id := range []string{"", "no", strings.Repeat("a", 32)} {
		if err := e.Now(id); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v", id, err)
		}
		if err := e.TurnOff(id); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v", id, err)
		}
	}
}

func TestDNSKeysAreCheckedKeptAndForgotten(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e, ctx := w.engine(), context.Background()
	w.wide = desec.ErrOpen
	if _, err := e.SetPlace(ctx, "", atToken(tokenID), token); !errors.Is(err, desec.ErrOpen) || len(w.state(e).Places) != 0 {
		t.Errorf("a key that may write anything: %v", err)
	}
	w.wide = nil
	if _, err := e.SetPlace(ctx, "", atToken(tokenID), token+"x"); !errors.Is(err, desec.ErrToken) || len(w.state(e).Places) != 0 {
		t.Errorf("a wrong key: %v", err)
	}
	if _, err := e.SetPlace(ctx, newID(), atToken(tokenID), token); !errors.Is(err, ErrNotFound) {
		t.Errorf("for a place that is not there: %v", err)
	}
	first, err := e.SetPlace(ctx, "", atToken(tokenID), token)
	if err != nil || first.DeSEC == nil || !slices.Equal(first.Grants, []Grant{{Zone: proofsZone}}) {
		t.Fatalf("a good key: %+v %v", first, err)
	}
	w.now = w.now.Add(day)
	again, err := e.SetPlace(ctx, first.ID, atToken(tokenID), token)
	if err != nil || again.ID != first.ID || !again.Added.Equal(first.Added) || len(w.state(e).Places) != 1 {
		t.Errorf("a new key for it: %+v %v", again, err)
	}
	was := e.place
	e.place = func(Place, placeKey) (place, error) { return service{w}, nil } // it would be taken
	if p, err := e.SetPlace(ctx, first.ID, At{Own: &someOwn}, token); !errors.Is(err, ErrOtherPlace) || p.ID != "" || w.state(e).Places[0].DeSEC == nil {
		t.Errorf("a key for another place: %+v %v", p, err)
	}
	e.place = was
	for range maxPlaces - 1 {
		if _, err := e.SetPlace(ctx, "", atToken(tokenID), token); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.SetPlace(ctx, "", atToken(tokenID), token); !errors.Is(err, ErrPlaces) {
		t.Errorf("one too many: %v", err)
	}
	if err := e.RemovePlace(first.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.RemovePlace(first.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("twice: %v", err)
	}
	if err := w.v.View(func(t *vault.Tx) error {
		if _, _, err := t.Get(kindPlaceKey, first.ID); !errors.Is(err, vault.ErrMissing) {
			w.t.Errorf("the key is there still: %v", err)
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
}

// A new key, or a new agreement, brings forward only the tries that waited for it.
func TestOnlyWhatWasMendedIsTriedAtOnce(t *testing.T) {
	t.Parallel()
	w, e, _ := dueWorld(t)
	w.refuse = func(what string) error {
		if strings.HasPrefix(what, "place") {
			return &letsencrypt.Failure{Reason: letsencrypt.ErrLimit, Wait: 9 * time.Hour}
		}
		return nil
	}
	w.run(e, w.troubled(e))
	next := w.only(e).Next
	if _, err := e.SetPlace(context.Background(), w.state(e).Places[0].ID, atToken(tokenID), token); err != nil {
		t.Fatal(err)
	}
	if err := e.Agree(context.Background(), agreement); err != nil {
		t.Fatal(err)
	}
	if r := w.only(e); !r.Next.Equal(next) || next.IsZero() {
		t.Errorf("a limit is not waited for any more: %s, not %s", r.Next, next)
	}
}

// The proofs of a place that is forgotten are forgotten with it, and those of
// another place stay on the list.
func TestAForgottenPlaceTakesItsProofsAlong(t *testing.T) {
	t.Parallel()
	w, e, _ := dueWorld(t)
	w.run(e, func() bool { o := w.only(e).Order; return o != nil && o.Step == Showing })
	place, other := w.state(e).Places[0].ID, newID()
	mine := proof{Order: newID(), Place: other, Zone: proofsZone, Record: "x." + proofsZone, Value: proofOf("a", "b"), Names: []string{"x.example.com"}}
	if err := e.write(func(t *vault.Tx) error { return put(t, kindProof, e.proofID(mine), mine) }); err != nil {
		t.Fatal(err)
	}
	if err := e.RemovePlace(place); err != nil {
		t.Fatal(err)
	}
	var left []proof
	if err := e.read(func(t *vault.Tx) (err error) { left, err = e.proofs(t); return err }); err != nil || len(left) != 1 || left[0].Place != other {
		t.Errorf("left on the list: %+v %v", left, err)
	}
	// Its place cannot be opened: it is tried less and less often, and stops nothing.
	tries := func() int {
		if err := e.read(func(t *vault.Tx) (err error) { left, err = e.proofs(t); return err }); err != nil || len(left) != 1 {
			t.Fatal(left, err)
		}
		return left[0].Tries
	}
	w.run(e, func() bool { return tries() == 3 })
}

func TestTheNewKeyIsOfTheOldOnesKind(t *testing.T) {
	t.Parallel()
	rsaKey := func(bits int) crypto.Signer {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	curve := func(c elliptic.Curve) crypto.Signer {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	_, edwards, _ := ed25519.GenerateKey(rand.Reader)
	kind := func(k any) string {
		switch k := k.(type) {
		case *rsa.PrivateKey:
			return fmt.Sprint("RSA ", k.N.BitLen())
		case *ecdsa.PrivateKey:
			return k.Curve.Params().Name
		}
		return "another"
	}
	w := newWorld(t)
	for name, test := range map[string]struct {
		old  crypto.Signer
		want string
	}{
		"RSA 2048": {rsaKey(2048), "RSA 2048"}, "RSA 3072": {rsaKey(3072), "RSA 3072"},
		"RSA of another size": {rsaKey(2056), "P-256"},
		"P-256":               {curve(elliptic.P256()), "P-256"}, "P-384": {curve(elliptic.P384()), "P-384"},
		"P-521": {curve(elliptic.P521()), "P-256"}, "Ed25519": {edwards, "P-256"},
	} {
		c := w.sign("example.com", []string{"example.com"}, test.old.Public(), w.middle, w.middleKey, nil, 90*day)
		der, err := keyLike(saved{Record: publicinventory.Record{DER: c.Raw}})
		if err != nil {
			t.Fatal(err)
		}
		key, err := x509.ParsePKCS8PrivateKey(der)
		if got := kind(key); err != nil || got != test.want {
			t.Errorf("after %s: %s %v", name, got, err)
		}
		if same, ok := key.(interface{ Equal(crypto.PrivateKey) bool }); !ok || same.Equal(test.old) {
			t.Errorf("after %s: the same key again", name)
		}
	}
	der, err := keyLike(saved{})
	key, _ := x509.ParsePKCS8PrivateKey(der)
	if err != nil || kind(key) != "P-256" {
		t.Errorf("for a new certificate: %s %v", kind(key), err)
	}
}

// Three renewals that are due at once come one after another, and the DNS never
// holds the proofs of two.
func TestOneOrderAtATime(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e := w.engine()
	w.ready(e)
	var ids []string
	for i, life := range []time.Duration{3, 1, 2} {
		name := fmt.Sprintf("s%d.example.com", i)
		w.lead(name)
		w.now = w.now.Add(time.Second)
		id, err := e.TurnOn(w.save(life*time.Hour, nil, "", name))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	w.refuse = func(what string) error {
		if strings.HasPrefix(what, "place") && len(w.records) > 0 {
			t.Errorf("%s, beside the proofs of another: %v", what, w.records)
		}
		return nil
	}
	running := 0
	w.run(e, func() bool {
		running = 0
		for _, r := range w.state(e).Renewals {
			if r.Order != nil {
				running++
			}
		}
		if running > 1 {
			t.Fatalf("%d orders at once", running)
		}
		return w.issued == 3 && w.left() == 0
	})
	if len(ids) != 3 {
		t.Fatal(ids)
	}
	var placed []string
	for _, l := range w.log {
		if after, ok := strings.CutPrefix(l, "place "); ok {
			placed = append(placed, after)
		}
	}
	// First each is proven, as they were turned on; then the one that ends first comes first.
	want := []string{"s0", "s1", "s2", "s1", "s2", "s0"}
	for i := range want {
		want[i] += ".example.com"
	}
	if !slices.Equal(placed, want) {
		t.Errorf("the orders came as %v", placed)
	}
}

// While a certificate is waited for, another with the same names gets no order: it
// would be the same one, for another key.
func TestTheSameNamesWaitForTheirOrder(t *testing.T) {
	t.Parallel()
	w, e, old := dueWorld(t)
	w.reuse = true
	w.lose = func(what string) error {
		if what == "finish" {
			return fails(letsencrypt.ErrDown)
		}
		return nil
	}
	w.run(e, w.troubled(e))
	twin := w.save(80*day, nil, "", shop...)
	other := w.save(80*day, nil, "", "example.com")
	for _, f := range []string{twin, other} {
		w.now = w.now.Add(time.Second) // the twin was first
		if _, err := e.TurnOn(f); err != nil {
			t.Fatal(err)
		}
	}
	find := func(f string) Renewal {
		for _, r := range w.state(e).Renewals {
			if r.Certificate == f {
				return r
			}
		}
		t.Fatalf("%s renews no more", f)
		return Renewal{}
	}
	w.run(e, func() bool { return !find(other).Prove })
	if r := find(twin); !r.Prove || r.Order != nil || find(old).Order == nil {
		t.Errorf("the twin did not wait: %+v", r)
	}
	w.lose = nil
	w.run(e, func() bool { return !find(twin).Prove && w.left() == 0 })
	if was, _ := w.saved(old); was.ReplacedBy == "" || w.issued != 1 {
		t.Errorf("the one that waited: %+v, %d made", was.ReplacedBy, w.issued)
	}
}

func TestTheMomentOfARenewal(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	life := renewalpolicy.Window{Start: now.Add(-10 * day), End: now.Add(80 * day)}
	said := func(from, to time.Duration) *renewalpolicy.Information {
		return &renewalpolicy.Information{Window: renewalpolicy.Window{Start: now.Add(from), End: now.Add(to)}, CheckedAt: now, CheckAfter: now.Add(6 * time.Hour)}
	}
	var r Renewal
	r.pick(life, nil, now)
	if r.At.Before(r.From) || r.At.After(r.To) || !r.To.Equal(now.Add(50*day)) {
		t.Fatalf("with nothing said: %s between %s and %s", r.At, r.From, r.To)
	}
	own := r.At
	for range 20 {
		if r.pick(life, nil, now); !r.At.Equal(own) {
			t.Fatal("it was picked again")
		}
	}
	r.pick(life, said(40*day, 42*day), now)
	at := r.At
	if at.Before(now.Add(40*day)) || at.After(now.Add(42*day)) {
		t.Fatalf("said 40 to 42 days, it is %s", at.Sub(now))
	}
	for range 20 {
		if r.pick(life, said(40*day, 42*day), now); !r.At.Equal(at) {
			t.Fatal("it was picked again for the same time")
		}
	}
	if r.pick(life, nil, now); !r.At.Equal(at) {
		t.Error("what Let's Encrypt said was forgotten when it was silent")
	}
	// As after certificates that have to be replaced at once.
	if r.pick(life, said(-3*day, -2*day), now); r.At.After(now) {
		t.Errorf("a time that is over: in %s", r.At.Sub(now))
	}
	ended := Renewal{}
	if ended.pick(renewalpolicy.Window{Start: now.Add(-90 * day), End: now.Add(-day)}, nil, now); !ended.At.IsZero() {
		t.Error("a moment was picked for a certificate that ended")
	}
}

// When Let's Encrypt does not know the certificate, or gives no usable time, the
// certificate is renewed before two thirds of its life are over.
func TestACertificateLetsEncryptDoesNotKnow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.window = func(*x509.Certificate) (renewalpolicy.Window, bool) { return renewalpolicy.Window{}, false }
	w.lead(shop...)
	e := w.engine()
	began := w.now
	old := w.save(30*day, nil, "", shop...)
	w.ready(e)
	if _, err := e.TurnOn(old); err != nil {
		t.Fatal(err)
	}
	w.run(e, w.proven(e))
	w.run(e, func() bool { return !w.only(e).Ask.IsZero() })
	if again := w.only(e).Ask.Sub(w.now); again < askAgain-time.Minute || again > askAgain {
		t.Errorf("it is asked again in %s", again)
	}
	w.nap = time.Hour
	w.run(e, w.renewed(e, old))
	if took := w.now.Sub(began); took < 14*day || took > 21*day {
		t.Errorf("a certificate of 30 days was renewed after %s", took)
	}
}

func TestOldCertificatesGo(t *testing.T) {
	t.Parallel()
	w, e, own := dueWorld(t)
	w.nap, w.life = 6*time.Hour, 20*day
	w.run(e, w.renewed(e, own))
	first := w.only(e).Certificate
	w.run(e, w.renewed(e, first))
	second := w.only(e).Certificate
	w.stays = func(f string) bool { return f == second }
	end := w.now.Add(20*day + kept)
	w.run(e, func() bool { _, there := w.saved(first); return !there })
	if left := end.Sub(w.now); left < 5*day || left > 20*day {
		t.Errorf("the first went %s before the second could", left)
	}
	w.run(e, func() bool { return w.now.After(end.Add(2 * day)) })
	if _, there := w.saved(second); !there {
		t.Error("one that is in use went")
	}
	if c, there := w.saved(own); !there || c.ReplacedBy != second {
		t.Errorf("a person's own certificate: %v, it leads to %s", there, c.ReplacedBy)
	}
	// Nothing waits for a person any more that was over long ago.
	for f := range w.listed(e) {
		if r, there := w.saved(f); !there || r.Fingerprint == own || r.Fingerprint == second {
			t.Errorf("%s still waits: %+v", f, r)
		}
	}
	// Without an answer of Let's Encrypt it stays, and is not asked for all the time.
	w.stays = func(string) bool { return false }
	w.refuse = func(what string) error {
		if what == "terms" {
			return fails(letsencrypt.ErrDown)
		}
		return nil
	}
	began := len(w.log)
	w.nap, w.now = 10*time.Minute, w.now.Add(sweepEvery)
	w.rest(e, 12*time.Hour)
	tried := 0
	for _, l := range w.log[began:] {
		if l == "terms refused" {
			tried++
		}
	}
	if _, there := w.saved(second); !there || tried < 10 || tried > 13 {
		t.Errorf("there: %v, asked %d times in 12 hours", there, tried)
	}
	w.refuse, w.nap = nil, 6*time.Hour
	w.run(e, func() bool { _, there := w.saved(second); return !there })
	// Rootwell's last one has nothing in its place, and stays with no renewal.
	r := w.only(e)
	if err := e.TurnOff(r.ID); err != nil {
		t.Fatal(err)
	}
	w.rest(e, 60*day)
	if _, there := w.saved(r.Certificate); !there {
		t.Error("the last one went")
	}
	// Let's Encrypt was asked only when there was something to delete.
	if asked := w.count("terms"); asked > 4*w.issued {
		t.Errorf("for %d certificates Let's Encrypt was asked for its terms %d times", w.issued, asked)
	}
}

// What is over by its date is silent at once, and not only once it is swept.
func TestWhatIsOverWaitsForNobody(t *testing.T) {
	t.Parallel()
	w, e, _, _ := twoCerts(t)
	if all := w.state(e).Waiting; len(all) != 1 {
		t.Fatalf("%+v", all)
	}
	w.now = w.now.Add(w.life + kept)
	if all := w.state(e).Waiting; len(all) != 0 || len(w.listed(e)) != 1 {
		t.Errorf("a month after its end: %+v", all)
	}
}

func TestTheCountOfAWeekGoesAfterIt(t *testing.T) {
	t.Parallel()
	w, e, old := dueWorld(t)
	counts := func() int {
		n := 0
		if err := e.read(func(t *vault.Tx) error {
			ids, err := t.IDs(kindMade)
			n = len(ids)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	w.run(e, w.renewed(e, old))
	w.nap = time.Hour
	came := w.now
	if counts() != 1 {
		t.Fatalf("%d counts after a certificate", counts())
	}
	w.run(e, func() bool { return counts() == 0 })
	if took := w.now.Sub(came); took < week-time.Hour || took > week+2*time.Hour {
		t.Errorf("the count went after %s", took)
	}
}

func TestTheListHasALimit(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e := w.engine()
	w.ready(e)
	if err := e.write(func(t *vault.Tx) error {
		for i := range certstore.MaxCertificates {
			r := Renewal{ID: newID(), Added: w.now, Names: []string{fmt.Sprintf("s%d.example.com", i)}}
			if err := putRenewal(t, r); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Get(shop); !errors.Is(err, certstore.ErrFull) {
		t.Errorf("one too many: %v", err)
	}
}

// What is shown holds no key, and what is stored is read strictly.
func TestRecordsAreStrictAndHoldNoKey(t *testing.T) {
	t.Parallel()
	w, e, _ := dueWorld(t)
	w.run(e, func() bool { o := w.only(e).Order; return o != nil && o.Step == Showing })
	_, k := w.accountKeys(e)
	shown, err := json.Marshal(w.state(e))
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{kindRenewal, kindPlace, kindProof, kindAccount, kindMade} {
		if err := e.read(func(t *vault.Tx) error {
			ids, err := t.IDs(kind)
			for _, id := range ids {
				plain, _, err := t.Get(kind, id)
				if err != nil {
					return err
				}
				shown = append(shown, plain...)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	secret, _ := json.Marshal(k.Key)
	if bytes.Contains(shown, []byte(token)) || bytes.Contains(shown, bytes.Trim(secret, `"`)) || !bytes.Contains(shown, []byte(tokenID)) {
		t.Error("a secret stands among what is shown")
	}

	r := w.only(e)
	good, _ := json.Marshal(r)
	edit := func(change func(map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		change(m)
		out, _ := json.Marshal(m)
		return out
	}
	for name, data := range map[string][]byte{
		"an unknown field":     edit(func(m map[string]any) { m["also"] = 1 }),
		"two records":          append(slices.Clone(good), good...),
		"a bracket more":       append(slices.Clone(good), '}'),
		"another ID":           edit(func(m map[string]any) { m["id"] = newID() }),
		"no names":             edit(func(m map[string]any) { m["names"] = []string{} }),
		"names not sorted":     edit(func(m map[string]any) { m["names"] = []string{"b.example.com", "a.example.com"} }),
		"no fingerprint":       edit(func(m map[string]any) { m["certificate"] = "abc" }),
		"an unknown step":      edit(func(m map[string]any) { m["order"].(map[string]any)["step"] = "sleeping" }),
		"no address":           edit(func(m map[string]any) { m["order"].(map[string]any)["address"] = "" }),
		"never written":        edit(func(m map[string]any) { delete(m["order"].(map[string]any), "written") }),
		"a trial that ends":    edit(func(m map[string]any) { o := m["order"].(map[string]any); o["step"], o["trial"] = Finishing, true }),
		"a trouble of nothing": edit(func(m map[string]any) { m["trouble"] = map[string]any{"reason": "", "since": w.now, "tries": 1} }),
		"nothing":              {},
	} {
		if err := e.write(func(t *vault.Tx) error {
			if t.Put(kindRenewal, r.ID, data) != nil {
				return errors.New("not written")
			}
			return nil
		}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := e.State(); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
		went := len(w.log)
		if _, err := e.once(context.Background()); !errors.Is(err, ErrUnavailable) || len(w.log) != went {
			t.Errorf("%s: the engine went on: %v", name, err)
		}
	}
}

// messages is a log that can be read while it is written.
type messages struct {
	mu   sync.Mutex
	text strings.Builder
}

func (m *messages) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.text.Write(p)
}

func (m *messages) String() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.text.String()
}

// Run says once that the vault cannot be used and once that it can again, looks at
// once when a person did something, and ends when it is told to.
func TestRun(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e := w.engine()
	e.now = time.Now
	broken := []byte("{}")
	id := newID()
	set := func(data []byte) {
		t.Helper()
		if err := w.v.Update(func(t *vault.Tx) error {
			if data == nil {
				return t.Delete(kindRenewal, id)
			}
			return t.Put(kindRenewal, id, data)
		}); err != nil {
			t.Fatal(err)
		}
	}
	set(broken)
	var said messages
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	ended := make(chan struct{})
	go func() { e.Run(ctx, &said); close(ended) }()
	wait := func(lines int) {
		t.Helper()
		for range 500 {
			if strings.Count(said.String(), "\n") >= lines {
				return
			}
			e.rouse()
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("it said only %q", said.String())
	}
	wait(1)
	for range 5 {
		e.rouse()
		time.Sleep(5 * time.Millisecond)
	}
	set(nil)
	wait(2)
	set(broken)
	wait(3)
	stop()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("it did not end")
	}
	lines := strings.Split(strings.TrimSpace(said.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "disk is not full") || lines[1] != "Renewals go on." || lines[2] != lines[0] {
		t.Errorf("it said %q", lines)
	}
}

// Whoever has a copy of the account's key can give the account another one. The person's
// new account then has a key that nobody else knows.
func TestAnAccountThatWasTakenIsFollowedByOneWithAnotherKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, how := range []string{"as it was", "after a change of its key was cut off", "after another key was asked for"} {
		half := how == "after a change of its key was cut off"
		w, e, _ := dueWorld(t)
		if half {
			w.lose = func(what string) error {
				if what == "change key" {
					return fails(letsencrypt.ErrDown)
				}
				return nil
			}
			_ = e.NewAccountKey(ctx)
			w.lose = nil
		}
		a, k := w.accountKeys(e)
		var known []*ecdsa.PrivateKey
		for _, der := range [][]byte{k.Key, k.Next} {
			if key, err := readAccountKey(der); err == nil {
				known = append(known, key)
			}
		}
		if len(known) != 1 && !half || len(known) != 2 && half {
			t.Fatalf("%d keys", len(known))
		}
		for _, key := range known {
			delete(w.accounts, thumb(key))
		}
		w.accounts["the thief's"] = a.Address
		w.run(e, w.troubled(e))
		if r := w.only(e).Trouble.Reason; r != NoAccount || !strings.Contains(r.Text(nil), "a copy of Rootwell's keys") {
			t.Errorf("%s: it is said as %q: %q", how, r, r.Text(nil))
		}
		// Who asks for another key for it hears the same, and that agreeing mends it.
		if how != "as it was" {
			if err := e.NewAccountKey(ctx); !NeedsTerms(err) || !strings.Contains(Say(err), "somebody has taken it. Agree to the terms again") {
				t.Errorf("another key: %v, %q", err, Say(err))
			}
		}
		w.refuse = func(string) error { return fails(letsencrypt.ErrDown) }
		if err := e.Agree(ctx, agreement); !errors.Is(err, letsencrypt.ErrDown) || len(w.accounts) != 1 {
			t.Errorf("without an answer: %v, %d accounts", err, len(w.accounts))
		}
		w.refuse = nil
		if err := e.Agree(ctx, agreement); err != nil {
			t.Fatal(err)
		}
		b, k := w.accountKeys(e)
		key, err := readAccountKey(k.Key)
		if err != nil || b.Address == a.Address || b.Address != w.accounts[thumb(key)] || k.Next != nil || slices.ContainsFunc(known, func(old *ecdsa.PrivateKey) bool { return old.Equal(key) }) {
			t.Errorf("%s: the new account %+v after %+v, %v", how, b, a, err)
		}
	}
}

// The answer with its address was lost, and the account was closed since: its key never
// gets another.
func TestAnAccountThatWasClosedBeforeItWasKnown(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e, ctx := w.engine(), context.Background()
	w.lose = func(what string) error {
		if what == "register" {
			return fails(letsencrypt.ErrDown)
		}
		return nil
	}
	if err := e.Agree(ctx, agreement); !errors.Is(err, letsencrypt.ErrDown) {
		t.Fatal(err)
	}
	w.lose = nil
	_, k := w.accountKeys(e)
	old, err := readAccountKey(k.Key)
	if err != nil || len(w.accounts) != 1 {
		t.Fatal(err, w.accounts)
	}
	w.accounts[thumb(old)] = ""
	if err := e.Agree(ctx, agreement); err != nil {
		t.Fatal(err)
	}
	a, k := w.accountKeys(e)
	if key, err := readAccountKey(k.Key); err != nil || old.Equal(key) || a.Address == "" || a.Address != w.accounts[thumb(key)] {
		t.Errorf("the account is %+v, %v", a, err)
	}
}

// No agreement without an address, which nobody could have read.
func TestNothingIsAgreedToThatHasNoAddress(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e := w.engine()
	for _, terms := range []string{"", "terms", "http://ca.example/terms"} {
		if err := e.Agree(context.Background(), terms); !errors.Is(err, letsencrypt.ErrTerms) || len(w.log) != 0 {
			t.Errorf("%q: %v, %v", terms, err, w.log)
		}
	}
	if a := w.state(e).Account; a != (Account{}) {
		t.Errorf("it is kept: %+v", a)
	}
	w.ready(e)
}

// A certificate that would have no place in the list is never asked for.
func TestNoCertificateIsMadeWithoutRoom(t *testing.T) {
	t.Parallel()
	w, e, old := dueWorld(t)
	all, _, err := w.list.List()
	if err != nil {
		t.Fatal(err)
	}
	extra := ""
	key, _ := w.certificate("any", []string{"any.example.net"}, w.middle, w.middleKey, day)
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.v.Update(func(v *vault.Tx) error { // all at once: each by itself takes long
		for i := len(all); i < certstore.MaxCertificates && err == nil; i++ {
			name := fmt.Sprintf("s%d.example.net", i)
			extra, err = w.list.Renewed(v, [][]byte{w.sign(name, []string{name}, key.Public(), w.middle, w.middleKey, nil, 90*day).Raw}, private, "")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	all, generation, err := w.list.List()
	if err != nil || len(all) != certstore.MaxCertificates {
		t.Fatal(len(all), err)
	}
	w.nap = 12 * time.Hour
	w.rest(e, 9*day)
	if r := w.only(e); w.issued != 0 || w.count("place") != 0 || r.Certificate != old || r.Trouble == nil || r.Trouble.Reason != ListFull {
		t.Errorf("%d made, %+v", w.issued, r.Trouble)
	}
	if _, err := w.list.Delete(generation, extra, true); err != nil {
		t.Fatal(err)
	}
	w.run(e, w.renewed(e, old))
	if w.issued != 1 || w.only(e).Trouble != nil {
		t.Errorf("with room again: %d made, %+v", w.issued, w.only(e).Trouble)
	}
}

// Dates no public authority writes still have a last moment.
func TestACertificateWithOddDatesIsRenewedBeforeItEnds(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.lead(shopName)
	e := w.engine()
	w.ready(e)
	w.window = func(*x509.Certificate) (renewalpolicy.Window, bool) { return renewalpolicy.Window{}, false }
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: shopName}, DNSNames: []string{shopName},
		NotBefore: time.Date(2019, 6, 1, 0, 0, 0, 0, time.UTC), NotAfter: w.now.Add(50 * day), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	if c, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	old := w.keep(c, key, "")
	if _, err := e.TurnOn(old); err != nil {
		t.Fatal(err)
	}
	w.run(e, w.proven(e))
	w.nap = time.Hour
	w.run(e, w.renewed(e, old))
	if left := c.NotAfter.Sub(w.now); left < 29*day || left > 31*day {
		t.Errorf("renewed %s before its end", left)
	}
}
