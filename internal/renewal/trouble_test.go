package renewal

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/desec"
	"github.com/denyfirst/rootwell/internal/letsencrypt"
	"github.com/denyfirst/rootwell/internal/vault"
)

// due is a world whose only certificate is due, its names proven before. It is
// made once, and every test that wants one gets its own copy.
var due struct {
	once  sync.Once
	files map[string][]byte
	w     world
	old   string
}

func dueWorld(t *testing.T) (w *world, e *Engine, old string) {
	t.Helper()
	due.once.Do(func() {
		w := newWorld(t)
		w.lead(shop...)
		due.old = w.save(90*day, nil, "", shop...)
		e := w.engine()
		w.ready(e)
		if _, err := e.TurnOn(due.old); err != nil {
			t.Fatal(err)
		}
		w.run(e, w.proven(e))
		w.run(e, func() bool { return !w.only(e).At.IsZero() })
		w.now = w.only(e).At
		w.reuse = false // every order that is placed again is another
		w.log, w.points, w.writes = nil, 0, 0
		if err := w.v.Close(); err != nil {
			t.Fatal(err)
		}
		due.w, due.files = *w, map[string][]byte{}
		files, err := os.ReadDir(w.dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if due.files[f.Name()], err = os.ReadFile(filepath.Join(w.dir, f.Name())); err != nil {
				t.Fatal(err)
			}
		}
	})
	if due.files == nil {
		t.Skip("there is no such world here")
	}
	own := due.w
	w = &own
	w.t, w.dir = t, t.TempDir()
	w.accounts, w.orders, w.cname, w.records = maps.Clone(w.accounts), maps.Clone(w.orders), maps.Clone(w.cname), map[string]time.Time{}
	w.order = slices.Clone(w.order)
	if err := os.Chmod(w.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range due.files {
		if err := os.WriteFile(filepath.Join(w.dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w.open()
	t.Cleanup(func() { _ = w.v.Close() })
	return w, w.engine(), due.old
}

// troubled is done once a try failed.
func (w *world) troubled(e *Engine) func() bool {
	return func() bool { return w.only(e).Trouble != nil }
}

// A vault that takes a write late, or never answers for a while, holds a renewal up
// and does nothing else to it.
func TestARenewalGoesOnAfterAWriteThatFailed(t *testing.T) {
	t.Parallel()
	whole, e, old := dueWorld(t)
	whole.run(e, whole.renewed(e, old))
	all := whole.writes
	if all < 8 {
		t.Fatalf("only %d writes", all)
	}
	for n := 1; n <= all; n++ {
		for _, many := range []int{1, 3} {
			t.Run("", func(t *testing.T) {
				t.Parallel()
				w, e, old := dueWorld(t)
				w.full = func(write int) bool { return write >= n && write < n+many }
				w.run(e, w.renewed(e, old))
				w.clean()
				if w.faults != many || w.issued != 1 || w.only(e).Trouble != nil {
					t.Errorf("write %d failed %d times: %d faults, %d certificates, %+v\n%s", n, many, w.faults, w.issued, w.only(e).Trouble, strings.Join(w.log, "\n"))
				}
			})
		}
	}
}

// Whatever goes out can fail before it happened, or its answer can be lost after.
// Either way one certificate comes in the end, and not a second.
func TestARenewalGoesOnAfterAnythingThatWentOutFailed(t *testing.T) {
	t.Parallel()
	whole, e, old := dueWorld(t)
	whole.run(e, whole.renewed(e, old))
	all := len(whole.log)
	if all < 9 {
		t.Fatalf("only %d things went out", all)
	}
	for n := 1; n <= all; n++ {
		for _, lost := range []bool{false, true} {
			t.Run("", func(t *testing.T) {
				t.Parallel()
				w, e, old := dueWorld(t)
				seen, what := 0, ""
				fail := func(now string) error {
					if seen++; seen != n {
						return nil
					}
					what = now
					switch kind, _, _ := strings.Cut(now, " "); kind {
					case "add", "remove":
						return desec.ErrDown
					case "follow":
						return errors.New("a fault nobody thought of")
					}
					return fails(letsencrypt.ErrDown)
				}
				if lost {
					w.lose = fail
				} else {
					w.refuse = fail
				}
				w.run(e, w.renewed(e, old))
				w.clean()
				if w.issued != 1 || w.count("finish") > 2 {
					t.Errorf("%q failed (lost: %v): %d certificates\n%s", what, lost, w.issued, strings.Join(w.log, "\n"))
				}
				if was, _ := w.saved(old); was.ReplacedBy != w.only(e).Certificate {
					t.Errorf("the old one leads to %q", was.ReplacedBy)
				}
			})
		}
	}
}

// A person can turn a renewal off, delete its certificate, or put their own in its
// place, while anything runs.
func TestAPersonComesInTheMiddle(t *testing.T) {
	t.Parallel()
	whole, e, old := dueWorld(t)
	whole.run(e, whole.renewed(e, old))
	all := whole.points
	quiet := func(w *world) func() bool {
		still := 0
		return func() bool { still++; return still > 40 && w.left() == 0 }
	}
	for cut := 1; cut <= all; cut++ {
		t.Run("off", func(t *testing.T) {
			t.Parallel()
			w, e, _ := dueWorld(t)
			id := w.only(e).ID
			w.cutAt, w.then = cut, func() {
				if err := e.TurnOff(id); err != nil {
					t.Error(err)
				}
			}
			w.run(e, quiet(w))
			w.clean()
			if left := w.state(e).Renewals; len(left) != 0 || w.count("place") > 1 {
				t.Errorf("point %d: %d renewals left, %d orders\n%s", cut, len(left), w.count("place"), strings.Join(w.log, "\n"))
			}
		})
		t.Run("by hand", func(t *testing.T) {
			t.Parallel()
			w, e, old := dueWorld(t)
			own := ""
			w.cutAt, w.then = cut, func() {
				newest := old
				if r, _ := w.saved(old); r.ReplacedBy != "" {
					newest = r.ReplacedBy
				}
				own = w.save(100*day, nil, newest, shop...)
			}
			w.run(e, quiet(w))
			w.clean()
			r := w.only(e)
			if r.Certificate != own || r.Order != nil || r.Trouble != nil || r.Prove {
				t.Errorf("point %d: it follows %+v, not %s\n%s", cut, r, own, strings.Join(w.log, "\n"))
			}
			if now, _ := w.saved(own); now.ReplacedBy != "" {
				t.Errorf("point %d: a person's certificate was replaced at once", cut)
			}
		})
		t.Run("deleted", func(t *testing.T) {
			t.Parallel()
			w, e, old := dueWorld(t)
			w.cutAt, w.then = cut, func() {
				_, generation, err := w.list.List()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := w.list.Delete(generation, old, true); err != nil {
					t.Error(err)
				}
			}
			w.run(e, quiet(w))
			w.clean()
			certificates, _, _ := w.list.List()
			// Deleted before the new one came, nothing is renewed any more.
			if left := w.state(e).Renewals; len(left) != len(certificates) || w.issued > 1 {
				t.Errorf("point %d: %d renewals, %d certificates, %d made\n%s", cut, len(left), len(certificates), w.issued, strings.Join(w.log, "\n"))
			}
		})
	}
}

func TestEveryTroubleIsSaidAndMended(t *testing.T) {
	t.Parallel()
	once := func(at string, err error) func(*world) {
		return func(w *world) {
			w.refuse = func(what string) error {
				if what == at || strings.HasPrefix(what, at+" ") {
					return err
				}
				return nil
			}
		}
	}
	clear := func(w *world, _ *Engine) { w.refuse = nil }
	for name, test := range map[string]struct {
		breaks func(*world)
		mends  func(*world, *Engine)
		reason Reason
		names  []string
		person bool
		wait   time.Duration // before the next try
		atOnce bool          // the mending brings the next try forward
	}{
		"Let's Encrypt is down": {once("place", fails(letsencrypt.ErrDown)), clear, CADown, nil, false, time.Hour, false},
		"a limit": {once("place", &letsencrypt.Failure{Reason: letsencrypt.ErrLimit, Wait: 5 * time.Hour}), clear,
			CALimit, nil, false, 5 * time.Hour, false},
		"a limit without an end": {once("place", &letsencrypt.Failure{Reason: letsencrypt.ErrLimit, Wait: 9000 * time.Hour}), clear,
			CALimit, nil, false, longest, false},
		"a name": {once("place", fails(letsencrypt.ErrName, "example.com")), clear, NameRefused, []string{"example.com"}, true, time.Hour, false},
		"CAA":    {once("check", fails(letsencrypt.ErrCAA, "example.com")), clear, Forbidden, []string{"example.com"}, true, time.Hour, false},
		"a name of no wish": {once("check", fails(letsencrypt.ErrCAA, "evil.example.net", "shop.example.com")), clear, Forbidden,
			[]string{"*.shop.example.com", "shop.example.com"}, true, time.Hour, false}, // it writes a wildcard without its star
		"the request":         {once("finish", fails(letsencrypt.ErrRequest)), clear, NotTaken, nil, true, time.Hour, false},
		"another certificate": {once("finish", fails(letsencrypt.ErrCertificate)), clear, NotTaken, nil, true, time.Hour, false},
		"new terms": {func(w *world) { once("place", fails(letsencrypt.ErrTerms))(w); w.terms = agreement + "/2" },
			func(w *world, e *Engine) {
				w.refuse = nil
				if err := e.Agree(context.Background(), agreement+"/2"); err != nil {
					w.t.Error(err)
				}
			}, NewTerms, nil, true, time.Hour, true},
		"the account was closed": {func(w *world) {
			for k := range w.accounts {
				w.accounts[k] = ""
			}
		}, func(w *world, e *Engine) {
			if err := e.Agree(context.Background(), agreement); err != nil {
				w.t.Error(err)
			}
		}, NoAccount, nil, true, time.Hour, true},
		"names that lead nowhere": {func(w *world) { delete(w.cname, "_acme-challenge.shop.example.com") },
			func(w *world, _ *Engine) { w.lead(shop...) }, Elsewhere, []string{"*.shop.example.com", "shop.example.com"}, true, time.Hour, false},
		"a circle": {func(w *world) { w.cname["_acme-challenge.example.com"] = "circle" },
			func(w *world, _ *Engine) { w.lead(shop...) }, Circle, []string{"example.com"}, true, time.Hour, false},
		"the DNS key was taken away": {once("add", desec.ErrToken), func(w *world, e *Engine) {
			w.refuse = nil
			id := w.state(e).Places[0].ID
			if p, err := e.SetPlace(context.Background(), id, atToken(tokenID), token); err != nil || p.ID != id {
				w.t.Error(p, err)
			}
		}, KeyRefused, nil, true, time.Hour, true},
		"the DNS key was widened": {func(w *world) { w.wide = desec.ErrWide }, func(w *world, _ *Engine) { w.wide = nil },
			KeyTooWide, shop, true, time.Hour, false},
		"the DNS service is down": {once("add", desec.ErrDown), clear, DNSDown, nil, false, time.Hour, false},
		"the DNS is silent":       {func(w *world) { w.silent = true }, func(w *world, _ *Engine) { w.silent = false }, Unanswered, shop, false, time.Hour, false},
		"a proof is not shown": {func(w *world) { w.shown = []time.Duration{0, 9 * time.Hour} },
			func(w *world, _ *Engine) { w.shown = []time.Duration{0, 0} }, NotShown, shop, false, time.Hour, false},
		"a proof is not found": {func(w *world) { w.caSees = 100 * time.Hour }, func(w *world, _ *Engine) { w.caSees = 0 },
			NotFound, shop, false, time.Hour, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, e, old := dueWorld(t)
			test.breaks(w)
			w.run(e, w.troubled(e))
			r := w.only(e)
			if r.Trouble.Reason != test.reason || !slices.Equal(r.Trouble.Names, test.names) || r.Trouble.Reason.NeedsPerson() != test.person || r.Trouble.Tries != 1 {
				t.Errorf("it says %+v", r.Trouble)
			}
			if r.Certificate != old || r.Order != nil || r.Last.IsZero() || r.Next.Sub(r.Last) != test.wait {
				t.Errorf("the renewal: %+v, the next try after %s", r, r.Next.Sub(r.Last))
			}
			if n := w.newKeys(); n != 0 {
				t.Errorf("%d keys outlived their try", n)
			}
			failed := w.now
			if test.wait > day {
				w.nap = 10 * time.Minute
			}
			test.mends(w, e)
			if moved := w.only(e).Next.IsZero(); moved != test.atOnce {
				t.Errorf("the next try is at %s", w.only(e).Next)
			}
			w.run(e, w.renewed(e, old))
			w.clean()
			if r := w.only(e); r.Trouble != nil || w.issued != 1 {
				t.Errorf("mended: %+v, %d certificates", r.Trouble, w.issued)
			}
			if took := w.now.Sub(failed); !test.atOnce && took < test.wait-time.Minute || test.atOnce && took > 20*time.Minute {
				t.Errorf("it came %s after the mending", took)
			}
		})
	}
}

// A trouble that lasts is tried less and less often, and says since when.
func TestTheTriesThinOut(t *testing.T) {
	t.Parallel()
	w, e, old := dueWorld(t)
	w.refuse = func(string) error { return fails(letsencrypt.ErrDown) }
	w.nap = 10 * time.Minute
	var first time.Time
	for i, wait := range []time.Duration{1, 2, 4, 8, 16, 24, 24} {
		w.run(e, func() bool { r := w.only(e); return r.Trouble != nil && r.Trouble.Tries == i+1 })
		r := w.only(e)
		if i == 0 {
			first = r.Trouble.Since
		}
		if got := r.Next.Sub(r.Last); got != wait*time.Hour || !r.Trouble.Since.Equal(first) {
			t.Errorf("after try %d it waits %s, since %s", i+1, got, r.Trouble.Since)
		}
	}
	w.refuse = nil
	w.run(e, w.renewed(e, old))
	if w.only(e).Trouble != nil {
		t.Error("the trouble stayed after the certificate came")
	}
}

// The certificate may be made although the answer never came: the same order is
// asked again with the same key, for a day, and then given up.
func TestACertificateWhoseAnswerIsLostIsAskedForAgain(t *testing.T) {
	t.Parallel()
	w, e, old := dueWorld(t)
	lost := 0
	w.lose = func(what string) error {
		if what == "finish" && lost < 3 {
			lost++
			return fails(letsencrypt.ErrDown)
		}
		return nil
	}
	w.run(e, w.troubled(e))
	if r := w.only(e); r.Order == nil || r.Order.Step != Finishing || w.left() == 0 {
		t.Fatalf("the order was given up: %+v", r)
	}
	// Its proofs are of no use any more, and go meanwhile.
	w.run(e, func() bool { return len(w.records) == 0 })
	if o := w.only(e).Order; o == nil || o.Step != Finishing {
		t.Fatalf("the proofs went only with the order: %+v", o)
	}
	w.run(e, w.renewed(e, old))
	if w.issued != 1 || lost != 3 || w.count("place") != 1 {
		t.Errorf("%d certificates, %d answers lost, %d orders", w.issued, lost, w.count("place"))
	}

	w, e, old = dueWorld(t)
	w.lose = func(what string) error {
		if what == "finish" && w.count("place") == 1 {
			return fails(letsencrypt.ErrDown)
		}
		return nil
	}
	began := w.now
	w.run(e, w.renewed(e, old))
	if took := w.now.Sub(began); w.count("place") != 2 || took < 24*time.Hour || took > 72*time.Hour {
		t.Errorf("%d orders, after %s", w.count("place"), took)
	}
}

// Let's Encrypt gives five certificates a week for the same names. Rootwell stops at
// three, so a person is never shut out by it.
func TestNoMoreThanThreeCertificatesAWeek(t *testing.T) {
	t.Parallel()
	w, e, old := dueWorld(t)
	began := w.now
	for i := range 3 {
		w.run(e, w.renewed(e, old))
		old = w.only(e).Certificate
		// On three days: the first of them ends the week.
		if w.now = w.now.Add(between); i < 2 {
			w.now = w.now.Add(2 * day)
		}
		if err := e.Now(w.only(e).ID); err != nil {
			t.Fatal(err)
		}
	}
	w.run(e, w.troubled(e))
	r := w.only(e)
	if r.Trouble.Reason != OwnLimit || r.Trouble.Reason.NeedsPerson() || w.issued != 3 || r.Order != nil {
		t.Fatalf("the fourth: %+v, %d made", r.Trouble, w.issued)
	}
	w.nap = 10 * time.Minute
	w.run(e, w.renewed(e, old))
	if took := w.now.Sub(began); w.issued != 4 || took < week || took > week+2*time.Hour {
		t.Errorf("%d certificates, the fourth after %s", w.issued, took)
	}
}

func TestAClockThatJumpsHoldsNothingUp(t *testing.T) {
	t.Parallel()
	// It was years ahead while a try failed, and is right again.
	w, e, old := dueWorld(t)
	w.refuse = func(string) error { return fails(letsencrypt.ErrDown) }
	right := w.now
	w.now = w.now.Add(3 * 365 * day)
	w.run(e, w.troubled(e))
	w.refuse, w.now = nil, right
	w.run(e, w.renewed(e, old))
	if took := w.now.Sub(right); took > time.Hour {
		t.Errorf("after a clock that was ahead it took %s", took)
	}

	// It goes back while a proof is waited for: the wait begins anew.
	w, e, old = dueWorld(t)
	showing := func() bool { o := w.only(e).Order; return o != nil && o.Step == Showing }
	w.run(e, showing)
	w.now = w.now.Add(-40 * day)
	back := w.now
	for at := range w.records {
		w.records[at] = back
	}
	w.run(e, w.renewed(e, old))
	if took := w.now.Sub(back); took > 20*time.Minute || took < usual.settle || w.count("place") != 1 {
		t.Errorf("after a clock that went back it took %s and %d orders", took, w.count("place"))
	}

	// It goes back in the second try, to before the time of that one.
	w, e, old = dueWorld(t)
	w.refuse = func(string) error { return fails(letsencrypt.ErrDown) }
	w.run(e, w.troubled(e))
	w.refuse = nil
	w.run(e, showing)
	w.now = w.now.Add(-50 * time.Minute)
	back = w.now
	for at := range w.records {
		w.records[at] = back
	}
	w.run(e, w.renewed(e, old))
	if took := w.now.Sub(back); took > 20*time.Minute {
		t.Errorf("after a clock that went back in the second try it took %s", took)
	}

	// It goes back in the wait after every server showed it.
	w, e, old = dueWorld(t)
	w.run(e, func() bool { return showing() && !w.only(e).Order.Shown.IsZero() })
	w.now = w.now.Add(-time.Hour)
	back = w.now
	for at := range w.records {
		w.records[at] = back
	}
	w.run(e, w.renewed(e, old))
	if took := w.now.Sub(back); took > 20*time.Minute || took < usual.settle {
		t.Errorf("after a clock that went back late it took %s", took)
	}

	// It was years ahead only while every server was seen to show it, and is right again.
	w, e, old = dueWorld(t)
	w.run(e, showing)
	right = w.now
	w.now = w.now.Add(700 * day)
	w.run(e, func() bool { return !w.only(e).Order.Shown.IsZero() })
	w.now = right.Add(time.Minute)
	for at := range w.records {
		w.records[at] = right
	}
	w.run(e, w.renewed(e, old))
	if took := w.now.Sub(right); took > 30*time.Minute || took < usual.settle {
		t.Errorf("after a clock that was years ahead for a while it took %s", took)
	}

	// It was years ahead only while the proofs were written, and no server answers.
	w, e, old = dueWorld(t)
	right = w.now
	w.now = w.now.Add(700 * day)
	w.run(e, showing)
	w.now, w.silent = right, true
	for at := range w.records {
		w.records[at] = right
	}
	w.run(e, w.renewed(e, old))
	if took := w.now.Sub(right); took > 30*time.Minute || took < usual.blind {
		t.Errorf("after proofs written years ahead it took %s", took)
	}
}

// A moment or a question that a wrong clock put years ahead is not waited for.
func TestAPlanMadeByAWrongClockIsMadeAgain(t *testing.T) {
	t.Parallel()
	for _, ahead := range []time.Duration{2 * day, 700 * day} {
		planAhead(t, ahead)
	}
}

func planAhead(t *testing.T, ahead time.Duration) {
	t.Helper()
	w, e, _ := dueWorld(t)
	w.now = w.now.Add(-50 * day)
	if err := e.write(func(t *vault.Tx) error {
		all, err := renewals(t)
		if err != nil {
			return err
		}
		r := all[0]
		r.At, r.Ask = w.now.Add(900*day), w.now.Add(ahead)
		return putRenewal(t, r)
	}); err != nil {
		t.Fatal(err)
	}
	right := w.now
	w.run(e, func() bool { r := w.only(e); return r.At.Before(right.Add(60*day)) && r.Ask.Before(right.Add(day)) })
	if took := w.now.Sub(right); took > time.Minute {
		t.Errorf("the plan was made again after %s", took)
	}
}

// Beside port 53 that is closed to the outside no server answers. A proof is looked
// for by Let's Encrypt after ten minutes all the same.
func TestServersThatDoNotAnswerAreWaitedOut(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		shown  []time.Duration
		least  time.Duration
		reason Reason
	}{
		"none answers":                     {[]time.Duration{-1, -1}, usual.blind, ""},
		"one does not":                     {[]time.Duration{0, -1}, usual.blind, ""},
		"one does not, the other is late":  {[]time.Duration{40 * time.Minute, -1}, 40 * time.Minute, ""},
		"one does not, the other lacks it": {[]time.Duration{200 * time.Hour, -1}, usual.giveUp, NotShown},
		"all are late":                     {[]time.Duration{0, 50 * time.Minute}, 50*time.Minute + usual.settle, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, e, old := dueWorld(t)
			w.shown = test.shown
			began := w.now
			w.run(e, func() bool { r := w.only(e); return r.Trouble != nil || r.Certificate != old })
			r := w.only(e)
			if took := w.now.Sub(began); took < test.least || took > test.least+3*time.Minute {
				t.Errorf("it took %s", took)
			}
			if (r.Trouble != nil) != (test.reason != "") || r.Trouble != nil && r.Trouble.Reason != test.reason {
				t.Errorf("it says %+v", r.Trouble)
			}
			if test.reason != "" && w.count("check") != 0 {
				t.Error("Let's Encrypt was sent to look for a proof that is not there")
			}
		})
	}
}

// One proof that is late holds the order up, whichever it is.
func TestEveryProofHasToBeShown(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"shop.example.com", "example.com"} {
		w, e, old := dueWorld(t)
		w.late = map[string]time.Duration{name + "." + proofsZone: 40 * time.Minute}
		began := w.now
		w.run(e, w.renewed(e, old))
		if took := w.now.Sub(began); took < 40*time.Minute+usual.settle || took > 50*time.Minute || w.only(e).Trouble != nil {
			t.Errorf("with that of %s 40 minutes late it took %s", name, took)
		}
	}
}

// Let's Encrypt can end an order at any step. The try has failed then, and the next
// one has an order of its own.
func TestAnOrderThatEndedIsGivenUp(t *testing.T) {
	t.Parallel()
	for step, reason := range map[Step]Reason{Proving: OrderOver, Showing: NotFound, Checking: NotFound, Finishing: OrderOver} {
		w, e, old := dueWorld(t)
		w.run(e, func() bool { o := w.only(e).Order; return o != nil && o.Step == step })
		for _, o := range w.orders {
			o.state = letsencrypt.Over
		}
		w.run(e, w.troubled(e))
		if r := w.only(e); r.Trouble.Reason != reason || r.Order != nil || w.newKeys() != 0 {
			t.Errorf("ended while %s: %+v, %d keys left", step, r, w.newKeys())
		}
		w.run(e, w.renewed(e, old))
		w.clean()
		if w.issued != 1 || w.count("place") != 2 {
			t.Errorf("ended while %s: %d certificates, %d orders", step, w.issued, w.count("place"))
		}
	}
}

func TestAProofThatCannotBeTakenOutIsTriedAgain(t *testing.T) {
	t.Parallel()
	w, e, old := dueWorld(t)
	tries := 0
	w.refuse = func(what string) error {
		if strings.HasPrefix(what, "remove") {
			if tries++; tries <= 3 {
				return desec.ErrDown
			}
		}
		return nil
	}
	began := w.now
	w.run(e, func() bool { r := w.only(e); return r.Certificate != old && r.Order == nil })
	if took := w.now.Sub(began); took > 15*time.Minute || w.only(e).Trouble != nil {
		t.Errorf("the certificate waited for it %s: %+v", took, w.only(e).Trouble)
	}
	w.run(e, func() bool { return w.left() == 0 })
	if took := w.now.Sub(began); tries != 4 || took < 7*time.Hour || took > 8*time.Hour {
		t.Errorf("%d tries, in %s", tries, took)
	}
}

func TestNothingGoesOutWhileItIsHeld(t *testing.T) {
	t.Parallel()
	w, e, old := dueWorld(t)
	w.run(e, func() bool { o := w.only(e).Order; return o != nil && o.Step == Showing })
	if err := e.Hold(); err != nil {
		t.Fatal(err)
	}
	went, still := len(w.log), 0
	w.run(e, func() bool { still++; return still > 100 })
	if len(w.log) != went || !w.state(e).Held {
		t.Errorf("held, and yet: %v", w.log[went:])
	}
	if err := e.GoOn(); err != nil {
		t.Fatal(err)
	}
	w.run(e, w.renewed(e, old))
	w.clean()
	if w.state(e).Held {
		t.Error("it is held still")
	}
}

// A proof that is never shown holds the engine for an hour. However many of those there
// are, one that is well comes first when it is due, and they take turns among themselves.
func TestThoseThatFailWaitForTheOthers(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.lead("good.example.com")
	w.late = map[string]time.Duration{}
	e := w.engine()
	w.ready(e)
	good := w.save(12*day, nil, "", "good.example.com")
	id, err := e.TurnOn(good)
	if err != nil {
		t.Fatal(err)
	}
	w.run(e, func() bool { return w.proven(e)() && !w.only(e).At.IsZero() })
	w.now = w.only(e).At
	const bad, tries = 30, 10 // each is tried again after a day, and all of them take longer
	for i := range bad {
		name := fmt.Sprintf("s%d.example.com", i)
		w.lead(name)
		w.late[name+"."+proofsZone] = 20000 * time.Hour
		if _, err := e.TurnOn(w.save(80*day, nil, "", name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.write(func(t *vault.Tx) error {
		all, err := renewals(t)
		if err != nil {
			return err
		}
		for i, r := range all {
			if r.ID != id {
				r.Trouble, r.Last = &Trouble{Reason: NotShown, Since: w.now.Add(-week), Tries: tries}, w.now.Add(-day)
				r.Next = w.now.Add(time.Duration(i-bad) * time.Minute)
				if err := putRenewal(t, r); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.waits.look = 10 * time.Minute
	began := w.now
	w.run(e, func() bool { c, _ := w.saved(good); return c.ReplacedBy != "" || w.now.Sub(began) > 3*day })
	if late := w.now.Sub(began); late > 2*time.Hour {
		t.Errorf("beside %d that fail it was not renewed for %s", bad, late)
	}
	w.rest(e, 45*time.Hour)
	least, most := 1000, 0
	for _, r := range w.state(e).Renewals {
		if r.ID != id {
			least, most = min(least, r.Trouble.Tries), max(most, r.Trouble.Tries)
		}
	}
	if least == tries || most-least > 1 {
		t.Errorf("one was tried %d times more, and another %d", most-tries, least-tries)
	}
}

// Whose certificate is asked for next, when several are due.
func TestWhoseTurnItIs(t *testing.T) {
	t.Parallel()
	failing := func(now time.Time, r *Renewal) {
		r.Trouble, r.Last, r.Next = &Trouble{Reason: NotShown, Since: now.Add(-week), Tries: 3}, now.Add(-day), now.Add(-time.Hour)
	}
	for what, c := range map[string]struct {
		names  []string // of the second one, if there is one
		waits  bool     // the first one's order waits for its certificate
		edit   func(now time.Time, r *Renewal)
		second bool // it is the second one's turn, and otherwise nobody's
	}{
		"one that fails waits, also when it ends sooner": {names: []string{"good.example.com"}, edit: failing, second: true},
		"an order that waits holds up no other names":    {names: []string{"good.example.com"}, waits: true, second: true},
		"and never begins with the same":                 {names: shop, waits: true},
		"one that fails and is due no more": {edit: func(now time.Time, r *Renewal) {
			failing(now, r)
			r.At = now.Add(day)
		}},
	} {
		w, e, _ := dueWorld(t)
		first := w.only(e)
		if c.waits {
			w.lose = func(what string) error {
				if what == "finish" {
					return fails(letsencrypt.ErrDown)
				}
				return nil
			}
			w.run(e, func() bool { r := w.only(e); return r.Order != nil && r.Trouble != nil })
			first, w.lose = w.only(e), nil
		}
		second := ""
		if c.names != nil {
			w.lead(c.names...)
			var err error
			if second, err = e.TurnOn(w.save(89*day, nil, "", c.names...)); err != nil {
				t.Fatal(err)
			}
		}
		if err := e.write(func(t *vault.Tx) error {
			all, err := renewals(t)
			if err != nil {
				return err
			}
			for _, r := range all {
				r.Ask = w.now.Add(time.Hour)
				if r.ID == second {
					r.Prove, r.At = false, w.now
				} else if c.edit != nil {
					c.edit(w.now, &r)
				}
				if err := putRenewal(t, r); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		// What is left in the DNS may be taken out before.
		began := ""
		for i := 0; i < 5 && began == ""; i++ {
			if _, err := e.once(context.Background()); err != nil {
				t.Fatal(err)
			}
			for _, r := range w.state(e).Renewals {
				if r.Order != nil && (first.Order == nil || r.Order.ID != first.Order.ID) {
					began = r.ID
				}
			}
		}
		if want := map[bool]string{true: second}[c.second]; began != want {
			t.Errorf("%s: it was the turn of %q, not of %q", what, began, want)
		}
	}
}

// A certificate that is not valid yet by this clock is the clock's fault: the same order
// gives it once that is right.
func TestAClockBehindMakesNoCertificateInVain(t *testing.T) {
	t.Parallel()
	w, e, old := dueWorld(t)
	w.lose = func(what string) error {
		if what == "finish" {
			return fails(letsencrypt.ErrClock)
		}
		return nil
	}
	w.nap = 10 * time.Minute
	w.rest(e, 20*time.Hour)
	if r := w.only(e); w.issued != 1 || r.Trouble == nil || r.Trouble.Reason != ClockBehind || !r.Trouble.Reason.NeedsPerson() || r.Order == nil {
		t.Errorf("%d made, %+v", w.issued, r)
	}
	// For days: Rootwell's own limit holds it, and the reason stays what it was.
	w.rest(e, 6*day)
	if r := w.only(e); w.issued != 3 || r.Trouble == nil || r.Trouble.Reason != ClockBehind {
		t.Errorf("after days: %d made, %+v", w.issued, r.Trouble)
	}
	w.lose = nil
	w.run(e, w.renewed(e, old))
	if w.only(e).Trouble != nil {
		t.Errorf("with the clock right: %+v", w.only(e).Trouble)
	}

	w, e, old = dueWorld(t)
	w.lose = func(what string) error {
		if what == "finish" {
			w.lose = nil
			return fails(letsencrypt.ErrClock)
		}
		return nil
	}
	w.run(e, w.renewed(e, old))
	if w.issued != 1 || w.count("place") != 1 {
		t.Errorf("%d made, %d orders", w.issued, w.count("place"))
	}
}

// The limit of Rootwell's own says less than what led to it, and everything else says
// more than what was before.
func TestTheReasonThatSaysMostStays(t *testing.T) {
	t.Parallel()
	w, e, _ := dueWorld(t)
	limit := &refusal{reason: OwnLimit, wait: day}
	for _, c := range []struct {
		was   Reason
		cause error
		want  Reason
	}{{NotTaken, limit, NotTaken}, {ClockBehind, limit, ClockBehind}, {Unanswered, limit, OwnLimit}, {NotTaken, fails(letsencrypt.ErrDown), explain(fails(letsencrypt.ErrDown)).reason},
		{ClockBehind, fails(letsencrypt.ErrClock), ClockBehind}, {ClockBehind, fails(letsencrypt.ErrDown), explain(fails(letsencrypt.ErrDown)).reason}} {
		r := w.only(e)
		r.Trouble = &Trouble{Reason: c.was, Since: w.now.Add(-day), Tries: 2}
		if err := e.write(func(t *vault.Tx) error { return putRenewal(t, r) }); err != nil {
			t.Fatal(err)
		}
		if err := e.failed(r, c.cause); err != nil {
			t.Fatal(err)
		}
		if got := w.only(e).Trouble; got.Reason != c.want || got.Tries != 3 || !got.Since.Equal(r.Trouble.Since) {
			t.Errorf("%s, and then %v: %+v", c.was, c.cause, got)
		}
	}
	for want, told := range map[string][]string{"[a.example *.b.example]": {"b.example", "a.example", "x.example"}, "[*.b.example]": {"*.b.example"}, "[]": {"c.example"}} {
		if got := fmt.Sprint(ofThese(told, []string{"a.example", "*.b.example"})); got != want {
			t.Errorf("%q told of %s, not %s", told, got, want)
		}
	}
}

// A clock that is years ahead for a while deletes nothing: no certificate is valid by it,
// and so Let's Encrypt is not reached.
func TestAClockFarAheadDeletesNothing(t *testing.T) {
	t.Parallel()
	w, e, first, second := twoCerts(t)
	w.refuse = func(what string) error {
		if strings.HasPrefix(what, "place") {
			return fails(letsencrypt.ErrDown)
		}
		return nil
	}
	if err := e.Stolen(""); err != nil {
		t.Fatal(err)
	}
	w.rest(e, 30*time.Minute)
	counts := func() (to, waits, made, kept int) {
		if err := e.read(func(tx *vault.Tx) error {
			all, err := e.revocations(tx)
			if err != nil {
				return err
			}
			list, err := e.waitList(tx)
			if err != nil {
				return err
			}
			ids, err := tx.IDs(kindMade)
			to, waits, made = len(all), len(list), len(ids)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		all, _, err := w.list.List()
		if err != nil {
			t.Fatal(err)
		}
		return to, waits, made, len(all)
	}
	to, waits, made, kept := counts()
	if to != 2 || waits != 1 || made != 1 || kept != 2 {
		t.Fatalf("before: %d to revoke, %d wait, %d counts, %d certificates", to, waits, made, kept)
	}
	right := w.now
	w.now = w.now.Add(3 * 365 * day)
	w.refuse = func(string) error { return fails(letsencrypt.ErrDown) }
	w.rest(e, 3*time.Hour)
	w.now = right.Add(3 * time.Hour)
	if a, b, c, d := counts(); a != to || b != waits || c != made || d != kept {
		t.Errorf("after: %d to revoke, %d wait, %d counts, %d certificates", a, b, c, d)
	}
	if all := w.toRevokeOf(e); all[first].Certificate == "" || all[second].Certificate == "" || len(w.state(e).Waiting) != 1 {
		t.Errorf("a person sees %+v, %+v", all, w.state(e).Waiting)
	}
}
