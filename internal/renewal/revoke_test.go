package renewal

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/delivery"
	"github.com/denyfirst/rootwell/internal/letsencrypt"
	"github.com/denyfirst/rootwell/internal/vault"
	"github.com/denyfirst/rootwell/internal/watchstore"
)

func fingerprintOf(der []byte) string {
	sum := sha256.Sum256(der)
	return strings.ReplaceAll(strings.ToUpper(fmt.Sprintf("% x", sum[:])), " ", ":")
}

// next has the one renewal get its next certificate, and returns it.
func (w *world) next(e *Engine, ask func(id string) error) string {
	w.t.Helper()
	was := w.only(e)
	if err := ask(was.ID); err != nil {
		w.t.Fatal(err)
	}
	w.run(e, w.renewed(e, was.Certificate))
	w.now = w.now.Add(time.Hour)
	return w.only(e).Certificate
}

// twoCerts is a world with a renewal that got two certificates, the second in the
// first one's place, and nobody installed the second.
func twoCerts(t *testing.T) (w *world, e *Engine, first, second string) {
	w = newWorld(t)
	w.lead(shopName)
	e = w.engine()
	w.ready(e)
	if _, err := e.Get([]string{shopName}); err != nil {
		t.Fatal(err)
	}
	w.run(e, w.renewed(e, ""))
	first = w.only(e).Certificate
	w.now = w.now.Add(time.Hour)
	return w, e, first, w.next(e, e.Now)
}

// rest lets e work for a while.
func (w *world) rest(e *Engine, d time.Duration) {
	w.t.Helper()
	if w.nap == 0 { // each look reads the whole list
		w.nap = d / 50
		defer func() { w.nap = 0 }()
	}
	end := w.now.Add(d)
	w.run(e, func() bool { return !w.now.Before(end) })
}

func (w *world) toRevokeOf(e *Engine) map[string]Revocation {
	w.t.Helper()
	out := map[string]Revocation{}
	for _, r := range w.state(e).Revocations {
		out[r.Certificate] = r
	}
	return out
}

// A key somebody else may have is replaced at once, and the certificates it was for are
// revoked once a person said that the new one is installed, and not before.
func TestAStolenKeyIsReplacedAndItsCertificateRevoked(t *testing.T) {
	t.Parallel()
	w, e, first, second := twoCerts(t)
	if own := w.state(e).Own; len(own) != 2 || !own[first] || !own[second] {
		t.Errorf("Rootwell got %v itself", own)
	}
	began := w.now
	third := w.next(e, e.Stolen)
	if late := w.now.Sub(began); late > 2*time.Hour || third == second || w.issued != 3 {
		t.Fatalf("the new one came after %s, %d certificates", late, w.issued)
	}
	w.rest(e, 30*time.Hour)
	all := w.toRevokeOf(e)
	if len(w.revoked) != 0 || len(all) != 2 || !all[first].Done.IsZero() || !all[second].Done.IsZero() || all[first].Text() != "" {
		t.Fatalf("revoked while it is in use: %v, %+v", w.revoked, all)
	}
	if r := all[second]; !slices.Equal(r.Names, []string{shopName}) || !r.Since.Equal(began) || r.Ends.Sub(w.now) < 80*day || fingerprintOf(r.DER) != second {
		t.Errorf("what is kept of it: %+v", r)
	}
	if err := e.Installed(third); err != nil {
		t.Fatal(err)
	}
	w.rest(e, time.Hour)
	all = w.toRevokeOf(e)
	if slices.Sort(w.revoked); !slices.Equal(w.revoked, sortedList(first, second)) || all[first].Done.IsZero() || all[second].Done.IsZero() {
		t.Fatalf("after it was installed: %v, %+v", w.revoked, all)
	}
	// That is the end of it: nothing is asked twice, and the renewal goes on as ever.
	w.rest(e, 3*day)
	if len(w.revoked) != 2 || w.issued != 3 || w.only(e).Soon || w.only(e).Trouble != nil {
		t.Errorf("later: %v, %d certificates, %+v", w.revoked, w.issued, w.only(e))
	}
	w.nap = 6 * time.Hour
	w.rest(e, 95*day)
	if left := w.toRevokeOf(e); len(left) != 0 {
		t.Errorf("after they ended: %+v", left)
	}
	w.rest(e, kept)
	if err := e.read(func(tx *vault.Tx) error {
		if left, err := e.revocations(tx); err != nil || len(left) != 0 {
			t.Errorf("long after they ended: %+v, %v", left, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(w.revoked) != 2 {
		t.Errorf("one that ended by itself was revoked: %v", w.revoked)
	}
}

func sortedList(all ...string) []string { slices.Sort(all); return all }

// What is seen to use a certificate keeps it from being revoked: a website, a place on
// this server, Rootwell's own pages, or a server nobody has spoken of yet.
func TestWhatIsInUseIsNotRevoked(t *testing.T) {
	t.Parallel()
	use := func(w *world, e *Engine, f *string) map[string]func(bool) {
		return map[string]func(bool){
			"a website": func(on bool) {
				e.websites = func() ([]watchstore.Site, error) {
					if on {
						return []watchstore.Site{{Target: "other.example.com", Leaf: "AA"}, {Target: shopName, Leaf: *f}}, nil
					}
					return []watchstore.Site{{Target: shopName, Leaf: "AA"}}, nil
				}
			},
			"websites that cannot be read": func(on bool) {
				e.websites = func() ([]watchstore.Site, error) {
					if on {
						return nil, errors.New("damaged")
					}
					return nil, nil
				}
			},
			"a place here": func(on bool) {
				e.deliveries = func() ([]delivery.Delivery, error) {
					if on {
						return []delivery.Delivery{{Place: "a", Certificate: "AA", Done: "AA"}, {Place: "b", Certificate: "AA", Done: *f}}, nil
					}
					return []delivery.Delivery{{Place: "b", Certificate: "AA", Done: "AA"}}, nil
				}
			},
			"places that cannot be read": func(on bool) {
				e.deliveries = func() ([]delivery.Delivery, error) {
					if on {
						return nil, errors.New("damaged")
					}
					return nil, nil
				}
			},
			"Rootwell's own pages": func(on bool) { w.stays = func(c string) bool { return on && c == *f } },
		}
	}
	for name := range use(nil, nil, nil) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, e, first, second := twoCerts(t)
			if err := e.Installed(second); err != nil {
				t.Fatal(err)
			}
			third := w.next(e, e.Stolen)
			w.full = func(int) bool { return false } // what cannot be read stops more than this
			set := use(w, e, &second)[name]
			set(true)
			if err := e.Installed(third); err != nil {
				t.Fatal(err)
			}
			w.rest(e, 5*time.Hour)
			if slices.Contains(w.revoked, second) {
				t.Fatalf("revoked in use: %v", w.revoked)
			}
			set(false)
			w.rest(e, time.Hour)
			if slices.Sort(w.revoked); !slices.Equal(w.revoked, sortedList(first, second)) {
				t.Errorf("revoked: %v", w.revoked)
			}
		})
	}
}

// A person who does not want to wait has it revoked at once, and only what is on the
// list.
func TestAPersonHasItRevokedAtOnce(t *testing.T) {
	t.Parallel()
	w, e, first, second := twoCerts(t)
	for _, f := range []string{"", "AA", second} {
		if err := e.Revoke(f); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q is revoked, and nobody said its key is known: %v", f, err)
		}
	}
	if err := e.Stolen(w.only(e).ID); err != nil {
		t.Fatal(err)
	}
	// The new one is not even here yet, and what uses this one cannot be read.
	e.websites = func() ([]watchstore.Site, error) { return nil, errors.New("damaged") }
	if err := e.Revoke(second); err != nil {
		t.Fatal(err)
	}
	w.rest(e, time.Minute)
	if !slices.Equal(w.revoked, []string{second}) || w.toRevokeOf(e)[second].Done.IsZero() || w.toRevokeOf(e)[second].Now || !w.toRevokeOf(e)[first].Done.IsZero() {
		t.Errorf("revoked: %v, %+v", w.revoked, w.toRevokeOf(e))
	}
	if err := e.Revoke(second); !errors.Is(err, ErrNotFound) {
		t.Errorf("a second time: %v", err)
	}
	if all := w.state(e).Standing; len(all) != 1 || all[first].Text == "" {
		t.Errorf("only what is still to be revoked stands anywhere: %+v", all)
	}
	w.run(e, w.renewed(e, second))
	w.rest(e, 5*time.Hour)
	if len(w.revoked) != 1 {
		t.Errorf("revoked: %v", w.revoked)
	}

	// The same word once more begins nothing anew for one that is on the list.
	before := w.toRevokeOf(e)
	if err := e.Stolen(""); err != nil {
		t.Fatal(err)
	}
	after := w.toRevokeOf(e)
	for _, f := range []string{first, second} {
		if !reflect.DeepEqual(after[f], before[f]) {
			t.Errorf("it was %+v, and is %+v", before[f], after[f])
		}
	}
}

// Said while an order runs, its key may be known too: the certificate that comes of it is
// replaced and revoked as well. A trial makes no key.
func TestAKeyThatIsMadeAlreadyIsReplacedToo(t *testing.T) {
	t.Parallel()
	for _, step := range []Step{Placing, Proving, Showing, Checking, Finishing} {
		t.Run(string(step), func(t *testing.T) {
			t.Parallel()
			w, e, first, second := twoCerts(t)
			id := w.only(e).ID
			if err := e.Now(id); err != nil {
				t.Fatal(err)
			}
			w.run(e, func() bool { o := w.only(e).Order; return o != nil && o.Step == step })
			if err := e.Stolen(""); err != nil {
				t.Fatal(err)
			}
			w.run(e, w.renewed(e, second))
			third := w.only(e).Certificate
			if !w.only(e).Soon || w.toRevokeOf(e)[third].Certificate == "" {
				t.Fatalf("its key is trusted: %+v, %+v", w.only(e), w.toRevokeOf(e))
			}
			w.run(e, w.renewed(e, third))
			if w.only(e).Soon || w.only(e).Trouble != nil || w.issued != 4 {
				t.Errorf("after the one with a key nobody saw: %+v, %d certificates", w.only(e), w.issued)
			}
			if err := e.Installed(w.only(e).Certificate); err != nil {
				t.Fatal(err)
			}
			w.rest(e, time.Hour)
			if slices.Sort(w.revoked); !slices.Equal(w.revoked, sortedList(first, second, third)) {
				t.Errorf("revoked: %v", w.revoked)
			}
			w.clean()
		})
	}
	w, e, old := dueWorld(t) // one that a person saved
	if err := e.TurnOff(w.only(e).ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.TurnOn(old); err != nil {
		t.Fatal(err)
	}
	w.run(e, func() bool { o := w.only(e).Order; return o != nil && o.Trial })
	if err := e.Stolen(w.only(e).ID); err != nil {
		t.Fatal(err)
	}
	if w.only(e).Order.Exposed {
		t.Error("a trial has a key")
	}
	w.run(e, w.renewed(e, old))
	if own := w.state(e).Own; len(own) != 1 || own[old] {
		t.Errorf("Rootwell got %v itself", own)
	}
	if w.only(e).Soon || w.issued != 1 || len(w.toRevokeOf(e)) != 0 {
		t.Errorf("one that a person saved: %+v, %d, %+v", w.only(e), w.issued, w.toRevokeOf(e))
	}
}

// With "" it is about every key: also of certificates whose renewal was turned off. One
// that nothing replaces is a person's to revoke.
func TestEveryKeyIsReplaced(t *testing.T) {
	t.Parallel()
	w, e, first, second := twoCerts(t)
	const otherName = "other.example.com"
	w.lead(otherName)
	if err := e.Stolen(newID()); !errors.Is(err, ErrNotFound) {
		t.Errorf("a renewal that is not there: %v", err)
	}
	if err := e.TurnOff(w.only(e).ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Get([]string{otherName}); err != nil {
		t.Fatal(err)
	}
	w.run(e, w.renewed(e, ""))
	other := w.only(e).Certificate
	// One renewal alone: nothing of another name.
	if err := e.Stolen(w.only(e).ID); err != nil {
		t.Fatal(err)
	}
	if all := w.toRevokeOf(e); len(all) != 1 || all[other].Certificate == "" {
		t.Errorf("for one: %+v", all)
	}
	if err := e.Stolen(""); err != nil {
		t.Fatal(err)
	}
	all := w.toRevokeOf(e)
	if len(all) != 3 || all[first].Certificate == "" || all[second].Certificate == "" {
		t.Errorf("for all: %+v", all)
	}
	if s := w.state(e).Standing[second]; !s.Asks || !strings.Contains(s.Text, "No new one will come") {
		t.Errorf("one that nothing renews: %+v", s)
	}
	if s := w.state(e).Standing[other]; s.Asks || !strings.Contains(s.Text, "still to come") {
		t.Errorf("one that is renewed: %+v", s)
	}
	// Without any renewal it still is about what was replaced.
	if err := e.TurnOff(w.only(e).ID); err != nil {
		t.Fatal(err)
	}
	if err := e.Stolen(""); err != nil {
		t.Errorf("without a renewal: %v", err)
	}
	empty := newWorld(t)
	if err := empty.engine().Stolen(""); !errors.Is(err, ErrNotFound) {
		t.Errorf("with nothing at all: %v", err)
	}
	// What ended is nobody's concern.
	w.now = w.now.Add(200 * day)
	if err := e.Stolen(""); !errors.Is(err, ErrNotFound) {
		t.Errorf("after all of them ended: %v", err)
	}
}

// A renewal that waited after a failure goes on at once.
func TestAStolenKeyWaitsForNoPause(t *testing.T) {
	t.Parallel()
	w, e, _, second := twoCerts(t)
	w.refuse = func(what string) error {
		if strings.HasPrefix(what, "place") {
			return fails(letsencrypt.ErrDown)
		}
		return nil
	}
	if err := e.Now(w.only(e).ID); err != nil {
		t.Fatal(err)
	}
	w.run(e, func() bool { r := w.only(e); return r.Trouble != nil && r.Trouble.Tries > 3 })
	w.refuse = nil
	began := w.now
	if err := e.Stolen(""); err != nil {
		t.Fatal(err)
	}
	w.run(e, w.renewed(e, second))
	if late := w.now.Sub(began); late > 15*time.Minute {
		t.Errorf("it came after %s", late)
	}
}

// Somebody may delete the old certificate meanwhile. Its key is known all the same, and
// that says nothing of who still uses it.
func TestADeletedCertificateIsStillRevoked(t *testing.T) {
	t.Parallel()
	w, e, first, second := twoCerts(t)
	third := w.next(e, e.Stolen)
	_, generation, err := w.list.List()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.list.Delete(generation, second, true); err != nil {
		t.Fatal(err)
	}
	// Neither has a newer one that is known of now. That nothing uses them any more is for a
	// person to say.
	_ = e.Installed(third)
	w.rest(e, 5*time.Hour)
	if _, there := w.saved(second); there || len(w.revoked) != 0 {
		t.Fatalf("revoked, and no newer one is known: %v", w.revoked)
	}
	for f, says := range map[string]string{first: "No new one will come", second: "deleted from the list"} {
		if s := w.state(e).Standing[f]; !s.Asks || !strings.Contains(s.Text, says) {
			t.Errorf("%+v, not %q", s, says)
		}
		if err := e.Revoke(f); err != nil {
			t.Fatal(err)
		}
	}
	w.rest(e, time.Minute)
	if slices.Sort(w.revoked); !slices.Equal(w.revoked, sortedList(first, second)) {
		t.Errorf("revoked: %v", w.revoked)
	}
}

// A failure is said and tried again, ever more seldom, and holds up no renewal. The
// answer may be lost: asking again does no harm.
func TestARevocationThatFailsIsTriedAgain(t *testing.T) {
	t.Parallel()
	w, e, _, _ := twoCerts(t)
	third := w.next(e, e.Stolen)
	w.refuse = func(what string) error {
		if what == "revoke" {
			return fails(letsencrypt.ErrDown)
		}
		return nil
	}
	if err := e.Installed(third); err != nil {
		t.Fatal(err)
	}
	began := len(w.log)
	w.nap = 5 * time.Minute
	w.rest(e, 32*time.Hour)
	w.nap = 0
	tried := 0
	for _, l := range w.log[began:] {
		if l == "revoke refused" {
			tried++
		}
	}
	// Each of the two after 0, 1, 3, 7, 15 and 31 hours.
	if tried != 12 || len(w.revoked) != 0 {
		t.Errorf("tried %d times in 32 hours", tried)
	}
	for _, r := range w.toRevokeOf(e) {
		if r.Tries != 6 || !r.Done.IsZero() || !strings.Contains(r.Text(), "has not revoked it yet") || !later(r.Next, w.now) {
			t.Errorf("%+v %q", r, r.Text())
		}
	}
	w.now = w.now.Add(week) // a fourth within one is not asked for
	if fourth := w.next(e, e.Now); fourth == third {
		t.Error("no renewal came meanwhile")
	}
	w.refuse = nil
	w.lose = func(what string) error {
		if what == "revoke" {
			w.lose = nil
			return fails(letsencrypt.ErrDown)
		}
		return nil
	}
	w.rest(e, 50*time.Hour)
	if len(w.revoked) != 3 { // one of them twice: its first answer was lost
		t.Errorf("revoked: %v", w.revoked)
	}
	for _, r := range w.toRevokeOf(e) {
		if r.Done.IsZero() || r.Tries != 0 || r.Trouble != "" || r.Text() != "" || !r.Next.IsZero() {
			t.Errorf("after it was done: %+v", r)
		}
	}
}

// Without the account nothing can be revoked. A person hears what to do.
func TestARevocationNeedsTheAccount(t *testing.T) {
	t.Parallel()
	w, e, _, second := twoCerts(t)
	if err := e.Stolen(""); err != nil {
		t.Fatal(err)
	}
	for k := range w.accounts {
		w.accounts[k] = ""
	}
	if err := e.Revoke(second); err != nil {
		t.Fatal(err)
	}
	w.rest(e, time.Minute)
	if r := w.toRevokeOf(e)[second]; r.Trouble != NoAccount || !strings.Contains(r.Text(), "Agree to its terms again") || !r.Now {
		t.Errorf("%+v %q", r, r.Text())
	}
	if err := e.Agree(t.Context(), agreement); err != nil {
		t.Fatal(err)
	}
	if err := e.Revoke(second); err != nil { // and does not wait for the hour
		t.Fatal(err)
	}
	w.rest(e, time.Minute)
	if !slices.Equal(w.revoked, []string{second}) {
		t.Errorf("revoked: %v", w.revoked)
	}
}

func TestNothingIsRevokedWhileItIsHeld(t *testing.T) {
	t.Parallel()
	w, e, _, second := twoCerts(t)
	if err := e.Stolen(""); err != nil {
		t.Fatal(err)
	}
	if err := e.Hold(); err != nil {
		t.Fatal(err)
	}
	if err := e.Revoke(second); err != nil {
		t.Fatal(err)
	}
	w.rest(e, 5*time.Hour)
	if len(w.revoked) != 0 {
		t.Fatalf("revoked after a restore: %v", w.revoked)
	}
	if err := e.GoOn(); err != nil {
		t.Fatal(err)
	}
	w.rest(e, time.Minute)
	if !slices.Equal(w.revoked, []string{second}) {
		t.Errorf("revoked: %v", w.revoked)
	}

	// One that ended meanwhile is no danger any more.
	w, e, _, second = twoCerts(t)
	if err := errors.Join(e.Stolen(""), e.Hold(), e.Revoke(second)); err != nil {
		t.Fatal(err)
	}
	w.now = w.toRevokeOf(e)[second].Ends
	if err := e.GoOn(); err != nil {
		t.Fatal(err)
	}
	w.rest(e, time.Hour)
	if w.count("revoke") != 0 {
		t.Error("one that ended is asked about")
	}
}

// Switched off at any point from a person's word on, it ends the same: one certificate
// with a key nobody saw, and the two before it revoked.
func TestAStolenKeyIsReplacedWhateverHappens(t *testing.T) {
	t.Parallel()
	whole := func(w *world, e *Engine, second string) {
		w.run(e, func() bool {
			r := w.only(e)
			return r.Certificate != second && r.Order == nil && !r.Soon && w.left() == 0
		})
		_ = e.Installed(w.only(e).Certificate) // or it was said before the switch
		w.run(e, func() bool {
			all := w.state(e).Revocations
			return len(all) == 2 && !slices.ContainsFunc(all, func(r Revocation) bool { return r.Done.IsZero() })
		})
	}
	w, e, _, second := twoCerts(t)
	w.points = 0
	if err := e.Stolen(""); err != nil {
		t.Fatal(err)
	}
	whole(w, e, second)
	all := w.points
	if all < 25 {
		t.Fatalf("only %d points were passed", all)
	}
	for cut := 1; cut <= all; cut++ {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			w, _, first, second := twoCerts(t)
			e, reached := w.cut(cut, func(e *Engine) {
				if err := e.Stolen(""); err != nil {
					t.Error(err)
				}
				whole(w, e, second)
			})
			w.cutAt = 0
			if !reached {
				t.Errorf("point %d was not reached", cut)
			}
			whole(w, e, second)
			w.clean()
			got := slices.Clone(w.revoked)
			slices.Sort(got)
			if got = slices.Compact(got); !slices.Equal(got, sortedList(first, second)) || w.issued != 3 || w.only(e).Trouble != nil {
				t.Errorf("switched off at %d: revoked %v, %d certificates, %+v\n%s", cut, got, w.issued, w.only(e), strings.Join(w.log, "\n"))
			}
		})
	}
}

// What is kept of it is read strictly, and a page sees no more than the certificate.
func TestTheListOfStolenKeysIsReadStrictly(t *testing.T) {
	t.Parallel()
	w, e, _, second := twoCerts(t)
	if err := e.Stolen(""); err != nil {
		t.Fatal(err)
	}
	r := w.toRevokeOf(e)[second]
	good, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	write := func(id string, data []byte) {
		t.Helper()
		if err := w.v.Update(func(t *vault.Tx) error { return t.Put(kindRevoke, id, data) }); err != nil {
			t.Fatal(err)
		}
	}
	id := e.revocationID(second)
	for name, change := range map[string]func(m map[string]any){
		"an unknown field":         func(m map[string]any) { m["also"] = 1 },
		"another certificate":      func(m map[string]any) { m["certificate"] = strings.Repeat("AB:", 31) + "AB" },
		"no fingerprint":           func(m map[string]any) { m["certificate"] = "AB" },
		"no certificate":           func(m map[string]any) { m["der"] = "" },
		"no end":                   func(m map[string]any) { delete(m, "ends") },
		"no beginning":             func(m map[string]any) { delete(m, "since") },
		"fewer tries than none":    func(m map[string]any) { m["tries"] = -1 },
		"a trouble without a try":  func(m map[string]any) { m["trouble"] = "ca-down" },
		"a try without a trouble":  func(m map[string]any) { m["tries"] = 1 },
		"nothing of what it holds": func(m map[string]any) { clear(m) },
	} {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		change(m)
		bad, _ := json.Marshal(m)
		write(id, bad)
		went := len(w.log)
		_, stateErr := e.State()
		_, err := e.once(t.Context())
		if !errors.Is(stateErr, ErrUnavailable) || !errors.Is(err, ErrUnavailable) || len(w.log) != went {
			t.Errorf("%s: %v, %v", name, stateErr, err)
		}
	}
	write(id, good)
	if len(w.toRevokeOf(e)) != 2 {
		t.Error("the good one is refused")
	}
	// Under its own name too, a certificate is called by its fingerprint.
	write(e.revocationID("AB"), bytes.Replace(good, []byte(second), []byte("AB"), 1))
	if _, err := e.State(); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a certificate called AB: %v", err)
	}
}

// That Rootwell sees the new one in use somewhere, or has nobody to remind any more, says
// nothing of a second server it knows nothing of. Only a person's word does.
func TestNothingIsRevokedWithoutAPersonsWord(t *testing.T) {
	t.Parallel()
	newest := func(w *world) string {
		all, _, err := w.list.List()
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range all {
			if r.ReplacedBy == "" {
				return r.Fingerprint
			}
		}
		return ""
	}
	for name, after := range map[string]func(w *world, e *Engine){
		"a place here shows the new one": func(w *world, e *Engine) {
			e.deliveries = func() ([]delivery.Delivery, error) {
				return []delivery.Delivery{{Place: "web", Certificate: newest(w), Done: newest(w), At: w.now, Seen: true}}, nil
			}
		},
		"a website shows the new one": func(w *world, e *Engine) {
			e.websites = func() ([]watchstore.Site, error) { return []watchstore.Site{{Target: shopName, Leaf: newest(w)}}, nil }
		},
		"Rootwell's own pages show the new one": func(w *world, _ *Engine) {
			w.stays = func(f string) bool { return f == newest(w) }
		},
		"a person put their own in its place": func(w *world, _ *Engine) { w.save(200*day, nil, newest(w), shopName) },
		"the renewal is turned off": func(w *world, e *Engine) {
			if err := e.TurnOff(w.only(e).ID); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, e, first, second := twoCerts(t)
			third := w.next(e, e.Stolen)
			after(w, e)
			w.rest(e, 48*time.Hour)
			if len(w.revoked) != 0 {
				t.Fatalf("revoked without a word: %v", w.revoked)
			}
			s := w.state(e)
			for _, f := range []string{first, second} {
				waits := slices.ContainsFunc(s.Waiting, func(a Waiting) bool { return a.Before == f })
				if own := s.Standing[f]; own.Text == "" || own.Asks == waits || own.Asks && !strings.Contains(own.Text, "once every server") {
					t.Errorf("a person reads %+v, and reminders %v", own, waits)
				}
			}
			if err := e.Installed(third); err != nil {
				t.Fatal(err)
			}
			for f, own := range w.state(e).Standing {
				if own != (Standing{}) {
					t.Errorf("after the word %s still waits: %+v", f, own)
				}
			}
			w.rest(e, time.Hour)
			if slices.Sort(w.revoked); !slices.Equal(w.revoked, sortedList(first, second)) {
				t.Errorf("revoked after the word: %v", w.revoked)
			}
			if err := e.Installed(third); !errors.Is(err, ErrNotFound) {
				t.Errorf("said twice: %v", err)
			}
		})
	}
}

// What is in use is named, so a person knows where to look.
func TestAPersonReadsWhyItIsNotRevokedYet(t *testing.T) {
	t.Parallel()
	w, e, first, second := twoCerts(t)
	if err := e.Stolen(""); err != nil {
		t.Fatal(err)
	}
	says := func(f, want string, asks bool) {
		t.Helper()
		if s := w.state(e).Standing[f]; !strings.Contains(s.Text, want) || s.Asks != asks {
			t.Errorf("%+v, not %q and %v", s, want, asks)
		}
	}
	says(first, "Say so above", false)
	says(second, "still to come", false)
	e.deliveries = func() ([]delivery.Delivery, error) {
		return []delivery.Delivery{{Place: "web", Certificate: second, Done: "AA", Sent: []string{first}}}, nil
	}
	says(first, "still at web on this server", false)
	e.deliveries = func() ([]delivery.Delivery, error) { return nil, nil }
	w.stays = func(f string) bool { return f == first }
	says(first, "own pages still show it", false)
	w.stays = func(string) bool { return false }
	e.websites = func() ([]watchstore.Site, error) { return []watchstore.Site{{Target: shopName, Leaf: first}}, nil }
	says(first, shopName+" still showed it", false)
	e.websites = func() ([]watchstore.Site, error) { return nil, errors.New("damaged") }
	says(first, "cannot read", true)
	e.websites = func() ([]watchstore.Site, error) { return nil, nil }
	// A new one comes only in the place of one that is on the list.
	_, generation, err := w.list.List()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.list.Delete(generation, second, true); err != nil {
		t.Fatal(err)
	}
	if s := w.state(e).Standing[second]; strings.Contains(s.Text, "still to come") || !s.Asks {
		t.Errorf("one that was deleted: %+v", s)
	}
}

// The word came while the certificate was being fetched, and its answer is lost for days:
// it may exist, so it is asked for until it is known to be revoked.
func TestAKnownKeyIsFollowedToItsCertificate(t *testing.T) {
	t.Parallel()
	for _, lost := range []time.Duration{20 * time.Hour, 4 * day} {
		w, e, first, second := twoCerts(t)
		if err := e.Now(w.only(e).ID); err != nil {
			t.Fatal(err)
		}
		w.lose = func(what string) error {
			if what == "finish" {
				return fails(letsencrypt.ErrDown)
			}
			return nil
		}
		w.run(e, func() bool { return w.issued == 3 })
		if err := e.Stolen(""); err != nil {
			t.Fatal(err)
		}
		w.nap = 10 * time.Minute
		w.rest(e, lost)
		w.lose = nil
		w.run(e, func() bool { r := w.only(e); return r.Certificate != second && !r.Soon && r.Order == nil })
		if all := w.toRevokeOf(e); w.issued != 4 || len(all) != 3 || all[first].Certificate == "" || all[second].Certificate == "" {
			t.Errorf("lost for %s: %d certificates, to revoke %+v", lost, w.issued, all)
		}
	}
}
