package renewal

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/delivery"
	"github.com/denyfirst/rootwell/internal/handover"
	"github.com/denyfirst/rootwell/internal/vault"
	"github.com/denyfirst/rootwell/internal/watchstore"
)

// deliver keeps d in the vault as the engine of the deliveries would.
func (w *world) deliver(d delivery.Delivery) {
	w.t.Helper()
	plain, err := json.Marshal(d)
	if err != nil {
		w.t.Fatal(err)
	}
	w.record(d.Place, plain)
}

func (w *world) record(place string, plain []byte) {
	w.t.Helper()
	if err := w.v.Update(func(t *vault.Tx) error { return t.Put("delivery", w.v.Index("delivery", place), plain) }); err != nil {
		w.t.Fatal(err)
	}
}

// goneOn is d once the newest certificate is known to belong there.
func (w *world) goneOn(d delivery.Delivery) delivery.Delivery {
	for c, ok := w.saved(d.Certificate); ok && c.ReplacedBy != ""; c, ok = w.saved(d.Certificate) {
		d.Certificate = c.ReplacedBy
	}
	return d
}

func refused(d delivery.Delivery, since time.Time) delivery.Delivery {
	d.Trouble = &delivery.Trouble{Reason: delivery.Reason(handover.Refused), Certificate: d.Certificate, Since: since, Tries: 1}
	return d
}

// What goes to its place by itself needs nobody.
func TestACertificateRootwellPutsInPlaceNeedsNobody(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.lead(shopName)
	e := w.engine()
	old := w.save(90*day, nil, "", shopName)
	w.ready(e)
	if _, err := e.TurnOn(old); err != nil {
		t.Fatal(err)
	}
	d := delivery.Delivery{Place: shopName, Program: "nginx", Added: w.now, Certificate: old, Done: old, At: w.now, Seen: true}
	w.deliver(d)
	var p told
	w.months(e, &p, 130*day, func() {
		if d = w.goneOn(d); d.Done != d.Certificate {
			d.Done, d.At = d.Certificate, w.now
			w.deliver(d)
		}
	})
	if p.want(t); w.issued != 2 || d.Done == old {
		t.Errorf("%d certificates, %s is there", w.issued, d.Done)
	}
	if waits := w.state(e).Waiting; len(waits) != 0 {
		t.Errorf("waiting: %+v", waits)
	}
}

// A person who just had it put in its place reads at once that nothing is left to do,
// and not only after the engine looked again.
func TestNothingWaitsThatIsSeenInPlace(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.lead(shopName)
	e := w.engine()
	w.ready(e)
	if _, err := e.Get([]string{shopName}); err != nil {
		t.Fatal(err)
	}
	w.run(e, func() bool { return w.only(e).Certificate != "" })
	first := w.only(e).Certificate
	waits := w.state(e).Waiting
	if len(waits) != 1 || waits[0].Certificate != first || waits[0].Before != "" {
		t.Fatalf("waiting: %+v", waits)
	}
	d := delivery.Delivery{Place: shopName, Program: "nginx", Added: w.now, Certificate: first}
	w.deliver(d)
	if waits := w.state(e).Waiting; len(waits) != 1 {
		t.Errorf("it is not there yet, and waiting are %+v", waits)
	}
	d.Done, d.At, d.Seen = first, w.now, true
	w.deliver(d)
	if waits := w.state(e).Waiting; len(waits) != 0 {
		t.Errorf("it is there, and waiting are %+v", waits)
	}
	// What cannot be read says nothing of what is in use.
	w.record(shopName, []byte("{"))
	if waits := w.state(e).Waiting; len(waits) != 1 {
		t.Errorf("nobody can tell, and waiting are %+v", waits)
	}
}

// What the web server does not take is told of, with the reason, until it is there.
func TestAPersonHearsWhyItIsNotInPlace(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.lead(shopName)
	e := w.engine()
	old := w.save(90*day, nil, "", shopName)
	w.ready(e)
	if _, err := e.TurnOn(old); err != nil {
		t.Fatal(err)
	}
	d := delivery.Delivery{Place: shopName, Program: "nginx", Added: w.now, Certificate: old, Done: old, At: w.now, Seen: true}
	w.deliver(d)
	var p told
	broken := time.Time{}
	w.months(e, &p, 80*day, func() {
		if d = w.goneOn(d); d.Done != d.Certificate && broken.IsZero() {
			broken = w.now
			d = refused(d, w.now)
			w.deliver(d)
		}
	})
	p.want(t, "install the new certificate for "+shopName, shopName+" ends in 14 days, and its new certificate is not installed")
	const why = "Rootwell could not install it on its own server yet. It was not taken by nginx, which goes on with the one before. Its own log on the server says why."
	for i, s := range p.said {
		if !strings.Contains(s, why) || !strings.Contains(s, "These reminders end once it is there.") || strings.Contains(s, "say so in Rootwell") {
			t.Errorf("message %d:\n%s", i+1, s)
		}
	}
	if a := w.about(e)[old].Automatic; a == nil || a.Newer == nil || a.Newer.Fingerprint != d.Certificate || a.Newer.Undelivered == "" {
		t.Errorf("alerts hear: %+v", a)
	}

	// Somebody mended the settings, and the next try worked.
	d.Done, d.At, d.Trouble = d.Certificate, w.now, nil
	w.deliver(d)
	said := len(p.said)
	w.months(e, &p, 8*day, nil)
	if len(p.said) != said || len(w.state(e).Waiting) != 0 {
		t.Errorf("after it: %q, %+v", p.said[said:], w.state(e).Waiting)
	}
}

// A person who saves a certificate for a place expects it there as well.
func TestACertificateAPersonSavedIsToldOfToo(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e := w.engine()
	older := w.save(50*day, nil, "", shopName)
	old := w.save(60*day, nil, older, shopName)
	his := w.save(200*day, nil, old, shopName)
	d := delivery.Delivery{Place: shopName, Program: "nginx", Added: w.now, Certificate: his, Done: old, At: w.now}
	newer := func(f string) (string, string) {
		a := w.about(e)[f].Automatic
		if a == nil || a.Newer == nil {
			return "", ""
		}
		return a.Newer.Fingerprint, a.Newer.Undelivered
	}
	w.deliver(d)
	if f, why := newer(old); f != "" || why != "" {
		t.Errorf("before the first try: %q, %q", f, why)
	}
	w.deliver(refused(d, w.now))
	if f, why := newer(old); f != his || why == "" {
		t.Errorf("the one before it, still in use: %q, %q", f, why)
	}
	// The first one for a place has none before it.
	first := d
	first.Done, first.At = "", time.Time{}
	w.deliver(refused(first, w.now))
	if f, why := newer(his); f != his || why == "" {
		t.Errorf("the first one there: %q, %q", f, why)
	}
	var p told
	w.now = w.now.Add(2 * time.Hour)
	w.mail(e, &p)
	w.now = w.now.Add(day)
	w.mail(e, &p)
	p.want(t, "the certificate for "+shopName+" is here")

	for name, quiet := range map[string]func(*delivery.Delivery){
		"one that is not valid yet": func(d *delivery.Delivery) { d.Trouble.Reason = delivery.Early },
		"one about the one before":  func(d *delivery.Delivery) { d.Trouble.Certificate = old },
		"one it already has":        func(d *delivery.Delivery) { d.Done = d.Certificate },
		"one that is gone from here": func(d *delivery.Delivery) {
			d.Certificate = strings.Repeat("AB:", 31) + "AB"
			d.Trouble.Certificate = d.Certificate
		},
		"one between two others": func(d *delivery.Delivery) {
			d.Certificate, d.Done, d.Trouble.Certificate = old, older, old
		},
		"one with a newer one": func(d *delivery.Delivery) {
			d.Certificate, d.Done, d.Trouble.Certificate = old, "", old
			d.At = time.Time{}
		},
	} {
		q := refused(d, w.now)
		quiet(&q)
		w.deliver(q)
		for f, c := range w.about(e) {
			if c.Automatic != nil && c.Automatic.Newer != nil {
				t.Errorf("%s: %s is told of: %+v", name, f, c.Automatic.Newer)
			}
		}
	}
	w.deliver(refused(d, w.now))
	w.now = w.now.Add(250 * day)
	if f, _ := newer(old); f != "" {
		t.Error("one that ended is still told of")
	}
}

// What cannot be read about a place says nothing of what is in use.
func TestDamagedDeliveriesHideNothing(t *testing.T) {
	t.Parallel()
	w, e, old := dueWorld(t)
	w.run(e, w.renewed(e, old))
	d := delivery.Delivery{Place: shopName, Added: w.now, Certificate: w.only(e).Certificate, Done: w.only(e).Certificate, At: w.now}
	w.record(shopName, []byte("{}"))
	next := d.Certificate
	e.websites = func() ([]watchstore.Site, error) { return []watchstore.Site{{Target: shopName, Leaf: next}}, nil }
	if waits := w.state(e).Waiting; len(waits) != 1 {
		t.Fatalf("waiting: %+v", waits)
	}
	if a := w.about(e)[old].Automatic; a == nil || a.Newer == nil {
		t.Error("nobody hears that the new one has to be installed")
	}
	w.deliver(d)
	if a, there := w.about(e)[old]; there {
		t.Errorf("once it is read: %+v", a)
	}
}

// A certificate a place goes by stays in the list, however old it is.
func TestTheCertificateOfAPlaceStays(t *testing.T) {
	t.Parallel()
	w, e, own := dueWorld(t)
	w.nap, w.life = 6*time.Hour, 20*day
	w.run(e, w.renewed(e, own))
	first := w.only(e).Certificate
	w.run(e, w.renewed(e, first))
	second := w.only(e).Certificate
	w.run(e, w.renewed(e, second))
	w.deliver(delivery.Delivery{Place: "a", Added: w.now, Certificate: first})
	w.deliver(delivery.Delivery{Place: "b", Added: w.now, Certificate: second, Done: second, At: w.now})
	d := delivery.Delivery{Place: "b", Added: w.now, Certificate: w.only(e).Certificate, Done: second, At: w.now}
	w.deliver(d)
	end := w.now.Add(40*day + kept)
	w.run(e, func() bool { return w.now.After(end) })
	for _, f := range []string{first, second} {
		if _, there := w.saved(f); !there {
			t.Errorf("one of them went, the first is %v", f == first)
		}
	}
	if err := w.v.Update(func(t *vault.Tx) error {
		for _, place := range []string{"a", "b"} {
			if err := t.Delete("delivery", w.v.Index("delivery", place)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	w.now = w.now.Add(sweepEvery)
	w.run(e, func() bool {
		return !slices.ContainsFunc([]string{first, second}, func(f string) bool { _, there := w.saved(f); return there })
	})
}

func TestAHoldIsSeenFromOutside(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e := w.engine()
	is := func() (held bool) {
		if err := w.v.View(func(t *vault.Tx) (err error) { held, err = Held(w.v, t); return err }); err != nil {
			t.Fatal(err)
		}
		return held
	}
	if is() {
		t.Error("it is held from the start")
	}
	if err := e.Hold(); err != nil || !is() {
		t.Errorf("under a hold: %v", err)
	}
	if err := e.GoOn(); err != nil || is() {
		t.Errorf("after it: %v", err)
	}
}

// Since when a certificate waits is the day it was saved, where that is known.
func TestSinceWhenACertificateWaits(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	for imported, want := range map[string]func(saved) time.Time{
		now.Add(-50 * time.Hour).Format(time.RFC3339): func(saved) time.Time { return now.Add(-50 * time.Hour) },
		"": func(c saved) time.Time { return c.from },
	} {
		s := sight{held: true, certificates: line(now, "a>b", []string{shopName}, nil), waits: map[string]wait{}}
		c := s.certificates["b"]
		c.ImportedAt = imported
		s.certificates["b"] = c
		why := s.undelivered([]delivery.Delivery{{Place: "web", Certificate: "b", Done: "a", At: now}, {Place: "gone", Certificate: "x", Done: "a"}}, now)
		if w := s.waits["a"]; why["b"] != stuckText || len(s.waits) != 1 || !w.Since.Equal(want(c)) {
			t.Errorf("saved %q: %v, %+v", imported, why, s.waits)
		}
	}
}

// After a restore nothing goes to the server either. A certificate a person saved there
// meanwhile is not silently left out.
func TestAPersonHearsThatTheServerWaitsSinceTheRestore(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e := w.engine()
	old := w.save(40*day, nil, "", shopName)
	w.deliver(delivery.Delivery{Place: shopName, Added: w.now, Certificate: old, Done: old, At: w.now, Seen: true})
	if held, err := AfterRestore(w.v); !held || err != nil {
		t.Fatalf("held: %v, %v", held, err)
	}
	if all := w.state(e).Waiting; len(all) != 0 {
		t.Errorf("nothing is new, and a person reads %+v", all)
	}
	later := w.save(90*day, nil, old, shopName)
	w.deliver(delivery.Delivery{Place: shopName, Added: w.now, Certificate: later, Done: old, At: w.now, Seen: true})
	a := w.about(e)[old].Automatic
	if a == nil || a.Newer == nil || a.Newer.Fingerprint != later || !strings.Contains(a.Newer.Undelivered, "since the restore") {
		t.Fatalf("alerts hear: %+v", a)
	}
	w.now = w.now.Add(35 * day)
	var p told
	w.mail(e, &p)
	if len(p.said) != 1 || !strings.Contains(p.said[0], "could not install it on its own server yet. Everything waits since the restore, until somebody presses “Go on with renewals”.") {
		t.Errorf("it is told as %q", p.said)
	}
	if err := e.GoOn(); err != nil {
		t.Fatal(err)
	}
	if a := w.about(e)[old].Automatic; a != nil && a.Newer != nil {
		t.Errorf("and after it: %+v", a.Newer)
	}
}
