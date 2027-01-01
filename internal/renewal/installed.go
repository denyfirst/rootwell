package renewal

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/alerts"
	"github.com/denyfirst/rootwell/internal/delivery"
	"github.com/denyfirst/rootwell/internal/vault"
	"github.com/denyfirst/rootwell/internal/watchstore"
)

// A renewed certificate is not an installed one (ADR 0135).
//
// When a new certificate comes, the one before it goes on a list, in the same write.
// It stays there, and is reminded of, until a newer one is in use: a person says so,
// or Rootwell sees it, on the websites it watches, on its own pages and at the places
// on its own server where it puts it.

// wait is a certificate that is in use as far as Rootwell knows, though a newer one
// has its place.
type wait struct {
	Certificate string `json:"certificate"`
	// First says that it is the new one itself: there was none before it.
	First bool      `json:"first,omitempty"`
	Since time.Time `json:"since"`
}

func (w *wait) valid() bool { return validFingerprint(w.Certificate) && !w.Since.IsZero() }

func (e *Engine) waitID(certificate string) string { return e.v.Index(kindWait, certificate) }

func (e *Engine) waitList(t *vault.Tx) (map[string]wait, error) {
	all, err := every(t, kindWait, func(id string, w *wait) bool { return w.valid() && e.waitID(w.Certificate) == id })
	if err != nil {
		return nil, err
	}
	out := make(map[string]wait, len(all))
	for _, w := range all {
		out[w.Certificate] = w
	}
	return out, nil
}

// newer are the certificates that took the place of the one called fingerprint, one
// after the other, the newest last.
func newer(certificates map[string]saved, fingerprint string) []string {
	var out []string
	for at := certificates[fingerprint].ReplacedBy; at != "" && len(out) < len(certificates); at = certificates[at].ReplacedBy {
		if _, ok := certificates[at]; !ok {
			break
		}
		out = append(out, at)
	}
	return out
}

// over reports whether nobody has to hear of w any more, whatever is in use: a
// person deleted a certificate or put their own in its place.
func (s sight) over(w wait) bool {
	_, ok := s.certificates[w.Certificate]
	next := newer(s.certificates, w.Certificate)
	return !ok || w.First != (len(next) == 0) || !w.First && !s.certificates[next[len(next)-1]].Automatic
}

// past reports whether nobody has to hear of w any more because of its date: it ended
// long ago, or it ended and one that took its place waits as well, and counts instead.
func (s sight) past(w wait, now time.Time) bool {
	to := s.certificates[w.Certificate].to
	return now.Sub(to) >= kept || !now.Before(to) && slices.ContainsFunc(newer(s.certificates, w.Certificate), func(f string) bool {
		_, waits := s.waits[f]
		return waits
	})
}

// installed reports whether a certificate newer than w's is seen in use wherever that
// one was. Rootwell sees the websites it watches, its own pages, and the places on its
// own server. It takes less than it sees for an answer when the certificate is used in
// more places than those: silence would hide the ones that were forgotten.
func (s sight) installed(w wait, sites []watchstore.Site, delivered []delivery.Delivery, stays func(fingerprint string) bool) bool {
	next := newer(s.certificates, w.Certificate)
	if w.First {
		next = append(next, w.Certificate)
	}
	before := func(f string) bool {
		return !w.First && (f == w.Certificate || slices.Contains(newer(s.certificates, f), w.Certificate))
	}
	websites, places, own := 0, 0, 0
	for _, d := range delivered {
		switch {
		case slices.Contains(next, d.Done) && d.Trouble == nil:
			places++
		case before(d.Certificate) || slices.Contains(next, d.Certificate):
			return false // it still has to go there
		}
	}
	for _, site := range sites {
		switch {
		case site.Leaf != "" && before(site.Leaf):
			return false
		case slices.Contains(next, site.Leaf):
			websites++
		}
	}
	for f := range s.certificates {
		if !stays(f) {
			continue
		}
		if before(f) {
			return false
		}
		if slices.Contains(next, f) {
			own = 1
		}
	}
	c := s.certificates[next[len(next)-1]]
	// A place on the server may be one of the websites, and counts once with it.
	if max(websites, places)+own < max(1, len(c.Locations)) {
		return false
	}
	// Rootwell has one name. Another in the certificate is of something else.
	return websites+places > 0 || len(c.DNSNames) == 1 && !strings.HasPrefix(c.DNSNames[0], "*.")
}

// settled are those on the list that no longer have to be reminded of, whatever day it
// is.
func (e *Engine) settled(s sight) []wait {
	if len(s.waits) == 0 {
		return nil
	}
	// What cannot be read says nothing of what is in use, and nobody is told less.
	u := e.uses()
	var done []wait
	for _, w := range s.waits {
		if s.over(w) || !u.blind && s.installed(w, u.sites, u.delivered, e.stays) {
			done = append(done, w)
		}
	}
	return done
}

// silence takes off the list of s, for this once, what nobody has to hear of now. The
// engine takes it off for good.
func (e *Engine) silence(s sight, now time.Time) {
	for _, w := range e.settled(s) {
		delete(s.waits, w.Certificate)
	}
	for f, w := range s.waits {
		if s.past(w, now) {
			delete(s.waits, f)
		}
	}
}

// forget takes waits off the list, but for one that is not what it was.
func (e *Engine) forget(done []wait) error {
	return e.write(func(t *vault.Tx) error {
		t.Routine()
		all, err := e.waitList(t)
		if err != nil {
			return err
		}
		for _, w := range done {
			if is, ok := all[w.Certificate]; ok && is.First == w.First && is.Since.Equal(w.Since) {
				if err := remove(t, kindWait, e.waitID(w.Certificate)); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// Installed is a person's word that the certificate is in use now wherever those before
// it were. They are not reminded of any more, and revoked when they are to be.
func (e *Engine) Installed(fingerprint string) error {
	return e.write(func(t *vault.Tx) error {
		certificates, err := e.list(t)
		if err != nil {
			return err
		}
		all, err := e.waitList(t)
		if err != nil {
			return err
		}
		found := false
		for _, w := range all {
			if w.First && w.Certificate == fingerprint || slices.Contains(newer(certificates, w.Certificate), fingerprint) {
				found = true
				if err := remove(t, kindWait, e.waitID(w.Certificate)); err != nil {
					return err
				}
			}
		}
		stolen, err := e.revocations(t)
		if err != nil {
			return err
		}
		for _, r := range stolen {
			if !r.Done.IsZero() || !slices.Contains(newer(certificates, r.Certificate), fingerprint) {
				continue
			}
			found, r.Word = true, true
			if err := put(t, kindRevoke, e.revocationID(r.Certificate), r); err != nil {
				return err
			}
		}
		if !found {
			return ErrNotFound
		}
		return nil
	})
}

// Waiting is a certificate that has to be installed.
type Waiting struct {
	// Certificate is the new one, and Before the one still in use, or "" when there
	// was none.
	Certificate, Before string
	Since               time.Time
}

// waiting are the certificates that have to be installed, the first one that came
// first.
func (s sight) waiting() []Waiting {
	var out []Waiting
	for _, w := range s.waits {
		one := Waiting{Certificate: w.Certificate, Since: w.Since}
		if next := newer(s.certificates, w.Certificate); !w.First && len(next) > 0 {
			one.Before, one.Certificate = w.Certificate, next[len(next)-1]
		}
		out = append(out, one)
	}
	slices.SortFunc(out, func(a, b Waiting) int {
		if c := a.Since.Compare(b.Since); c != 0 {
			return c
		}
		return strings.Compare(a.Before, b.Before)
	})
	return out
}

// undelivered are the certificates Rootwell could not put on its own server, and why.
// One a person saved waits for nobody else, and goes on the list of s for this once.
func (s sight) undelivered(delivered []delivery.Delivery, now time.Time) map[string]string {
	why := map[string]string{}
	for _, d := range delivered {
		c, ok := s.certificates[d.Certificate]
		if !ok || c.ReplacedBy != "" || !d.Waits() || !now.Before(c.to) {
			continue
		}
		text, since := "", c.from
		if at, err := time.Parse(time.RFC3339, c.ImportedAt); err == nil {
			since = at
		}
		switch t := d.Trouble; {
		case s.held:
			text = stuckText
		case t != nil && t.Reason.Tell() && t.Certificate == d.Certificate:
			text, since = d.Text(), t.Since
		default:
			continue
		}
		if why[d.Certificate] == "" { // one place says enough: its page shows the others
			why[d.Certificate] = text
		}
		if slices.ContainsFunc(s.waiting(), func(w Waiting) bool { return w.Certificate == d.Certificate }) {
			continue
		}
		w := wait{Certificate: d.Done, Since: since}
		if !slices.Contains(newer(s.certificates, d.Done), d.Certificate) {
			w.Certificate, w.First = d.Certificate, true
		}
		s.waits[w.Certificate] = w
	}
	return why
}

const (
	heldText    = "Rootwell does not renew it: renewals wait since the restore, until somebody presses “Go on with renewals”."
	stuckText   = "Everything waits since the restore, until somebody presses “Go on with renewals”."
	damagedText = "Nothing renews by itself: Rootwell cannot read what it kept about renewals. Its log on the server says more."
)

// Alerts are the certificates a person may have to hear of, and what Rootwell does
// about each by itself: those that nothing replaced, those whose newer one is not
// installed, one Rootwell shows, and those that are still to come. When the renewals
// cannot be read, every certificate is reminded of as one that does not renew itself.
func (e *Engine) Alerts() ([]alerts.Certificate, error) {
	var s sight
	damaged := false
	if err := e.read(func(t *vault.Tx) (err error) {
		if s.certificates, err = e.list(t); err != nil {
			return err
		}
		held, heldErr := e.held(t)
		all, allErr := renewals(t)
		waits, waitsErr := e.waitList(t)
		if damaged = errors.Join(heldErr, allErr, waitsErr) != nil; !damaged {
			s.held, s.renewals, s.waits = held, all, waits
		}
		return nil
	}); err != nil {
		return nil, err
	}
	e.silence(s, e.now())
	undelivered := map[string]string{}
	if delivered, err := e.deliveries(); err == nil && !damaged {
		undelivered = s.undelivered(delivered, e.now())
	}
	by := map[string]Renewal{}
	var out []alerts.Certificate
	for _, r := range s.renewals {
		// A person may have replaced or deleted its certificate. The engine looks at that
		// with its next step, which may be long in coming while renewals wait.
		to, same := follow(r, s.certificates)
		switch {
		case to == nil:
		case to.Certificate == "":
			out = append(out, alerts.Certificate{Name: r.Names[0], Automatic: s.automatic(r)})
		default:
			if _, there := by[to.Certificate]; same || !there {
				by[to.Certificate] = *to
			}
		}
	}
	for f, c := range s.certificates {
		w, waits := s.waits[f]
		next := newer(s.certificates, f)
		if len(next) > 0 && !(waits && !w.First) && !e.stays(f) {
			continue
		}
		about, ok := alerts.About(c.Record)
		if !ok {
			continue
		}
		if r, renews := by[f]; renews {
			about.Automatic = s.automatic(r)
		}
		if damaged {
			about.Automatic = &alerts.Automatic{Stopped: damagedText}
		}
		if waits {
			n := f
			if len(next) > 0 {
				n = next[len(next)-1]
			}
			if about.Automatic == nil {
				about.Automatic = &alerts.Automatic{}
			}
			about.Automatic.Newer = &alerts.Newer{Fingerprint: n, NotAfter: s.certificates[n].to, Since: w.Since, Shown: e.stays(n), Undelivered: undelivered[n]}
		}
		out = append(out, about)
	}
	return out, nil
}

// automatic is what alerts say about a renewal.
func (s sight) automatic(r Renewal) *alerts.Automatic {
	a := &alerts.Automatic{Renewal: r.ID}
	if s.held {
		a.Stopped = heldText
	}
	if t := r.Trouble; t != nil {
		a.Trouble = &alerts.Trouble{Reason: string(t.Reason), Text: t.Reason.Text(t.Names), Since: t.Since, NeedsPerson: t.Reason.NeedsPerson()}
	}
	return a
}
