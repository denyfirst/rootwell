package renewal

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/certinspect"
	"github.com/denyfirst/rootwell/internal/delivery"
	"github.com/denyfirst/rootwell/internal/vault"
	"github.com/denyfirst/rootwell/internal/watchstore"
)

// A certificate whose key somebody else may have is replaced and revoked (ADR 0135).
//
// A person says so, for one renewal or for everything Rootwell got. A new certificate
// comes at once, with a new key. Browsers refuse a revoked one, so Let's Encrypt is
// asked to revoke the old one only when nothing is seen to use it any more, or when a
// person does not want to wait for that.

// Revocation is a certificate that is to be revoked, or was.
type Revocation struct {
	Certificate string `json:"certificate"`
	// DER is the certificate itself: a person may delete it from the list meanwhile.
	DER   []byte    `json:"der"`
	Names []string  `json:"names"`
	Ends  time.Time `json:"ends"`
	Since time.Time `json:"since"`
	// Now is a person's wish not to wait until nothing uses it.
	Now bool `json:"now,omitempty"`
	// Tries counts those that failed, Trouble is why the last one did, and Next when
	// another may begin.
	Tries   int       `json:"tries,omitempty"`
	Trouble Reason    `json:"trouble,omitempty"`
	Next    time.Time `json:"next,omitzero"`
	// Done is when Let's Encrypt revoked it.
	Done time.Time `json:"done,omitzero"`
}

func (r *Revocation) valid() bool {
	return validFingerprint(r.Certificate) && len(r.DER) > 0 && !r.Ends.IsZero() && !r.Since.IsZero() &&
		r.Tries >= 0 && (r.Tries > 0) == (r.Trouble != "")
}

// Text says to a person why it is not revoked yet, or "" when nothing failed.
func (r Revocation) Text() string {
	switch r.Trouble {
	case "":
		return ""
	case NoAccount:
		return NoAccount.Text(nil)
	}
	return "Let's Encrypt has not revoked it yet. Rootwell tries again by itself."
}

func (e *Engine) revocationID(certificate string) string { return e.v.Index(kindRevoke, certificate) }

func (e *Engine) revocations(t *vault.Tx) ([]Revocation, error) {
	all, err := every(t, kindRevoke, func(id string, r *Revocation) bool { return r.valid() && e.revocationID(r.Certificate) == id })
	slices.SortFunc(all, func(a, b Revocation) int {
		if c := a.Since.Compare(b.Since); c != 0 {
			return c
		}
		return strings.Compare(a.Certificate, b.Certificate)
	})
	return all, err
}

// expose puts the certificate in der on the list of those to revoke, unless it is there.
func (e *Engine) expose(t *vault.Tx, fingerprint string, der []byte) error {
	var there Revocation
	if ok, err := get(t, kindRevoke, e.revocationID(fingerprint), &there); ok || err != nil {
		return err
	}
	c, err := certinspect.ParseDER(der)
	if err != nil {
		return ErrUnavailable
	}
	return put(t, kindRevoke, e.revocationID(fingerprint), Revocation{Certificate: fingerprint, DER: der, Names: c.DNSNames,
		Ends: c.NotAfter.UTC(), Since: e.now()})
}

// Stolen is a person's word that somebody else may have the key of what the renewal id
// got, or, with "", every key Rootwell keeps. New certificates come at once, and the old
// ones are revoked once nothing uses them. One that Rootwell did not get itself is only
// replaced: whoever issued it has to revoke it.
func (e *Engine) Stolen(id string) error {
	err := e.write(func(t *vault.Tx) error {
		all, err := renewals(t)
		if err != nil {
			return err
		}
		if id != "" {
			all = slices.DeleteFunc(all, func(r Renewal) bool { return r.ID != id })
		}
		certificates, err := e.list(t)
		if err != nil {
			return err
		}
		now, found := e.now(), len(all) > 0
		for _, r := range all {
			r.Soon, r.Next = r.Certificate != "", time.Time{}
			if r.Order != nil && !r.Order.Trial {
				// Its key is here already, so they may have that one too.
				r.Order.Exposed = true
			}
			if err := putRenewal(t, r); err != nil {
				return err
			}
		}
		for f, c := range certificates {
			if !c.Automatic || !now.Before(c.to) {
				continue
			}
			next := newer(certificates, f)
			// One that nothing takes the place of would leave its website without any.
			renews := slices.ContainsFunc(all, func(r Renewal) bool { return r.Certificate == f || slices.Contains(next, r.Certificate) })
			if !renews && (id != "" || len(next) == 0) {
				continue
			}
			found = true
			if err := e.expose(t, f, c.DER); err != nil {
				return err
			}
		}
		if !found {
			return ErrNotFound
		}
		return nil
	})
	e.rouse()
	return err
}

// Revoke has a certificate that is on the list revoked at once, whatever uses it.
func (e *Engine) Revoke(fingerprint string) error {
	err := e.write(func(t *vault.Tx) error {
		var r Revocation
		switch ok, err := get(t, kindRevoke, e.revocationID(fingerprint), &r); {
		case err != nil:
			return err
		case !ok || !r.Done.IsZero():
			return ErrNotFound
		}
		r.Now, r.Next = true, time.Time{}
		return put(t, kindRevoke, e.revocationID(fingerprint), r)
	})
	e.rouse()
	return err
}

// used reports whether something is seen to use the certificate called fingerprint, or
// whether that cannot be told yet.
func (s sight) used(fingerprint string, sites []watchstore.Site, delivered []delivery.Delivery, stays func(string) bool) bool {
	if c, kept := s.certificates[fingerprint]; kept && c.ReplacedBy == "" {
		return true // the one that takes its place is still to come
	}
	_, waits := s.waits[fingerprint]
	return waits || stays(fingerprint) ||
		slices.ContainsFunc(sites, func(w watchstore.Site) bool { return w.Leaf == fingerprint }) ||
		slices.ContainsFunc(delivered, func(d delivery.Delivery) bool { return d.Done == fingerprint })
}

// toRevoke picks the certificate that is to be revoked now.
func (e *Engine) toRevoke(s sight, now time.Time) (Revocation, bool) {
	open := slices.DeleteFunc(slices.Clone(s.revocations), func(r Revocation) bool {
		return !r.Done.IsZero() || !now.Before(r.Ends) || later(r.Next, now)
	})
	if len(open) == 0 {
		return Revocation{}, false
	}
	sites, err := e.websites()
	delivered, deliveredErr := e.deliveries()
	// What cannot be read says nothing of what is in use.
	blind := errors.Join(err, deliveredErr) != nil
	at := slices.IndexFunc(open, func(r Revocation) bool {
		return r.Now || !blind && !s.used(r.Certificate, sites, delivered, e.stays)
	})
	if at < 0 {
		return Revocation{}, false
	}
	return open[at], true
}

// revoke asks Let's Encrypt to revoke one, and writes down what came of it. After a
// crash in between it asks again: one that is revoked already stays so.
func (e *Engine) revoke(ctx context.Context, r Revocation) error {
	a, err := e.account(ctx)
	if err == nil {
		err = a.Revoke(ctx, r.DER)
	}
	if broken(ctx, err) {
		return err
	}
	now := e.now()
	return e.write(func(t *vault.Tx) error {
		t.Routine()
		var is Revocation // a person may have been there meanwhile
		if ok, getErr := get(t, kindRevoke, e.revocationID(r.Certificate), &is); getErr != nil || !ok {
			return getErr
		}
		if err == nil {
			is.Now, is.Tries, is.Trouble, is.Next, is.Done = false, 0, "", time.Time{}, now
		} else {
			why := explain(err)
			is.Tries++
			is.Trouble, is.Next = why.reason, now.Add(min(max(pauses[min(is.Tries, len(pauses))-1], why.wait), longest))
		}
		return put(t, kindRevoke, e.revocationID(r.Certificate), is)
	})
}
