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
// comes at once, with a new key. Browsers refuse a revoked one, and that cannot be taken
// back. So Let's Encrypt is asked to revoke the old one only on a person's word that the
// new one is wherever the old one was: a second server may use it, that Rootwell knows
// nothing of. Where Rootwell sees it in use, it waits all the same.

// Revocation is a certificate that is to be revoked, or was.
type Revocation struct {
	Certificate string `json:"certificate"`
	// DER is the certificate itself: a person may delete it from the list meanwhile.
	DER   []byte    `json:"der"`
	Names []string  `json:"names"`
	Ends  time.Time `json:"ends"`
	Since time.Time `json:"since"`
	// Word is a person's word that a newer one is installed wherever this one was.
	Word bool `json:"word,omitempty"`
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
// ones go on the list of those to revoke, also one that nothing renews. One that Rootwell
// did not get itself is only replaced: whoever issued it has to revoke it.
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
			if id != "" && !slices.ContainsFunc(all, func(r Renewal) bool { return r.Certificate == f || slices.Contains(next, r.Certificate) }) {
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

// Standing is what keeps a certificate from being revoked.
type Standing struct {
	// Text says it to a person, and is "" when nothing does.
	Text string
	// Asks says that it stays so until a person does something.
	Asks bool
}

// uses is what is seen to use certificates.
type uses struct {
	sites     []watchstore.Site
	delivered []delivery.Delivery
	stays     func(fingerprint string) bool
	blind     bool // one of them cannot be read, which says nothing of what is in use
}

func (e *Engine) uses() uses {
	sites, err := e.websites()
	delivered, deliveredErr := e.deliveries()
	return uses{sites, delivered, e.stays, errors.Join(err, deliveredErr) != nil}
}

// standing says what keeps the certificate of r from being revoked.
func (s sight) standing(r Revocation, u uses) Standing {
	f := r.Certificate
	_, listed := s.certificates[f]
	next := newer(s.certificates, f)
	_, waits := s.waits[f]
	site := slices.IndexFunc(u.sites, func(w watchstore.Site) bool { return w.Leaf == f })
	here := slices.IndexFunc(u.delivered, func(d delivery.Delivery) bool { return d.Done == f || slices.Contains(d.Sent, f) })
	switch {
	case listed && len(next) == 0 && slices.ContainsFunc(s.renewals, func(o Renewal) bool { return o.Certificate == f }):
		return Standing{Text: "The new one is still to come. This one is revoked once it is in its place."}
	case u.blind:
		return Standing{Text: "Rootwell cannot read what still uses it. Its log on the server says more.", Asks: true}
	case here >= 0:
		return Standing{Text: "It is still at " + u.delivered[here].Place + " on this server."}
	case u.stays(f):
		return Standing{Text: "Rootwell's own pages still show it."}
	case site >= 0:
		return Standing{Text: u.sites[site].Target + " still showed it when Rootwell looked last. It is revoked once the new one is in its place.", Asks: !waits}
	case waits:
		return Standing{Text: "It is revoked once the new one is in its place. Say so above when you installed it everywhere."}
	case r.Word:
		return Standing{}
	case !listed:
		return Standing{Text: "It was deleted from the list. Revoke it once nothing uses it.", Asks: true}
	case len(next) == 0:
		return Standing{Text: "No new one will come: nothing renews it. Revoke it once nothing uses it.", Asks: true}
	}
	return Standing{Text: "A newer one is here. Revoke this one once every server that used it has the newer one.", Asks: true}
}

// toRevoke picks the certificate that is to be revoked now.
func (e *Engine) toRevoke(s sight, now time.Time) (Revocation, bool) {
	open := slices.DeleteFunc(slices.Clone(s.revocations), func(r Revocation) bool {
		return !r.Done.IsZero() || !now.Before(r.Ends) || later(r.Next, now)
	})
	if len(open) == 0 {
		return Revocation{}, false
	}
	u := e.uses()
	at := slices.IndexFunc(open, func(r Revocation) bool { return r.Now || s.standing(r, u).Text == "" })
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
