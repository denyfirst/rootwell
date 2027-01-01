package renewal

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/denyfirst/rootwell/internal/certstore"
	"github.com/denyfirst/rootwell/internal/dnsplace"
	"github.com/denyfirst/rootwell/internal/vault"
)

// What a person decides. Whoever calls these asks for a fresh code first (ADR 0135).

var (
	// ErrNames says that Let's Encrypt cannot give a certificate for these names: an
	// address, a name no public DNS has, none at all, or too many.
	ErrNames = errors.New("no public certificate is given for these names")
	// ErrNoPlace says that Rootwell has no DNS key to write proofs with.
	ErrNoPlace = errors.New("no DNS key is given")
	// ErrPlaces says that there is no room for one more DNS key.
	ErrPlaces = errors.New("too many DNS keys")
	// ErrOtherPlace says that the new key is not for the zone the old one was for.
	ErrOtherPlace = errors.New("the DNS key is for another place")
	// ErrAlready says that the certificate, or one with the same names, renews by
	// itself already.
	ErrAlready = errors.New("it renews by itself already")
	// ErrNotFound says that there is no such renewal, place or certificate.
	ErrNotFound = errors.New("not found")
	// ErrReplaced says that a newer certificate has this one's place.
	ErrReplaced = errors.New("a newer certificate has its place")
	// ErrRunning says that a try runs, and ErrSoon that the last one was less than
	// fifteen minutes ago.
	ErrRunning = errors.New("a try is running")
	ErrSoon    = errors.New("the last try was a moment ago")
)

// ready says whether a renewal can be begun at all.
func (e *Engine) ready(t *vault.Tx) error {
	a, k, there, err := e.keys(t)
	clear(k.Key)
	clear(k.Next)
	if err != nil {
		return err
	}
	if !there || a.Address == "" {
		return ErrNoAccount
	}
	switch all, err := places(t); {
	case err != nil:
		return err
	case len(all) == 0:
		return ErrNoPlace
	}
	return nil
}

// add keeps a new renewal, unless one is there for the same certificate, or, for a
// certificate that is still to come, with the same names.
func (e *Engine) add(certificate string, names []string) (string, error) {
	r := Renewal{ID: newID(), Added: e.now(), Certificate: certificate, Names: names}
	err := e.write(func(t *vault.Tx) error {
		if err := e.ready(t); err != nil {
			return err
		}
		if certificate != "" {
			certificates, err := e.list(t)
			if err != nil {
				return err
			}
			c, ok := certificates[certificate]
			switch {
			case !ok:
				return ErrNotFound
			case c.ReplacedBy != "":
				return ErrReplaced
			}
			if r.Names, err = Names(c.Record); err != nil {
				return err
			}
			// Whether it works is known at once, and not when the certificate ends.
			r.Prove = true
		}
		all, err := renewals(t)
		if err != nil {
			return err
		}
		if len(all) >= certstore.MaxCertificates {
			return certstore.ErrFull
		}
		if slices.ContainsFunc(all, func(o Renewal) bool {
			return certificate != "" && o.Certificate == certificate || certificate == "" && slices.Equal(o.Names, r.Names)
		}) {
			return ErrAlready
		}
		return putRenewal(t, r)
	})
	if err != nil {
		return "", err
	}
	e.rouse()
	return r.ID, nil
}

// TurnOn has Rootwell renew a saved certificate by itself from now on. Its names are
// proven at once. It returns the renewal's ID.
func (e *Engine) TurnOn(fingerprint string) (string, error) {
	if fingerprint == "" {
		return "", ErrNotFound
	}
	return e.add(fingerprint, nil)
}

// Get has Rootwell get a new certificate for names, and renew it from then on.
func (e *Engine) Get(names []string) (string, error) {
	own, ok := normal(names)
	if !ok {
		return "", ErrNames
	}
	return e.add("", own)
}

// TurnOff ends a renewal, and an order of it that runs. The certificate stays as it
// is, and its reminders count again.
func (e *Engine) TurnOff(id string) error {
	err := e.write(func(t *vault.Tx) error {
		if _, err := renewal(t, id); err != nil {
			return err
		}
		return drop(t, id)
	})
	if errors.Is(err, errGone) {
		return ErrNotFound
	}
	e.rouse()
	return err
}

// Now has a renewal tried at once. One that failed does again what failed, and any
// other gets its next certificate before it is due, as after a key was stolen.
func (e *Engine) Now(id string) error {
	err := e.write(func(t *vault.Tx) error {
		r, err := renewal(t, id)
		if err != nil {
			return err
		}
		now := e.now()
		switch {
		case r.Order != nil && !later(r.Next, now):
			return ErrRunning
		case r.Last.After(now.Add(-between)) && !r.Last.After(now):
			return ErrSoon
		}
		// A proof that failed is only proven again: it costs no certificate.
		r.Soon, r.Next = r.Soon || r.Trouble == nil && !r.Prove, time.Time{}
		return putRenewal(t, r)
	})
	if errors.Is(err, errGone) {
		return ErrNotFound
	}
	e.rouse()
	return err
}

// Less is a new DNS key that may not write all that the one before could.
type Less struct {
	Records []string // some of what it may not write
}

func (*Less) Error() string { return "the DNS key may write less than the one before" }

// enough looks whether the key at p, opened as at, may write what the one it takes the
// place of was needed for.
func (e *Engine) enough(ctx context.Context, old, p Place, at place) error {
	// Each question to Amazon, Azure or a server of one's own takes a while. The lines
	// name all records at once, so a few say whether they were run.
	const most = 20
	records, err := e.needed(ctx, old)
	if err != nil {
		return err
	}
	less := &Less{}
	if p.DeSEC != nil {
		less.Records = slices.DeleteFunc(records, func(r string) bool { return holds(p.Grants, r) })
	} else {
		for _, r := range records[:min(len(records), most)] {
			switch _, err := at.Zone(ctx, r); {
			case errors.Is(err, dnsplace.ErrElsewhere), errors.Is(err, dnsplace.ErrNoZone):
				less.Records = append(less.Records, r)
			case err != nil:
				return err
			}
		}
	}
	if len(less.Records) > 0 {
		return less
	}
	return nil
}

// learn writes down where the keys of homes may write, when a path showed that one may
// write at more places than it is known for: a person let it.
func (e *Engine) learn(ctx context.Context, homes []opened, paths []Path) error {
	for _, h := range homes {
		if !slices.ContainsFunc(paths, func(p Path) bool { return p.Place == h.id && !holds(h.grants, p.at()) }) {
			continue
		}
		grants, err := h.Grants(ctx)
		if err != nil {
			continue // it is asked again the next time
		}
		if err := e.write(func(t *vault.Tx) error {
			var p Place
			if there, err := get(t, kindPlace, h.id, &p); err != nil || !there {
				return err
			}
			p.Grants = grants
			return put(t, kindPlace, p.ID, p)
		}); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// retry lets the renewals that wait for one of reasons go on at once: a person has
// mended it.
func retry(t *vault.Tx, reasons ...Reason) error {
	all, err := renewals(t)
	if err != nil {
		return err
	}
	for _, r := range all {
		if r.Trouble == nil || !slices.Contains(reasons, r.Trouble.Reason) || r.Next.IsZero() {
			continue
		}
		r.Next = time.Time{}
		if err := putRenewal(t, r); err != nil {
			return err
		}
	}
	return nil
}

// SetPlace keeps a DNS key, once it is known that it may write proofs and nothing
// else. With the ID of a place it is that place's new key, once it is known to be good
// for what the old one was needed for, and with "" a new place. What waited for it goes
// on.
func (e *Engine) SetPlace(ctx context.Context, id string, where At, secret string) (Place, error) {
	p, k := Place{ID: id, Added: e.now(), At: where}, placeKey{secret}
	at, err := e.place(p, k)
	if err != nil {
		return Place{}, err
	}
	if id != "" {
		all, err := e.places()
		if err != nil {
			return Place{}, err
		}
		i := slices.IndexFunc(all, func(o Place) bool { return o.ID == id })
		switch {
		case i < 0:
			return Place{}, ErrNotFound
		case !all[i].serves(where):
			return Place{}, ErrOtherPlace
		}
		if p.Grants, err = at.Grants(ctx); err == nil {
			err = e.enough(ctx, all[i], p, at)
		}
		if err != nil {
			return Place{}, err
		}
	} else if p.Grants, err = at.Grants(ctx); err != nil {
		return Place{}, err
	}
	err = e.write(func(t *vault.Tx) error {
		all, err := places(t)
		if err != nil {
			return err
		}
		if id == "" {
			if len(all) >= maxPlaces {
				return ErrPlaces
			}
			p.ID = newID()
		} else {
			at := slices.IndexFunc(all, func(o Place) bool { return o.ID == id })
			if at < 0 {
				return ErrNotFound
			}
			if !all[at].serves(where) {
				return ErrOtherPlace
			}
			p.Added = all[at].Added
		}
		if err := put(t, kindPlace, p.ID, p); err != nil {
			return err
		}
		if err := put(t, kindPlaceKey, p.ID, k); err != nil {
			return err
		}
		left, err := e.proofs(t)
		if err != nil {
			return err
		}
		for _, q := range left {
			if q.Place != p.ID || q.Next.IsZero() {
				continue
			}
			q.Next = time.Time{}
			if err := put(t, kindProof, e.proofID(q), q); err != nil {
				return err
			}
		}
		return retry(t, KeyRefused, KeyTooWide, Inside, Elsewhere)
	})
	if err != nil {
		return Place{}, err
	}
	e.rouse()
	return p, nil
}

// RemovePlace forgets a DNS key. A proof it left there cannot be taken out any more;
// it opens nothing.
func (e *Engine) RemovePlace(id string) error {
	return e.write(func(t *vault.Tx) error {
		all, err := places(t)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(all, func(p Place) bool { return p.ID == id }) {
			return ErrNotFound
		}
		left, err := e.proofs(t)
		if err != nil {
			return err
		}
		for _, p := range left {
			if p.Place == id {
				if err := remove(t, kindProof, e.proofID(p)); err != nil {
					return err
				}
			}
		}
		return errors.Join(remove(t, kindPlaceKey, id), remove(t, kindPlace, id))
	})
}

// Hold stops everything that goes out, until GoOn. A restore holds: beside a server
// that still runs, two Rootwells would work at the same names.
func (e *Engine) Hold() error {
	return e.write(func(t *vault.Tx) error {
		return put(t, kindHold, e.one(kindHold), hold{Since: e.now()})
	})
}

// Held reports whether v is under a Hold.
func Held(v *vault.Store, t *vault.Tx) (bool, error) {
	var h hold
	return get(t, kindHold, v.Index(kindHold, kindHold), &h)
}

// GoOn ends a Hold.
func (e *Engine) GoOn() error {
	err := e.write(func(t *vault.Tx) error { return remove(t, kindHold, e.one(kindHold)) })
	e.rouse()
	return err
}

// State is what there is to show. It holds no key.
type State struct {
	Held     bool
	Account  Account
	Places   []Place
	Renewals []Renewal
	// Waiting are the certificates that have to be installed, as far as Rootwell sees at
	// this moment: the engine takes one off its list only with its next look.
	Waiting []Waiting
	// Revocations are the certificates whose key somebody else may have.
	Revocations []Revocation
	// Standing says what keeps each of them from being revoked.
	Standing map[string]Standing
	// Own are the certificates Rootwell got itself, which it can have revoked.
	Own map[string]bool
}

// State reads what there is to show.
func (e *Engine) State() (State, error) {
	var s State
	var all sight
	err := e.read(func(t *vault.Tx) (err error) {
		if s.Held, err = e.held(t); err != nil {
			return err
		}
		if _, err = get(t, kindAccount, e.one(kindAccount), &s.Account); err != nil {
			return err
		}
		if s.Places, err = places(t); err != nil {
			return err
		}
		if s.Renewals, err = renewals(t); err != nil {
			return err
		}
		if all.waits, err = e.waitList(t); err != nil {
			return err
		}
		if s.Revocations, err = e.revocations(t); err != nil {
			return err
		}
		all.certificates, err = e.list(t)
		return err
	})
	if err != nil {
		return State{}, err
	}
	s.Own = map[string]bool{}
	for f, c := range all.certificates {
		if c.Automatic {
			s.Own[f] = true
		}
	}
	now := e.now()
	s.Revocations = slices.DeleteFunc(s.Revocations, func(r Revocation) bool { return !now.Before(r.Ends) })
	all.renewals, all.revocations = s.Renewals, s.Revocations
	e.silence(all, now)
	s.Waiting = all.waiting()
	s.Standing = map[string]Standing{}
	u := e.uses()
	for _, r := range s.Revocations {
		if r.Done.IsZero() {
			s.Standing[r.Certificate] = all.standing(r, u)
		}
	}
	return s, nil
}
