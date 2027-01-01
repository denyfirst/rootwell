// Package delivery keeps files on the server Rootwell runs on up to date (ADR 0136).
//
// A person ties a place on that server to a saved certificate. From then on the
// newest certificate that has taken its place goes there by itself, with its key:
// Rootwell hands both to rootwell-deliver, a program outside its container, which
// replaces the files and has the web server read them.
//
// What was handed over, and what came of it, is written into the vault. The engine
// keeps nothing in memory that matters, and a Rootwell that was switched off in the
// middle hands the certificate over again: one that is there already changes nothing.
package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/certinspect"
	"github.com/denyfirst/rootwell/internal/certstore"
	"github.com/denyfirst/rootwell/internal/handover"
	"github.com/denyfirst/rootwell/internal/publicinventory"
	"github.com/denyfirst/rootwell/internal/vault"
)

const kind = "delivery"

var (
	// ErrUnavailable hides a vault refusal: a damaged record, or a full disk.
	ErrUnavailable = errors.New("the deliveries could not be read or kept")
	// ErrNotFound says that there is no such certificate, place or delivery.
	ErrNotFound = errors.New("not found")
	// ErrReplaced says that a newer certificate has this one's place.
	ErrReplaced = errors.New("a newer certificate has its place")
	// ErrNoKey says that Rootwell has no key for the certificate, or another one's.
	ErrNoKey = errors.New("its key is not here")
	// ErrNames says that the certificate is not for every name the place needs.
	ErrNames = errors.New("it is not for every name of this place")
	// ErrTaken says that the place gets another certificate already.
	ErrTaken = errors.New("another certificate goes there")
	// ErrNobody says that the server was never set up to take certificates.
	ErrNobody = handover.ErrNobody
)

// Delivery is a place on the server that is kept up to date.
type Delivery struct {
	Place string `json:"place"`
	// Program is what reads its files there, or "".
	Program string    `json:"program,omitempty"`
	Added   time.Time `json:"added"`
	// Certificate is the saved one that belongs there: the newest that took the place
	// of the one a person chose.
	Certificate string `json:"certificate"`

	// Done is the one that was put there last and was taken, or "", At when that was,
	// and Seen says that the program was seen to show it.
	Done string    `json:"done,omitempty"`
	At   time.Time `json:"at,omitzero"`
	Seen bool      `json:"seen,omitempty"`

	// Sent are those that were handed over since, the last one at the end. What became of
	// one is not always known: the server may have been switched off.
	Sent []string `json:"sent,omitempty"`

	// Again is a person's wish to have it put there anew.
	Again bool `json:"again,omitempty"`
	// Next is when it is tried again, or when somebody looks whether it is still there.
	Next    time.Time `json:"next,omitzero"`
	Trouble *Trouble  `json:"trouble,omitempty"`
}

// Trouble is why a certificate is not in use at its place.
type Trouble struct {
	Reason Reason `json:"reason"`
	// Certificate is the one it is about.
	Certificate string `json:"certificate"`
	// Since is the first of the tries that failed in a row, and Tries counts them.
	Since time.Time `json:"since"`
	Tries int       `json:"tries"`
}

// mostSent is how many of those that were handed over are remembered.
const mostSent = handover.MaxWas - 1

// was are the certificates that may be at the place, for all Rootwell did. There are none
// before the first one was taken, and when a person wants it there whatever is there now.
func (d Delivery) was() []string {
	if d.Done == "" || d.Again {
		return nil
	}
	return append([]string{d.Done}, d.Sent...)
}

// Waits reports whether d has a certificate to put in its place.
func (d Delivery) Waits() bool { return d.Done != d.Certificate || d.Again }

func (d *Delivery) valid() bool {
	return handover.ValidName(d.Place) && !d.Added.IsZero() && publicinventory.ValidFingerprint(d.Certificate) &&
		(d.Done == "") == d.At.IsZero() && (d.Done == "" || publicinventory.ValidFingerprint(d.Done)) &&
		len(d.Sent) <= mostSent && !slices.ContainsFunc(d.Sent, func(f string) bool { return !publicinventory.ValidFingerprint(f) }) &&
		(d.Trouble == nil || d.Trouble.Reason != "" && publicinventory.ValidFingerprint(d.Trouble.Certificate) && !d.Trouble.Since.IsZero() && d.Trouble.Tries > 0)
}

func (e *Engine) id(place string) string { return e.v.Index(kind, place) }

func (e *Engine) read(t *vault.Tx, id string) (Delivery, error) {
	plain, _, err := t.Get(kind, id)
	defer clear(plain)
	if errors.Is(err, vault.ErrMissing) {
		return Delivery{}, ErrNotFound
	}
	var out Delivery
	d := json.NewDecoder(bytes.NewReader(plain))
	d.DisallowUnknownFields() // it was not written by this Rootwell, and could mean something
	if err != nil || d.Decode(&out) != nil {
		return Delivery{}, ErrUnavailable
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) || !out.valid() || e.id(out.Place) != id {
		return Delivery{}, ErrUnavailable
	}
	return out, nil
}

func (e *Engine) put(t *vault.Tx, d Delivery) error {
	plain, err := json.Marshal(d)
	if err != nil || !d.valid() || t.Put(kind, e.id(d.Place), plain) != nil {
		return ErrUnavailable
	}
	return nil
}

// listIn are all deliveries, by the names of their places.
func (e *Engine) listIn(t *vault.Tx) ([]Delivery, error) {
	ids, err := t.IDs(kind)
	if err != nil {
		return nil, ErrUnavailable
	}
	out := make([]Delivery, 0, len(ids))
	for _, id := range ids {
		d, err := e.read(t, id)
		if err != nil {
			return nil, ErrUnavailable
		}
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b Delivery) int { return strings.Compare(a.Place, b.Place) })
	return out, nil
}

// List are all deliveries, by the names of their places.
func (e *Engine) List() ([]Delivery, error) {
	var out []Delivery
	err := e.view(func(t *vault.Tx) (err error) {
		out, err = e.listIn(t)
		return err
	})
	return out, err
}

// Places are those there are on the server. handover.ErrNobody says that the server
// was never set up for it.
func (e *Engine) Places(ctx context.Context) ([]handover.Place, error) {
	a, err := e.call(ctx, handover.Request{Do: handover.List})
	if err != nil {
		return nil, err
	}
	if a.Result != handover.Listed {
		return nil, handover.ErrMalformed
	}
	return a.Places, nil
}

// Choice is a place on the server a person may choose for a certificate.
type Choice struct {
	handover.Place
	// Fits says that the certificate is for every name the place needs, and Tied is the
	// one that is put there by itself already, or "".
	Fits bool   `json:"fits"`
	Tied string `json:"tied,omitempty"`
}

// Choices are the places on the server, for a certificate.
func (e *Engine) Choices(ctx context.Context, fingerprint string) ([]Choice, error) {
	places, err := e.Places(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Choice, len(places))
	return out, e.view(func(t *vault.Tx) error {
		certificates, err := e.certificatesIn(t)
		if err != nil {
			return err
		}
		c, ok := certificates[fingerprint]
		if !ok {
			return ErrNotFound
		}
		leaf, err := certinspect.ParseDER(c.DER)
		if err != nil {
			return ErrUnavailable
		}
		all, err := e.listIn(t)
		if err != nil {
			return err
		}
		for i, p := range places {
			out[i] = Choice{Place: p, Fits: handover.Covers(leaf, p.Names)}
			if at := slices.IndexFunc(all, func(d Delivery) bool { return d.Place == p.Name }); at >= 0 {
				out[i].Tied = all[at].Certificate
			}
		}
		return nil
	})
}

// Attach has the certificate, and those that take its place, put into a place on the
// server from now on. Whoever calls it asks for a fresh code first: the key goes there
// as well.
func (e *Engine) Attach(ctx context.Context, place, fingerprint string) error {
	places, err := e.Places(ctx)
	if err != nil {
		return err
	}
	at := slices.IndexFunc(places, func(p handover.Place) bool { return p.Name == place })
	if at < 0 {
		return ErrNotFound
	}
	err = e.write(func(t *vault.Tx) error {
		certificates, err := e.certificatesIn(t)
		if err != nil {
			return err
		}
		c, ok := certificates[fingerprint]
		switch {
		case !ok:
			return ErrNotFound
		case c.ReplacedBy != "":
			return ErrReplaced
		case !c.paired():
			return ErrNoKey
		}
		if leaf, err := certinspect.ParseDER(c.DER); err != nil || !handover.Covers(leaf, places[at].Names) {
			return ErrNames
		}
		switch d, err := e.read(t, e.id(place)); {
		case err == nil && d.Certificate == fingerprint:
			return nil
		case err == nil:
			return ErrTaken
		case !errors.Is(err, ErrNotFound):
			return err
		}
		return e.put(t, Delivery{Place: place, Program: places[at].Program, Added: e.now(), Certificate: fingerprint})
	})
	e.Rouse()
	return err
}

// Detach ends the delivery to a place. What is there stays as it is.
func (e *Engine) Detach(place string) error {
	return e.write(func(t *vault.Tx) error {
		if _, err := e.read(t, e.id(place)); err != nil {
			return err
		}
		if t.Delete(kind, e.id(place)) != nil {
			return ErrUnavailable
		}
		return nil
	})
}

// Now has the certificate of a place put there at once, also when it was before.
func (e *Engine) Now(place string) error {
	err := e.write(func(t *vault.Tx) error {
		d, err := e.read(t, e.id(place))
		if err != nil {
			return err
		}
		d.Again, d.Next, d.Trouble = true, time.Time{}, nil
		return e.put(t, d)
	})
	e.Rouse()
	return err
}

// saved is a certificate in the list, as far as a delivery has to know it.
type saved struct {
	certstore.Kept
	from, to time.Time
}

// paired reports whether the certificate has its own key here.
func (c saved) paired() bool { return c.HasPrivateKey && c.KeyStatus == "matched" }

func (e *Engine) certificatesIn(t *vault.Tx) (map[string]saved, error) {
	all, err := e.certificates.ListIn(t)
	if err != nil {
		return nil, ErrUnavailable
	}
	out := make(map[string]saved, len(all))
	for _, c := range all {
		from, err := time.Parse(time.RFC3339, c.NotBefore)
		to, endErr := time.Parse(time.RFC3339, c.NotAfter)
		if err != nil || endErr != nil {
			return nil, ErrUnavailable
		}
		out[c.Fingerprint] = saved{c, from, to}
	}
	return out, nil
}

// newest is the certificate that has the place of the one called fingerprint now, or
// that one itself. It is "" when it was deleted.
func newest(certificates map[string]saved, fingerprint string) string {
	at := fingerprint
	for range certificates {
		c, ok := certificates[at]
		if !ok {
			return ""
		}
		if c.ReplacedBy == "" {
			break
		}
		at = c.ReplacedBy
	}
	if _, ok := certificates[at]; !ok {
		return ""
	}
	return at
}
