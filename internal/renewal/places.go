package renewal

import (
	"context"
	"errors"

	"github.com/denyfirst/rootwell/internal/desec"
	"github.com/denyfirst/rootwell/internal/vault"
)

// value is one proof to be shown: Value, in a TXT record at Record.
type value struct{ Record, Value string }

// place is a DNS service, opened with its key.
type place interface {
	// Grants returns what the key may write, and refuses one that may write more than
	// proofs.
	Grants(ctx context.Context) ([]Grant, error)
	// Zone returns the zone that holds record, when Grants lets the key write there.
	// desec.ErrElsewhere and desec.ErrNoZone say that it is not for this place.
	Zone(ctx context.Context, record string) (string, error)
	// Add shows values in zone, and Remove takes them out. A value that is there
	// already, or is gone, is no error, and every other one stays.
	Add(ctx context.Context, zone string, values []value) error
	Remove(ctx context.Context, zone string, values []value) error
}

// openPlace opens a place with its key. Nothing is asked yet.
func openPlace(p Place, k placeKey) (place, error) {
	c, err := desec.New(p.TokenID, k.Token)
	if err != nil {
		return nil, err
	}
	return &atDeSEC{c: c}, nil
}

// atDeSEC is deSEC with one token.
type atDeSEC struct {
	c      *desec.Client
	looked bool
	grants []desec.Grant
	err    error
}

func (d *atDeSEC) look(ctx context.Context) ([]desec.Grant, error) {
	if !d.looked {
		d.grants, d.err = d.c.Grants(ctx)
		d.looked = true
	}
	return d.grants, d.err
}

func (d *atDeSEC) Grants(ctx context.Context) ([]Grant, error) {
	all, err := d.look(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Grant, len(all))
	for i, g := range all {
		out[i] = Grant{Zone: g.Zone, Record: g.Record}
	}
	return out, nil
}

// Zone asks deSEC first what the token may write: a person may have widened it
// since it was given, and then it is refused.
func (d *atDeSEC) Zone(ctx context.Context, record string) (string, error) {
	all, err := d.look(ctx)
	if err != nil {
		return "", err
	}
	return d.c.Zone(ctx, all, record)
}

func proofsAt(values []value) []desec.Proof {
	out := make([]desec.Proof, len(values))
	for i, v := range values {
		out[i] = desec.Proof{Record: v.Record, Value: v.Value}
	}
	return out
}

func (d *atDeSEC) Add(ctx context.Context, zone string, values []value) error {
	return d.c.Add(ctx, zone, proofsAt(values))
}

func (d *atDeSEC) Remove(ctx context.Context, zone string, values []value) error {
	return d.c.Remove(ctx, zone, proofsAt(values))
}

// opened is a place with its ID.
type opened struct {
	id string
	place
}

// openPlaces opens every place there is a key for. One that cannot be opened is
// passed over: another may serve.
func (e *Engine) openPlaces() ([]opened, error) {
	var out []opened
	err := e.read(func(t *vault.Tx) error {
		all, err := places(t)
		if err != nil {
			return err
		}
		for _, p := range all {
			var k placeKey
			if ok, err := get(t, kindPlaceKey, p.ID, &k); err != nil || !ok {
				return ErrUnavailable
			}
			if at, err := e.place(p, k); err == nil {
				out = append(out, opened{p.ID, at})
			}
		}
		return nil
	})
	return out, err
}

// home finds the place that takes a proof at record, and the zone there.
func home(ctx context.Context, all []opened, record string) (opened, string, error) {
	reason := desec.ErrElsewhere
	for _, p := range all {
		zone, err := p.Zone(ctx, record)
		if err == nil {
			return p, zone, nil
		}
		if ctx.Err() != nil {
			return opened{}, "", ctx.Err()
		}
		// Another place may take it. When none does, a place that failed says more than
		// one the record is not for.
		if !errors.Is(err, desec.ErrElsewhere) && !errors.Is(err, desec.ErrNoZone) {
			reason = err
		}
	}
	return opened{}, "", reason
}
