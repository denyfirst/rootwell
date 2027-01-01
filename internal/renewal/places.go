package renewal

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/denyfirst/rootwell/internal/azuredns"
	"github.com/denyfirst/rootwell/internal/desec"
	"github.com/denyfirst/rootwell/internal/dnslook"
	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/dnsplace"
	"github.com/denyfirst/rootwell/internal/dnsupdate"
	"github.com/denyfirst/rootwell/internal/route53"
	"github.com/denyfirst/rootwell/internal/vault"
)

// value is one proof to be shown: Value, in a TXT record at Record.
type value = dnsplace.Proof

// Grant is where a DNS key may write proofs: at Record, or in Zone when Record is
// empty.
type Grant = dnsplace.Grant

// place is where proofs are written, opened with its key.
type place interface {
	// Grants returns where the key may write, and refuses one that may write more than
	// proofs.
	Grants(ctx context.Context) ([]Grant, error)
	// Zone returns the zone that holds record, when the key may write there.
	// dnsplace.ErrElsewhere and dnsplace.ErrNoZone say that it is not for this place.
	Zone(ctx context.Context, record string) (string, error)
	// Add shows values in zone, and Remove takes them out. A value that is there
	// already, or is gone, is no error, and every other one stays.
	Add(ctx context.Context, zone string, values []value) error
	Remove(ctx context.Context, zone string, values []value) error
}

// At is where proofs are written: one of these, and the others are nil. None holds a
// secret.
type At struct {
	DeSEC   *DeSEC          `json:"desec,omitempty"`
	Route53 *route53.Zone   `json:"route53,omitempty"`
	Azure   *azuredns.Zone  `json:"azure,omitempty"`
	Own     *dnsupdate.Zone `json:"own,omitempty"` // a DNS server of one's own
}

// DeSEC names a token at deSEC.
type DeSEC struct {
	TokenID string `json:"token_id"`
}

// valid reports whether a is exactly one place that can be asked for.
func (a At) valid() bool {
	n, ok := 0, true
	if a.DeSEC != nil {
		n, ok = n+1, ok && desec.ValidID(a.DeSEC.TokenID)
	}
	if a.Route53 != nil {
		n, ok = n+1, ok && a.Route53.Valid()
	}
	if a.Azure != nil {
		n, ok = n+1, ok && a.Azure.Valid()
	}
	if a.Own != nil {
		n, ok = n+1, ok && a.Own.Valid()
	}
	return n == 1 && ok
}

// open opens the place with its key. Nothing is asked yet.
func (a At) open(secret string) (place, error) {
	switch {
	case !a.valid():
		return nil, dnsplace.ErrInput
	case a.Route53 != nil:
		return held(route53.New(*a.Route53, secret))
	case a.Azure != nil:
		return held(azuredns.New(*a.Azure, secret))
	case a.Own != nil:
		return held(dnsupdate.New(*a.Own, secret))
	}
	c, err := desec.New(a.DeSEC.TokenID, secret)
	if err != nil {
		return nil, err
	}
	return &atDeSEC{Client: c}, nil
}

func held(p *dnsplace.Place, err error) (place, error) {
	if err != nil {
		return nil, err
	}
	return p, nil
}

// serves reports whether a key for b may take the place of one for a: what was
// written with the old one has to be taken out with the new.
func (a At) serves(b At) bool {
	switch {
	case a.Route53 != nil && b.Route53 != nil:
		return a.Route53.ID == b.Route53.ID
	case a.Azure != nil && b.Azure != nil:
		return strings.EqualFold(a.Azure.ID, b.Azure.ID)
	case a.Own != nil && b.Own != nil:
		return a.Own.Name == b.Own.Name // its server may have moved
	}
	return a.DeSEC != nil && b.DeSEC != nil // it does not say whose a token is
}

// openPlace opens a place with its key.
func openPlace(p Place, k placeKey) (place, error) { return p.At.open(k.Secret) }

// atDeSEC is deSEC with one token.
type atDeSEC struct {
	*desec.Client
	looked bool
	grants []Grant
	err    error
}

func (d *atDeSEC) Grants(ctx context.Context) ([]Grant, error) {
	if !d.looked {
		d.grants, d.err = d.Client.Grants(ctx)
		d.looked = true
	}
	return d.grants, d.err
}

// Zone asks deSEC first what the token may write: a person may have widened it
// since it was given, and then it is refused.
func (d *atDeSEC) Zone(ctx context.Context, record string) (string, error) {
	all, err := d.Grants(ctx)
	if err != nil {
		return "", err
	}
	return d.Client.Zone(ctx, all, record)
}

// opened is a place with its ID, and where its key could write when that was last
// written down.
type opened struct {
	id     string
	grants []Grant
	place
}

// holds reports whether one of grants is for the proof at record.
func holds(grants []Grant, record string) bool {
	return slices.ContainsFunc(grants, func(g Grant) bool { return g.Holds(record) })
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
				out = append(out, opened{p.ID, p.Grants, at})
			}
		}
		return nil
	})
	return out, err
}

// home finds the place that takes a proof at record, and the zone there. Of two zones
// that hold it, the one inside the other counts. And where a part of the domain became
// a zone of its own later, no key for the zone around it is good: nobody outside sees
// what is written there.
func home(ctx context.Context, dns resolver, all []opened, record string) (opened, string, error) {
	var best opened
	in := ""
	reason := dnsplace.ErrElsewhere
	for _, p := range all {
		zone, err := p.Zone(ctx, record)
		if ctx.Err() != nil {
			return opened{}, "", ctx.Err()
		}
		switch {
		case err == nil:
			if len(zone) > len(in) {
				best, in = p, zone
			}
		// Another place may take it. When none does, a place that failed says more than
		// one the record is not for. But it says so only of what its own key is for.
		case !errors.Is(err, dnsplace.ErrElsewhere) && !errors.Is(err, dnsplace.ErrNoZone) && holds(p.grants, record):
			reason = err
		}
	}
	if in == "" {
		return opened{}, "", reason
	}
	own, _, err := dns.Zone(ctx, record)
	if ctx.Err() != nil {
		return opened{}, "", ctx.Err()
	}
	if deeper, inside := dnsname.Under(own, in); err == nil && inside && deeper != "" {
		return opened{}, "", dnsplace.ErrElsewhere
	}
	return best, in, nil
}

// ends returns where the proof for the name of record is looked for: at the end of its
// CNAMEs, or at record itself. A wildcard CNAME, which many domains have, answers for
// every name that nobody made, and so for this one too, but no longer once a proof
// stands there. So it leads nowhere.
func ends(ctx context.Context, dns resolver, record string) (string, error) {
	at, err := dns.Follow(ctx, record)
	if err == nil && at == record || err != nil && !errors.Is(err, dnslook.ErrLinks) {
		return at, err
	}
	_, around, _ := strings.Cut(record, ".")
	nobodys := dnsplace.Nobodys()
	other, otherErr := dns.Follow(ctx, "rootwell-"+nobodys[len(nobodys)-6:]+"."+around) // as long as the record
	switch {
	case err != nil && errors.Is(otherErr, dnslook.ErrLinks), err == nil && otherErr == nil && other == at:
		return record, nil
	case err == nil && otherErr != nil && !errors.Is(otherErr, dnslook.ErrLinks): // that one is another's
		return "", otherErr
	}
	return at, err
}
