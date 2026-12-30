package renewal

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/desec"
	"github.com/denyfirst/rootwell/internal/desec/desectest"
)

// deSEC as a place, against a stand-in for its API: what the key may write is asked
// each time it is opened, so one that was widened later is refused then.
func TestDeSECAsAPlace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	d := desectest.Start(t, &desectest.DeSEC{Token: token, ID: tokenID, Zones: []string{proofsZone, "example.org"}, Policies: desectest.Zone(proofsZone)})
	open := func() place {
		c, err := desec.NewAt(d.Endpoint(), tokenID, token, d.Client())
		if err != nil {
			t.Fatal(err)
		}
		return &atDeSEC{c: c}
	}
	p := open()
	if grants, err := p.Grants(ctx); err != nil || !slices.Equal(grants, []Grant{{Zone: proofsZone}}) {
		t.Fatalf("it may write %v: %v", grants, err)
	}
	const record = "shop.example.com." + proofsZone
	if zone, err := p.Zone(ctx, record); err != nil || zone != proofsZone {
		t.Fatalf("the zone of %s: %q %v", record, zone, err)
	}
	for _, other := range []string{"_acme-challenge.example.org", "_acme-challenge.example.com"} {
		if zone, err := p.Zone(ctx, other); !errors.Is(err, desec.ErrElsewhere) && !errors.Is(err, desec.ErrNoZone) {
			t.Errorf("%s would be written in %q: %v", other, zone, err)
		}
	}
	one, two := value{record, proofOf("a", "1")}, value{record, proofOf("a", "2")}
	if err := p.Add(ctx, proofsZone, []value{one, two}); err != nil {
		t.Fatal(err)
	}
	if err := p.Remove(ctx, proofsZone, []value{one}); err != nil {
		t.Fatal(err)
	}
	if left := d.Records(proofsZone, "shop.example.com"); len(left) != 1 || left[0] != `"`+two.Value+`"` {
		t.Errorf("left are %q", left)
	}
	if err := p.Remove(ctx, proofsZone, []value{one, two}); err != nil || d.Records(proofsZone, "shop.example.com") != nil {
		t.Errorf("not all is gone: %v", err)
	}

	d.Interfere = func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Retry-After", "7200")
		w.WriteHeader(http.StatusTooManyRequests)
		return true
	}
	if _, err := open().Zone(ctx, record); err == nil {
		t.Error("deSEC asked to wait, and nobody did")
	} else if why := explain(err); why.reason != DNSDown || why.wait != 2*time.Hour {
		t.Errorf("deSEC asked to wait two hours: %+v", why)
	}
	d.Interfere = nil

	d.Limit(append(desectest.Zone(proofsZone), desectest.Policy{PermWrite: true}))
	if _, err := open().Zone(ctx, record); err == nil {
		t.Error("a key that was widened is used")
	} else if why := explain(err).reason; why != KeyTooWide {
		t.Errorf("a key that was widened: %s", why)
	}

	if _, err := openPlace(Place{Kind: DeSEC, TokenID: tokenID}, placeKey{Token: "no token"}); err == nil {
		t.Error("a key that cannot be one was opened")
	}
	if at, err := openPlace(Place{Kind: DeSEC, TokenID: tokenID}, placeKey{Token: token}); err != nil || at == nil {
		t.Errorf("a good key: %v", err)
	}
}

// here is a place that says one thing about every record.
type here struct {
	place
	zone string
	err  error
}

func (h here) Zone(context.Context, string) (string, error) { return h.zone, h.err }

func TestAProofGoesWhereItMay(t *testing.T) {
	t.Parallel()
	ctx, stop := context.WithCancel(context.Background())
	yes := opened{"yes", here{zone: proofsZone}}
	elsewhere, none := opened{"elsewhere", here{err: desec.ErrElsewhere}}, opened{"none", here{err: desec.ErrNoZone}}
	down, refused := opened{"down", here{err: desec.ErrDown}}, opened{"refused", here{err: desec.ErrToken}}
	for _, all := range [][]opened{{yes}, {elsewhere, yes}, {down, refused, none, yes, elsewhere}} {
		if p, zone, err := home(ctx, all, "x."+proofsZone); p.id != "yes" || zone != proofsZone || err != nil {
			t.Errorf("of %d places: %q %q %v", len(all), p.id, zone, err)
		}
	}
	for _, c := range []struct {
		all  []opened
		want error
	}{
		{nil, desec.ErrElsewhere}, {[]opened{none, elsewhere}, desec.ErrElsewhere}, {[]opened{elsewhere, down, none}, desec.ErrDown},
		{[]opened{refused, elsewhere}, desec.ErrToken},
	} {
		if _, _, err := home(ctx, c.all, "x."+proofsZone); !errors.Is(err, c.want) {
			t.Errorf("of %d places none takes it: %v, not %v", len(c.all), err, c.want)
		}
	}
	stop()
	if _, _, err := home(ctx, []opened{down, yes}, "x."+proofsZone); !errors.Is(err, context.Canceled) {
		t.Errorf("after the stop: %v", err)
	}
}

func TestEveryReasonIsTold(t *testing.T) {
	t.Parallel()
	seen := map[Reason]bool{Unknown: true, OwnLimit: true, NotShown: true} // the engine's own
	for _, k := range known {
		seen[k.reason] = true
		if got := explain(k.err); got.reason != k.reason || got.over != k.over || got.wait != 0 || got.names != nil {
			t.Errorf("%v is %+v", k.err, got)
		}
	}
	all := []Reason{NoAccount, NewTerms, NameRefused, Forbidden, Elsewhere, Circle, KeyRefused, KeyTooWide, ListFull, NotTaken,
		CADown, CALimit, OwnLimit, DNSDown, Unanswered, NotShown, NotFound, OrderOver, Unknown}
	for i, r := range all {
		if !seen[r] || r.NeedsPerson() != (i < 10) {
			t.Errorf("%s: seen %v, needs a person %v", r, seen[r], r.NeedsPerson())
		}
	}
	if len(seen) != len(all) {
		t.Errorf("%d reasons, %d of them checked here", len(seen), len(all))
	}
	if got := explain(errors.New("anything else")); got.reason != Unknown || got.over {
		t.Errorf("a fault nobody thought of is %+v", got)
	}
}
