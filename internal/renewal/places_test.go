package renewal

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/azuredns"
	"github.com/denyfirst/rootwell/internal/desec"
	"github.com/denyfirst/rootwell/internal/desec/desectest"
	"github.com/denyfirst/rootwell/internal/dnsplace"
	"github.com/denyfirst/rootwell/internal/dnsupdate"
	"github.com/denyfirst/rootwell/internal/route53"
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
		return &atDeSEC{Client: c}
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
	one, two := value{Record: record, Value: proofOf("a", "1")}, value{Record: record, Value: proofOf("a", "2")}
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

	if _, err := openPlace(Place{At: atToken(tokenID)}, placeKey{"no token"}); err == nil {
		t.Error("a key that cannot be one was opened")
	}
	if at, err := openPlace(Place{At: atToken(tokenID)}, placeKey{token}); err != nil || at == nil {
		t.Errorf("a good key: %v", err)
	}
}

var (
	someRoute53 = route53.Zone{ID: "Z1PA6795UKMFR9", AccessKey: "AKIDEXAMPLEOFNOBODY1"}
	someAzure   = azuredns.Zone{Tenant: "11111111-2222-3333-4444-555555555555", App: "66666666-7777-8888-9999-000000000000",
		ID: "/subscriptions/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/resourceGroups/dns/providers/Microsoft.Network/dnszones/example.com"}
	someOwn = dnsupdate.Zone{Server: "ns1.example.com", Name: "example.com", Key: "rootwell", Algorithm: "hmac-sha256"}
)

// changed is a copy of v after change.
func changed[T any](v T, change func(*T)) *T { change(&v); return &v }

func TestAPlaceIsOneOfThoseThereAre(t *testing.T) {
	t.Parallel()
	const word = "dGhpcnR5LXR3byBieXRlcyB0aGF0IG5vYm9keSBoYXM="
	for what, at := range map[string]At{
		"deSEC": atToken(tokenID), "Route 53": {Route53: &someRoute53}, "Azure": {Azure: &someAzure}, "a server of one's own": {Own: &someOwn},
	} {
		if p, err := openPlace(Place{At: at}, placeKey{word}); err != nil || p == nil || !at.valid() {
			t.Errorf("%s: %v", what, err)
		}
		if p, err := openPlace(Place{At: at}, placeKey{"a b"}); err == nil || p != nil {
			t.Errorf("%s with a key that cannot be one: %v", what, err)
		}
		// Written down and read again it is the same.
		b, err := json.Marshal(Place{ID: newID(), Added: time.Unix(1, 0).UTC(), At: at, Grants: []Grant{{Zone: "example.com"}}})
		if err != nil {
			t.Fatal(err)
		}
		var again Place
		if err := strict(b, &again); err != nil || !again.valid() || !reflect.DeepEqual(again.At, at) {
			t.Errorf("%s was written as %s: %v", what, b, err)
		}
	}
	for what, at := range map[string]At{
		"none":                 {},
		"two":                  {DeSEC: &DeSEC{TokenID: tokenID}, Own: &someOwn},
		"all":                  {&DeSEC{TokenID: tokenID}, &someRoute53, &someAzure, &someOwn},
		"deSEC, not named":     atToken("no"),
		"Route 53, not named":  {Route53: changed(someRoute53, func(z *route53.Zone) { z.ID = "" })},
		"Azure, not named":     {Azure: changed(someAzure, func(z *azuredns.Zone) { z.ID = "" })},
		"this machine":         {Own: changed(someOwn, func(z *dnsupdate.Zone) { z.Server = "127.0.0.1" })},
		"two, and one is none": {Route53: &someRoute53, DeSEC: &DeSEC{}},
	} {
		if p, err := openPlace(Place{At: at}, placeKey{word}); !errors.Is(err, dnsplace.ErrInput) || p != nil || at.valid() {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// What was written with the old key is taken out with the new one, so it has to be for
// the same zone.
func TestANewKeyIsForTheSamePlace(t *testing.T) {
	t.Parallel()
	for what, c := range map[string]struct {
		a, b At
		want bool
	}{
		"another token of deSEC's":  {atToken(tokenID), atToken("00000000-0000-0000-0000-000000000000"), true},
		"another key of the zone":   {At{Route53: &someRoute53}, At{Route53: changed(someRoute53, func(z *route53.Zone) { z.AccessKey = "AKIDEXAMPLEOFNOBODY2" })}, true},
		"another zone at Amazon":    {At{Route53: &someRoute53}, At{Route53: changed(someRoute53, func(z *route53.Zone) { z.ID = "Z2" })}, false},
		"another application":       {At{Azure: &someAzure}, At{Azure: changed(someAzure, func(z *azuredns.Zone) { z.App = z.Tenant })}, true},
		"the zone in other letters": {At{Azure: &someAzure}, At{Azure: changed(someAzure, func(z *azuredns.Zone) { z.ID = strings.ToUpper(z.ID) })}, true},
		"another zone at Azure":     {At{Azure: &someAzure}, At{Azure: changed(someAzure, func(z *azuredns.Zone) { z.ID += ".org" })}, false},
		"a server that moved":       {At{Own: &someOwn}, At{Own: changed(someOwn, func(z *dnsupdate.Zone) { z.Server, z.Key = "ns2.example.com", "new" })}, true},
		"another zone of one's own": {At{Own: &someOwn}, At{Own: changed(someOwn, func(z *dnsupdate.Zone) { z.Name = "example.org" })}, false},
		"from deSEC to Amazon":      {atToken(tokenID), At{Route53: &someRoute53}, false},
		"from Amazon to deSEC":      {At{Route53: &someRoute53}, atToken(tokenID), false},
		"from Azure to one's own":   {At{Azure: &someAzure}, At{Own: &someOwn}, false},
		"from one's own to Azure":   {At{Own: &someOwn}, At{Azure: &someAzure}, false},
		"from deSEC to one's own":   {atToken(tokenID), At{Own: &someOwn}, false},
		"from one's own to Amazon":  {At{Own: &someOwn}, At{Route53: &someRoute53}, false},
		"from Amazon to one's own":  {At{Route53: &someRoute53}, At{Own: &someOwn}, false},
		"from Azure to deSEC's":     {At{Azure: &someAzure}, atToken(tokenID), false},
		"from nothing to something": {At{}, atToken(tokenID), false},
	} {
		if got := c.a.serves(c.b); got != c.want {
			t.Errorf("%s: %v", what, got)
		}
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
	all := []Reason{NoAccount, NewTerms, NameRefused, Forbidden, Elsewhere, Circle, KeyRefused, KeyTooWide, ClockWrong, ClockBehind, Unchangeable, ListFull, NotTaken,
		CADown, CALimit, OwnLimit, DNSDown, Unanswered, NotShown, NotFound, OrderOver, Unknown}
	for i, r := range all {
		if !seen[r] || r.NeedsPerson() != (i < 13) {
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
