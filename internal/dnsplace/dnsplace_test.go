package dnsplace

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/rootwell/internal/dnsname"
)

const (
	zone   = "example.com"
	record = "_acme-challenge.shop.example.com"
	proof1 = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
	proof2 = "aaaXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
)

// one is a place with one zone, and a key that may do what may says.
type one struct {
	zone    string
	may     func(name, kind string) (bool, error)
	nameErr error
	changed []string
	log     []string // what was asked
}

func (o *one) Name(context.Context) (string, error) {
	o.log = append(o.log, "name")
	return o.zone, o.nameErr
}

func (o *one) May(_ context.Context, name, kind string) (bool, error) {
	o.log = append(o.log, kind+" "+name)
	return o.may(name, kind)
}

func (o *one) Change(_ context.Context, sets []Set, add bool) error {
	for _, s := range sets {
		o.changed = append(o.changed, fmt.Sprintf("%v %s %q", add, s.Record, s.Values))
	}
	return nil
}

// only lets a key write TXT records at names.
func only(names ...string) func(string, string) (bool, error) {
	return func(name, kind string) (bool, error) { return kind == "TXT" && slices.Contains(names, name), nil }
}

func TestAKeyIsHeldToProofs(t *testing.T) {
	t.Parallel()
	ctx, failed := context.Background(), errors.New("no answer")
	proofs := []Proof{{Record: record, Value: proof1}}
	for what, c := range map[string]struct {
		may          func(name, kind string) (bool, error)
		grants, zone error
	}{
		"proofs at the record":            {only(record), nil, nil},
		"proofs at another record":        {only("_acme-challenge.www.example.com"), nil, ErrElsewhere},
		"every TXT record":                {func(_, kind string) (bool, error) { return kind == "TXT", nil }, ErrWide, ErrWide},
		"every address":                   {func(name, kind string) (bool, error) { return kind == "A" || name == record, nil }, ErrWide, ErrWide},
		"everything":                      {func(string, string) (bool, error) { return true, nil }, ErrWide, ErrWide},
		"every record at the record":      {func(name, _ string) (bool, error) { return name == record, nil }, nil, ErrWide},
		"nothing":                         {only(), nil, ErrElsewhere},
		"no answer about texts elsewhere": {func(_, kind string) (bool, error) { return false, errOf(kind == "TXT", failed) }, failed, failed},
		"no answer about addresses":       {func(_, kind string) (bool, error) { return false, errOf(kind == "A", failed) }, failed, failed},
		"no answer about texts there":     {func(name, kind string) (bool, error) { return false, errOf(name == record && kind == "TXT", failed) }, nil, failed},
		"no answer about the record":      {func(name, _ string) (bool, error) { return false, errOf(name == record, failed) }, nil, failed},
		"no answer about addresses there": {func(name, kind string) (bool, error) {
			return kind == "TXT" && name == record, errOf(name == record && kind == "A", failed)
		},
			nil, failed},
	} {
		s := &one{zone: zone, may: c.may}
		p := Hold(s)
		grants, err := p.Grants(ctx)
		if !errors.Is(err, c.grants) || err == nil && !slices.Equal(grants, []Grant{{Zone: zone}}) || err != nil && grants != nil {
			t.Errorf("a key for %s: %v %v, not %v", what, grants, err, c.grants)
		}
		if got, err := p.Zone(ctx, record); !errors.Is(err, c.zone) || (got == zone) != (err == nil) {
			t.Errorf("a key for %s at the record: %q %v, not %v", what, got, err, c.zone)
		}
		// One that may do too much writes nothing; what is there goes in any case.
		if err := p.Add(ctx, zone, proofs); !errors.Is(err, c.grants) || (len(s.changed) == 1) != (err == nil) {
			t.Errorf("a key for %s wrote %q: %v", what, s.changed, err)
		}
		s.changed = nil
		if err := Hold(s).Remove(ctx, zone, proofs); err != nil || !slices.Equal(s.changed, []string{fmt.Sprintf("false %s %q", record, []string{proof1})}) {
			t.Errorf("a key for %s took out %q: %v", what, s.changed, err)
		}
	}
}

func errOf(yes bool, err error) error {
	if yes {
		return err
	}
	return nil
}

// Asked is what matters, at names nobody has, and the same is not asked twice.
func TestWhatAKeyIsAskedFor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := &one{zone: zone, may: only(record, "_acme-challenge.www.example.com")}
	p := Hold(s)
	for _, r := range []string{record, "_acme-challenge.www.example.com"} {
		if _, err := p.Zone(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Add(ctx, zone, []Proof{{Record: record, Value: proof1}}); err != nil {
		t.Fatal(err)
	}
	if len(s.log) != 7 || s.log[0] != "name" || !strings.HasPrefix(s.log[1], "TXT rootwell-check-") || !strings.HasPrefix(s.log[2], "A rootwell-check-") ||
		!slices.Equal(s.log[3:], []string{"TXT " + record, "A " + record, "TXT _acme-challenge.www.example.com", "A _acme-challenge.www.example.com"}) {
		t.Errorf("asked was %q", s.log)
	}
	_, name, _ := strings.Cut(s.log[1], " ")
	if sub, ok := dnsname.Under(name, zone); !ok || strings.Contains(sub, ".") || dnsname.IsChallenge(name) {
		t.Errorf("asked was about %q", name)
	}
	if a, b := Nobodys(), Nobodys(); a == b || !dnsname.Record(a+"."+zone) {
		t.Errorf("%q and %q are not names of nobody's", a, b)
	}

	// What is not for this place is not asked at all.
	s.log = nil
	for _, other := range []string{"_acme-challenge.example.org", "www.example.com", "shop._acme-challenge.example.com", zone, "_acme-challenge.a b.example.com", "", "_acme-challenge.notexample.com"} {
		if got, err := p.Zone(ctx, other); !errors.Is(err, ErrElsewhere) || got != "" {
			t.Errorf("%q goes to %q: %v", other, got, err)
		}
	}
	if len(s.log) != 0 {
		t.Errorf("asked was %q", s.log)
	}

	// The top of a zone has its own name for proofs.
	top := &one{zone: zone, may: only("_acme-challenge.example.com")}
	if got, err := Hold(top).Zone(ctx, "_acme-challenge.example.com"); err != nil || got != zone {
		t.Errorf("the top of the zone: %q %v", got, err)
	}
}

// In a zone that is itself for proofs nothing else can stand, so a key for all of it
// is as narrow as one can be.
func TestAZoneForProofsTakesAnyKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const own = "_acme-challenge.proofs.example.com"
	s := &one{zone: own, may: func(string, string) (bool, error) { return true, nil }}
	p := Hold(s)
	if grants, err := p.Grants(ctx); err != nil || !slices.Equal(grants, []Grant{{Zone: own}}) {
		t.Errorf("%v %v", grants, err)
	}
	for _, r := range []string{"shop.example.org." + own, own} {
		if got, err := p.Zone(ctx, r); err != nil || got != own {
			t.Errorf("%s: %q %v", r, got, err)
		}
	}
	if err := p.Add(ctx, own, []Proof{{Record: "shop.example.org." + own, Value: proof1}}); err != nil || len(s.changed) != 1 {
		t.Errorf("%q %v", s.changed, err)
	}
	if !slices.Equal(s.log, []string{"name", "TXT shop.example.org." + own, "TXT " + own}) {
		t.Errorf("asked was %q", s.log)
	}
	none := &one{zone: own, may: only()}
	if _, err := Hold(none).Zone(ctx, own); !errors.Is(err, ErrElsewhere) {
		t.Errorf("a key without a right: %v", err)
	}
}

func TestOnlyProofsAreWritten(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := &one{zone: zone, may: only(record)}
	good := Proof{Record: record, Value: proof1}
	many := slices.Repeat([]Proof{good}, dnsname.MaxNames)
	for what, c := range map[string]struct {
		zone   string
		proofs []Proof
		want   error
	}{
		"nothing":               {zone, nil, ErrInput},
		"too many":              {zone, append(many, good), ErrInput},
		"another zone":          {"example.org", []Proof{{Record: "_acme-challenge.example.org", Value: proof1}}, ErrNoZone},
		"a zone above":          {"com", []Proof{good}, ErrNoZone},
		"another zone's record": {zone, []Proof{good, {Record: "_acme-challenge.example.org", Value: proof1}}, ErrInput},
		"a record of the site":  {zone, []Proof{{Record: "www.example.com", Value: proof1}}, ErrInput},
		"words":                 {zone, []Proof{{Record: record, Value: "v=spf1 -all"}}, ErrInput},
		"a quote":               {zone, []Proof{{Record: record, Value: proof1[:42] + `"`}}, ErrInput},
		"a wildcard":            {zone, []Proof{{Record: "*.example.com", Value: proof1}}, ErrInput},
	} {
		for name, do := range map[string]func(context.Context, string, []Proof) error{"written": Hold(s).Add, "taken out": Hold(s).Remove} {
			if err := do(ctx, c.zone, c.proofs); !errors.Is(err, c.want) || len(s.changed) != 0 {
				t.Errorf("%s was %s: %q %v", what, name, s.changed, err)
			}
		}
	}
	if err := Hold(s).Add(ctx, zone, many); err != nil {
		t.Errorf("as many as a certificate has names: %v", err)
	}
	s.changed = nil
	if err := Hold(s).Add(ctx, zone, []Proof{good, {Record: "_acme-challenge.www.example.com", Value: proof1}, {Record: record, Value: proof2}}); err != nil {
		t.Fatal(err)
	}
	if want := []string{fmt.Sprintf("true %s %q", record, []string{proof1, proof2}), fmt.Sprintf("true _acme-challenge.www.example.com %q", []string{proof1})}; !slices.Equal(s.changed, want) {
		t.Errorf("written was %q", s.changed)
	}
}

func TestAZoneThatIsNotOneIsRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	long := strings.Repeat("a.", 120) + "example.com"
	for what, c := range map[string]struct {
		s    *one
		want error
	}{
		"no answer":  {&one{nameErr: ErrDown}, ErrDown},
		"no name":    {&one{zone: ""}, ErrAnswer},
		"no zone":    {&one{zone: "exa mple.com"}, ErrAnswer},
		"no room":    {&one{zone: long}, ErrInput},
		"private it": {&one{nameErr: ErrPrivate}, ErrPrivate},
	} {
		c.s.may = only(record)
		p := Hold(c.s)
		for range 2 {
			if _, err := p.Grants(ctx); !errors.Is(err, c.want) {
				t.Errorf("%s: %v", what, err)
			}
			if err := p.Add(ctx, c.s.zone, []Proof{{Record: "_acme-challenge." + c.s.zone, Value: proof1}}); err == nil || len(c.s.changed) != 0 {
				t.Errorf("%s: written was %q, %v", what, c.s.changed, err)
			}
		}
		if len(c.s.log) != 1 {
			t.Errorf("%s: asked was %q", what, c.s.log)
		}
	}
}

func TestAGrantHoldsWhatItNames(t *testing.T) {
	t.Parallel()
	for what, c := range map[string]struct {
		grant  Grant
		record string
		want   bool
	}{
		"any in the zone":     {Grant{Zone: "example.com"}, "_acme-challenge.a.example.com", true},
		"the zone itself":     {Grant{Zone: "example.com"}, "example.com", true},
		"in another":          {Grant{Zone: "example.com"}, "_acme-challenge.example.net", false},
		"one that ends so":    {Grant{Zone: "example.com"}, "notexample.com", false},
		"the one named":       {Grant{Zone: "example.com", Record: record}, record, true},
		"another in its zone": {Grant{Zone: "example.com", Record: record}, "_acme-challenge.a.example.com", false},
	} {
		if c.grant.Holds(c.record) != c.want {
			t.Errorf("%s: %v", what, !c.want)
		}
	}
}
