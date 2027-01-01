package renewal

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/azuredns"
	"github.com/denyfirst/rootwell/internal/desec"
	"github.com/denyfirst/rootwell/internal/dnsplace"
	"github.com/denyfirst/rootwell/internal/dnsupdate"
	"github.com/denyfirst/rootwell/internal/letsencrypt"
	"github.com/denyfirst/rootwell/internal/route53"
	"github.com/denyfirst/rootwell/internal/vault"
)

func TestAKeyIsReadAsAPersonGivesIt(t *testing.T) {
	const (
		zoneID = "/subscriptions/11111111-2222-4333-8444-555555555555/resourceGroups/web/providers/Microsoft.Network/dnszones/example.org"
		id     = "99999999-2222-4333-8444-555555555555"
		word   = "dGhpcnR5LXR3byBieXRlcyB0aGF0IG5vYm9keSBoYXM="
	)
	for what, c := range map[string]struct {
		given  Given
		at     At
		secret string
		err    error
	}{
		"Amazon's line": {Given{Line: "\r\n  route53 Z0123 AKIAIOSFODNN7EXAMPLE  wJal/K7+b \n"}, At{Route53: &route53.Zone{ID: "Z0123", AccessKey: "AKIAIOSFODNN7EXAMPLE"}}, "wJal/K7+b", nil},
		"Azure's line": {Given{Line: "azure " + zoneID + " " + id + " " + tokenID + " p8Q~aB.cD-e"},
			At{Azure: &azuredns.Zone{ID: zoneID, Tenant: id, App: tokenID}}, "p8Q~aB.cD-e", nil},
		"half a line":        {Given{Line: "route53 Z0123 AKIAIOSFODNN7EXAMPLE"}, At{}, "", ErrLine},
		"more than the line": {Given{Line: "Paste this line into Rootwell: route53 Z0123 AKIAIOSFODNN7EXAMPLE wJal"}, At{}, "", ErrLine},
		"another line":       {Given{Line: "azure a b c"}, At{}, "", ErrLine},
		"something after it": {Given{Line: "route53 Z0123 AKIAIOSFODNN7EXAMPLE wJal $"}, At{}, "", ErrLine},
		"and after Azure's":  {Given{Line: "azure " + zoneID + " " + id + " " + tokenID + " p8Q~aB.cD-e $"}, At{}, "", ErrLine},
		"a page of deSEC":    {Given{Token: " https://desec.io/tokens/" + strings.ToUpper(tokenID) + "/policies ", Secret: " " + token + "\n"}, atToken(tokenID), token, nil},
		"an ID of deSEC":     {Given{Token: tokenID, Secret: token}, atToken(tokenID), token, nil},
		"the list of tokens": {Given{Token: "https://desec.io/tokens", Secret: token}, At{}, "", ErrToken},
		"the secret, twice":  {Given{Token: token, Secret: token}, At{}, "", ErrToken},
		"nothing":            {Given{}, At{}, "", ErrToken},
		"a server of one's own": {Given{Server: " NS1.Example.org. ", Zone: "Example.org.", Secret: word + " "},
			At{Own: &dnsupdate.Zone{Server: "ns1.example.org", Name: "example.org", Key: "rootwell", Algorithm: "hmac-sha256"}}, word, nil},
		"and by its address": {Given{Server: "2001:db8::53", Zone: "example.org", Key: "Proofs.", Algorithm: "hmac-sha512", Secret: word},
			At{Own: &dnsupdate.Zone{Server: "2001:db8::53", Name: "example.org", Key: "proofs", Algorithm: "hmac-sha512"}}, word, nil},
	} {
		at, secret, err := c.given.read()
		if !reflect.DeepEqual(at, c.at) || secret != c.secret || !errors.Is(err, c.err) || (err == nil) != (c.err == nil) {
			t.Errorf("%s: %+v %q %v", what, at, secret, err)
		}
	}
}

func TestAGivenKeyIsKeptAndABadOneIsNot(t *testing.T) {
	w := newWorld(t)
	e := w.engine()
	ctx := context.Background()
	if _, err := e.Give(ctx, "", Given{Line: "no"}); !errors.Is(err, ErrLine) || len(w.state(e).Places) != 0 {
		t.Errorf("a line that is none: %v", err)
	}
	p, err := e.Give(ctx, "", Given{Token: "https://desec.io/tokens/" + tokenID + "/policies", Secret: token})
	if err != nil || len(p.Grants) != 1 || len(w.state(e).Places) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
	if again, err := e.Give(ctx, p.ID, Given{Token: tokenID, Secret: token}); err != nil || again.ID != p.ID || len(w.state(e).Places) != 1 {
		t.Errorf("a new key for it: %+v %v", again, err)
	}
	if ForProofs(w.state(e).Places) != proofsZone {
		t.Error("the domain for proofs is not found")
	}
}

func TestWhatIsNeededIsGatheredByZone(t *testing.T) {
	const access, app = "AKIAIOSFODNN7EXAMPLE", "99999999-2222-4333-8444-555555555555"
	paths := []Path{
		{Record: "_acme-challenge.example.org", Zone: "example.org", Host: HostRoute53},
		{Record: "_acme-challenge.shop.example.org", Zone: "example.org", Host: HostRoute53},
		{Record: "_acme-challenge.done.example.org", Zone: "example.org", Place: "x"},
		{Record: "_acme-challenge.example.com", Leads: "example.com.proofs.example.net", Zone: "proofs.example.net", Host: HostDeSEC},
		{Record: "_acme-challenge.other.example.com", Leads: "example.com.proofs.example.net", Zone: "proofs.example.net", Host: HostDeSEC},
		{Record: "_acme-challenge.nobody.example"},
	}
	shape := func(all []Need) (out []string) {
		for _, n := range all {
			out = append(out, fmt.Sprintf("%s at %q %q place=%q", n.Zone, n.Host, n.Records, n.Place))
			// Outside deSEC no key is made for a name that is none for proofs.
			for _, host := range []string{"route53", "azure", "bind", "knot"} {
				if proofs := n.Zone != proofsZone; strings.Contains(n.Lines[host], n.Records[0]) != proofs || (len(n.Lines) == 4) != proofs {
					t.Errorf("%s, %s: %q", n.Zone, host, n.Lines[host])
				}
			}
		}
		return out
	}
	needs := Needs(paths, nil, nil)
	want := []string{`example.org at "route53" ["_acme-challenge.example.org" "_acme-challenge.shop.example.org"] place=""`,
		`proofs.example.net at "desec" ["example.com.proofs.example.net"] place=""`}
	if got := shape(needs); !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	if lines := needs[0].Lines; !strings.Contains(lines["route53"], "create-access-key") || !strings.Contains(lines["azure"], "create-for-rbac") {
		t.Error("no key is made where there is none")
	}

	// A key that is there for the zone is widened; one for another zone is not.
	places := []Place{
		{ID: "elsewhere", At: At{Route53: &route53.Zone{ID: "Z2", AccessKey: "AKIAOFANOTHERZONE000"}}, Grants: []Grant{{Zone: "example.net"}}},
		{ID: "amazon", At: At{Route53: &route53.Zone{ID: "Z1", AccessKey: access}}, Grants: []Grant{{Zone: "example.org"}}},
	}
	needs = Needs(paths, places, nil)
	if lines := needs[0].Lines["route53"]; needs[0].Place != "amazon" || !needs[0].Widen || !strings.Contains(lines, access) || strings.Contains(lines, "create-access-key") || needs[1].Place != "" {
		t.Errorf("%q\n%s", shape(needs), lines)
	}
	if lines := needs[0].Lines["bind"]; !strings.HasPrefix(lines, "update-policy") {
		t.Errorf("who goes to a server of their own begins there with\n%s", lines)
	}
	atAzure := []Place{{ID: "azure", At: At{Azure: &azuredns.Zone{App: app}}, Grants: []Grant{{Zone: "example.org"}}}}
	needs = Needs(paths, atAzure, nil)
	if lines := needs[0].Lines["azure"]; needs[0].Place != "azure" || !strings.Contains(lines, app) || strings.Contains(lines, "create-for-rbac") {
		t.Errorf("%q\n%s", shape(needs), lines)
	}

	// At a server of one's own the settings of the key that is there stay, and only what is
	// missing is added to them by hand.
	atOwn := []Place{{ID: "own", At: At{Own: &someOwn}, Grants: []Grant{{Zone: "example.org"}}}}
	needs = Needs(paths, atOwn, nil)
	if lines := needs[0].Lines["bind"]; needs[0].Place != "own" || needs[0].Whole || !needs[0].Widen || strings.Contains(lines, "update-policy") || strings.Count(lines, "grant") != 2 {
		t.Errorf("%q\n%s", shape(needs), lines)
	}

	// One that is refused, as after its year at Azure, or that may do too much, is made
	// anew, and takes the place of the old one.
	for _, reason := range []Reason{KeyRefused, KeyTooWide, Inside} {
		paths[0].Reason = reason
		needs = Needs(paths, places, nil)
		if lines := needs[0].Lines["route53"]; needs[0].Place != "amazon" || needs[0].Widen || strings.Contains(lines, access) || !strings.Contains(lines, "create-access-key") {
			t.Errorf("%s: %q\n%s", reason, shape(needs), lines)
		}
		// The new one has to be good for all that the old one was needed for.
		needs = Needs(paths, atOwn, func(p Place) []Need {
			if p.ID != "own" {
				t.Errorf("asked for %s", p.ID)
			}
			return []Need{{Zone: "example.org", Records: []string{"_acme-challenge.example.org", "_acme-challenge.more.example.org"}, Place: p.ID}}
		})
		if lines := needs[0].Lines["bind"]; len(needs) != 2 || needs[0].Widen || !strings.HasPrefix(lines, "update-policy") || strings.Count(lines, "grant") != 3 || !strings.Contains(lines, "_acme-challenge.more.example.org") {
			t.Errorf("%s: %q\n%s", reason, shape(needs), lines)
		}
		needs = Needs(paths, atAzure, nil)
		if lines := needs[0].Lines["azure"]; needs[0].Place != "azure" || needs[0].Widen || strings.Contains(lines, app) || !strings.Contains(lines, "create-for-rbac") {
			t.Errorf("%s: %q\n%s", reason, shape(needs), lines)
		}
	}

	// What only the CNAME stands in the way of needs no key.
	if got := shape(Needs([]Path{{Record: "_acme-challenge.example.org", Leads: "www.example.org", Astray: true, able: true, Zone: "example.org"}}, places, nil)); got != nil {
		t.Errorf("needed is %q", got)
	}
	if got := shape(Needs([]Path{{Record: "_acme-challenge.example.net", Leads: "www.example.org", Astray: true, Zone: "example.net"}}, nil, nil)); !slices.Equal(got, []string{`example.net at "" ["_acme-challenge.example.net"] place=""`}) {
		t.Errorf("needed is %q", got)
	}

	if got := ForProofs(append(places, Place{At: atToken(tokenID), Grants: []Grant{{Zone: "example.com", Record: "_acme-challenge.example.com"}}})); got != "" {
		t.Errorf("%q is taken for a domain for proofs", got)
	}
}

func TestARenewalAtWorkIsKnown(t *testing.T) {
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	for what, c := range map[string]struct {
		r    Renewal
		want bool
	}{
		"waits for its time":           {Renewal{Certificate: "x", At: now.Add(day)}, false},
		"no time yet":                  {Renewal{Certificate: "x"}, false},
		"its time has come":            {Renewal{Certificate: "x", At: now}, true},
		"first certificate":            {Renewal{}, true},
		"its names are to be proven":   {Renewal{Certificate: "x", Prove: true}, true},
		"asked for by a person":        {Renewal{Certificate: "x", Soon: true, At: now.Add(day)}, true},
		"an order runs":                {Renewal{Certificate: "x", Order: &Order{}}, true},
		"an order waits after a fault": {Renewal{Certificate: "x", Order: &Order{}, Next: now.Add(time.Hour)}, false},
		"the next try is later":        {Renewal{Prove: true, Next: now.Add(time.Hour)}, false},
	} {
		if got := c.r.Works(now); got != c.want {
			t.Errorf("%s: %v", what, got)
		}
	}
}

// Beside a server that still runs, a restored one asks for nothing until it is told to.
func TestARestoreWaitsWhenThereIsSomethingToRenew(t *testing.T) {
	w := newWorld(t)
	e := w.engine()
	if held, err := AfterRestore(w.v); held || err != nil || w.state(e).Held {
		t.Errorf("with nothing to renew: %v %v", held, err)
	}
	w.ready(e)
	w.lead("shop.example.org")
	if held, err := AfterRestore(w.v); held || err != nil || w.state(e).Held {
		t.Errorf("with an account and a key alone: %v %v", held, err)
	}
	if _, err := e.Get([]string{"shop.example.org"}); err != nil {
		t.Fatal(err)
	}
	if held, err := AfterRestore(w.v); !held || err != nil || !w.state(e).Held {
		t.Fatalf("with a renewal: %v %v", held, err)
	}
	for range 5 {
		if pause, err := e.once(context.Background()); pause != idle || err != nil {
			t.Fatalf("it did something: %v %v", pause, err)
		}
	}
	if w.count("place") != 0 {
		t.Error("an order was placed")
	}
	if err := e.GoOn(); err != nil {
		t.Fatal(err)
	}
	w.run(e, func() bool { return w.only(e).Certificate != "" })

	// Files on the server are no less than a renewal, nor is a proof that is still to be
	// taken out of the DNS, or a certificate that is to be revoked.
	for _, kind := range []string{"delivery", kindProof, kindRevoke} {
		other := newWorld(t)
		if err := other.v.Update(func(t *vault.Tx) error { return t.Put(kind, other.v.Index(kind, "shop"), []byte("{}")) }); err != nil {
			t.Fatal(err)
		}
		if held, err := AfterRestore(other.v); !held || err != nil {
			t.Errorf("with a %s: %v %v", kind, held, err)
		}
		_ = other.v.Close()
		if _, err := AfterRestore(other.v); !errors.Is(err, ErrUnavailable) {
			t.Errorf("a vault that takes nothing: %v", err)
		}
	}
}

// A person reads Rootwell's own words, and never none.
func TestWhatIsSaidWhenItWasNotDone(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range says {
		text := Say(fmt.Errorf("wrapped: %w", s.err))
		if text != s.text || seen[text] || !strings.HasSuffix(text, ".") || strings.Contains(text, "wrapped") {
			t.Errorf("%v: %q", s.err, text)
		}
		seen[text] = true
	}
	for err, terms := range map[error]bool{ErrNoAccount: true, fails(letsencrypt.ErrAccount): true, fmt.Errorf("x: %w", ErrNoAccount): true, letsencrypt.ErrDown: false, nil: false} {
		if NeedsTerms(err) != terms {
			t.Errorf("%v is mended by agreeing to the terms: %v", err, !terms)
		}
	}
	for err, part := range map[error]string{
		errors.New("something of theirs"):                                        "Rootwell could not do that",
		desec.ErrToken:                                                           "The key was refused",
		&letsencrypt.Failure{Reason: letsencrypt.ErrTerms}:                       "The terms changed",
		fmt.Errorf("%w: their words", dnsplace.ErrAnswer):                        "something Rootwell cannot use",
		errors.Join(dnsplace.ErrDown, errors.New("dial tcp 192.0.2.1: refused")): "did not answer",
		&Less{Records: []string{"_acme-challenge.a.example", "_acme-challenge.b.example", "_acme-challenge.c.example", "_acme-challenge.d.example"}}: "at _acme-challenge.a.example, _acme-challenge.b.example, _acme-challenge.c.example and 1 more yet",
	} {
		if text := Say(err); !strings.Contains(text, part) || strings.Contains(text, "their") || strings.Contains(text, "192.0.2.1") {
			t.Errorf("%v: %q", err, text)
		}
	}
}

// own is a key at a DNS server of one's own, for zone.
func own(zone string) At {
	return At{Own: changed(someOwn, func(z *dnsupdate.Zone) { z.Name = zone })}
}

// A new key takes the place of an old one only when it is good for all the renewals the
// old one was needed for: whoever reads that it is kept deletes the old one.
func TestANewKeyIsGoodForAllTheOldOneWas(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e, ctx := w.engine(), context.Background()
	if err := e.Agree(ctx, agreement); err != nil {
		t.Fatal(err)
	}
	all := []string{"_acme-challenge.example.com", "_acme-challenge.shop.example.com", "_acme-challenge.led.example.com"}
	old := &dnsKey{zone: "example.com", may: all}
	w.keys = map[string]*dnsKey{"old": old}
	p, err := e.SetPlace(ctx, "", own("example.com"), "old")
	if err != nil {
		t.Fatal(err)
	}
	needs := func(id string) []string {
		t.Helper()
		found, err := e.Anew(ctx, id)
		if err != nil || found.Paths != nil {
			t.Fatal(found, err)
		}
		var out []string
		for _, n := range found.Needs {
			if n.Place != id || n.Widen {
				t.Errorf("%+v", n)
			}
			out = append(out, fmt.Sprintf("%s %q whole=%v lines=%d", n.Zone, n.Records, n.Whole, len(n.Lines)))
		}
		return out
	}
	want := func(got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("needed is %q, not %q", got, want)
		}
	}
	// Before anything renews, it is the domain's own name.
	want(needs(p.ID), `example.com ["_acme-challenge.example.com"] whole=false lines=4`)

	// What is led to a name that is none for proofs is never written there.
	w.cname["_acme-challenge.odd.example.com"] = "odd.example.com"
	// More names than one certificate has. One is led there from another domain, one is led
	// away, and one is another domain's.
	w.cname["_acme-challenge.example.net"] = "_acme-challenge.led.example.com"
	w.cname["_acme-challenge.away.example.com"] = "away.example.com." + proofsZone
	w.wild = map[string]string{"example.com": "host.example.net"}
	for _, names := range [][]string{{"example.com", "*.example.com"}, {"shop.example.com", "www.example.org"}, {"example.net"}, {"away.example.com"}, {"odd.example.com"}} {
		if _, err := e.Get(names); err != nil {
			t.Fatal(err)
		}
	}
	want(needs(p.ID), `example.com ["_acme-challenge.example.com" "_acme-challenge.led.example.com" "_acme-challenge.shop.example.com"] whole=false lines=4`)
	// Without a DNS that answers, each counts as one that leads nowhere.
	w.silent = true
	silent := `example.com ["_acme-challenge.away.example.com" "_acme-challenge.example.com" "_acme-challenge.odd.example.com" "_acme-challenge.shop.example.com"] whole=false lines=4`
	want(needs(p.ID), silent)
	w.silent = false
	e.resolver = func() (resolver, error) { return nil, errors.New("no resolver") }
	want(needs(p.ID), silent)
	e.resolver = func() (resolver, error) { return w.dns(), nil }

	secret := func() (k placeKey) {
		t.Helper()
		if err := w.v.View(func(t *vault.Tx) error { _, err := get(t, kindPlaceKey, p.ID, &k); return err }); err != nil {
			t.Fatal(err)
		}
		return k
	}
	for what, c := range map[string]struct {
		key  dnsKey
		want []string
		err  error
	}{
		"one that may write nothing":   {dnsKey{zone: "example.com"}, []string{"_acme-challenge.example.com", "_acme-challenge.led.example.com", "_acme-challenge.shop.example.com"}, nil},
		"one that lacks a name":        {dnsKey{zone: "example.com", may: all[:2]}, []string{"_acme-challenge.led.example.com"}, nil},
		"one that cannot be asked now": {dnsKey{zone: "example.com", may: all, err: dnsplace.ErrDown}, nil, dnsplace.ErrDown},
		"one that stops answering":     {dnsKey{zone: "example.com", may: all, down: all[2]}, nil, dnsplace.ErrDown},
	} {
		w.keys["new"] = &c.key
		_, err := e.SetPlace(ctx, p.ID, own("example.com"), "new")
		var less *Less
		if errors.As(err, &less) != (c.want != nil) || less != nil && !slices.Equal(less.Records, c.want) || c.err != nil && !errors.Is(err, c.err) {
			t.Errorf("%s: %v %+v", what, err, less)
		}
		if secret().Secret != "old" {
			t.Errorf("%s took the place of the one that works", what)
		}
	}
	w.keys["new"] = &dnsKey{zone: "example.com", may: all}
	if _, err := e.SetPlace(ctx, p.ID, own("example.com"), "new"); err != nil || secret().Secret != "new" {
		t.Errorf("one that may write all: %v", err)
	}
	// One that is there already is not held to what others need.
	w.keys["first"] = &dnsKey{zone: "example.org"}
	if _, err := e.SetPlace(ctx, "", own("example.org"), "first"); err != nil {
		t.Errorf("the first key for a domain: %v", err)
	}
	if _, err := e.Anew(ctx, newID()); !errors.Is(err, ErrNotFound) {
		t.Errorf("a new key for none: %v", err)
	}
}

func TestANewTokenIsGoodForAllTheOldOneWas(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e, ctx := w.engine(), context.Background()
	w.ready(e)
	id := w.state(e).Places[0].ID
	found, err := e.Anew(ctx, id)
	if err != nil || len(found.Needs) != 1 || !found.Needs[0].Whole || found.Needs[0].Zone != proofsZone || found.Needs[0].Records != nil || len(found.Needs[0].Lines) != 0 || found.Proofs != proofsZone {
		t.Errorf("for a domain of proofs: %+v %v", found, err)
	}
	w.lead("shop.example.com")
	if _, err := e.Get([]string{"shop.example.com"}); err != nil {
		t.Fatal(err)
	}
	// One that may do too much is not kept, whatever else it may.
	w.wide = desec.ErrWide
	if _, err := e.SetPlace(ctx, id, atToken(tokenID), token); !errors.Is(err, desec.ErrWide) {
		t.Errorf("a token that may do too much: %v", err)
	}
	if found, err := e.Look(ctx, []string{"shop.example.com"}); err != nil || len(found.Needs) != 0 {
		t.Errorf("nobody knows where its zone is: %+v %v", found, err)
	}
	w.zones = map[string][]string{proofsZone: {"ns1.desec.io"}}
	if found, err := e.Look(ctx, []string{"shop.example.com"}); err != nil || len(found.Needs) != 1 || !found.Needs[0].Whole || found.Needs[0].Place != id {
		t.Errorf("for the whole domain of proofs: %+v %v", found, err)
	}
	w.wide, w.zones = nil, nil
	// A token says itself what it may write, so none is asked for it.
	a, b := Grant{Zone: proofsZone, Record: "shop.example.com." + proofsZone}, Grant{Zone: "example.org", Record: "_acme-challenge.example.org"}
	w.granted = []Grant{b}
	var less *Less
	if _, err := e.SetPlace(ctx, id, atToken(tokenID), token); !errors.As(err, &less) || !slices.Equal(less.Records, []string{a.Record}) {
		t.Errorf("a token that lacks a name: %v", err)
	}
	w.granted = []Grant{a, b}
	if _, err := e.SetPlace(ctx, id, atToken(tokenID), token); err != nil {
		t.Errorf("a token for each of them: %v", err)
	}
	// Then a new one needs the same.
	if found, err = e.Anew(ctx, id); err != nil || len(found.Needs) != 2 || found.Needs[0].Whole || !slices.Equal(found.Needs[0].Records, []string{a.Record}) ||
		found.Needs[1].Zone != "example.org" || !slices.Equal(found.Needs[1].Records, []string{b.Record}) || found.Proofs != "" {
		t.Errorf("for two records: %+v %v", found, err)
	}
	// It is one token for both domains, also when a look at one of them finds it refused.
	w.zones = map[string][]string{"example.org": {"ns1.desec.io"}, proofsZone: {"ns1.desec.io"}}
	w.wide = desec.ErrToken
	found, err = e.Look(ctx, []string{"example.org"})
	if err != nil || len(found.Needs) != 2 || found.Needs[0].Whole || found.Needs[0].Zone != "example.org" || found.Needs[1].Zone != proofsZone || found.Needs[1].Place != id || !slices.Equal(found.Needs[1].Records, []string{a.Record}) || found.Needs[1].Lines == nil {
		t.Errorf("for a token that is refused: %+v %v", found, err)
	}
	if found, err = e.Look(ctx, []string{"example.org", "shop.example.com"}); err != nil || len(found.Needs) != 2 || found.Needs[0].Place != id || found.Needs[1].Place != id {
		t.Errorf("for both of its domains: %+v %v", found, err)
	}
	w.wide = nil
	// A zone it may write in as a whole needs no record by its name.
	for _, granted := range [][]Grant{{a, {Zone: proofsZone}}, {{Zone: proofsZone}, a}} {
		w.granted = granted
		if _, err := e.SetPlace(ctx, id, atToken(tokenID), token); err != nil {
			t.Fatal(err)
		}
		if found, err = e.Anew(ctx, id); err != nil || len(found.Needs) != 1 || !found.Needs[0].Whole || found.Needs[0].Records != nil {
			t.Errorf("for a record and the whole: %+v %v", found, err)
		}
	}
	// Many more that another key is for: none of them is asked of this one.
	for i := range 40 {
		if _, err := e.Get([]string{fmt.Sprintf("s%d.example.net", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.SetPlace(ctx, id, atToken(tokenID), token); err != nil {
		t.Errorf("beside forty others: %v", err)
	}
}

// A zone whose own name is for proofs, where the record may be the zone itself.
func TestAKeyForAZoneOfProofsIsMadeAnew(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e, ctx := w.engine(), context.Background()
	const zone = "_acme-challenge.example.com"
	w.keys = map[string]*dnsKey{"old": {zone: zone, may: []string{zone}}}
	p, err := e.SetPlace(ctx, "", own(zone), "old")
	if err != nil {
		t.Fatal(err)
	}
	found, err := e.Anew(ctx, p.ID)
	if err != nil || len(found.Needs) != 1 || !slices.Equal(found.Needs[0].Records, []string{zone}) || !strings.Contains(found.Needs[0].Lines["bind"], "grant rootwell name "+zone+". TXT;") {
		t.Errorf("%+v %v", found, err)
	}
}

// What is missing is said with the lines for it, and what a person let the key write
// since is written down once it is seen.
func TestALookSaysWhatIsMissing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e, ctx := w.engine(), context.Background()
	w.ready(e)
	w.granted = []Grant{{Zone: "example.org", Record: "_acme-challenge.example.org"}}
	w.zones = map[string][]string{"example.org": {"ns1.desec.io"}, "example.com": {"ns1.host.example"}}
	if _, err := e.Get([]string{"example.org"}); err != nil {
		t.Fatal(err)
	}
	found, err := e.Look(ctx, []string{"example.org", "www.example.com"})
	if err != nil || len(found.Paths) != 2 || found.Paths[0].Place == "" || found.Paths[1].Place != "" || len(found.Needs) != 1 || found.Needs[0].Zone != "example.com" {
		t.Fatalf("%+v %v", found, err)
	}
	if got := w.state(e).Places[0].Grants; !slices.Equal(got, w.granted) {
		t.Errorf("it is known for %v", got)
	}
	// deSEC answers few questions a minute: what is known is not asked again.
	before := w.asked
	if _, err := e.Look(ctx, []string{"example.org", "www.example.com"}); err != nil || w.asked != before {
		t.Errorf("it was asked %d times more for what it may write, %v", w.asked-before, err)
	}
	if found.Proofs != "" { // it was for a whole domain once
		t.Errorf("the domain for proofs is %q", found.Proofs)
	}
	// A key that is refused needs a new one, for all it was needed for.
	w.wide = desec.ErrToken
	w.granted = append(w.granted, Grant{Zone: "example.org", Record: "_acme-challenge.shop.example.org"})
	if _, err := e.Get([]string{"shop.example.org"}); err != nil {
		t.Fatal(err)
	}
	found, err = e.Look(ctx, []string{"example.org"})
	if err != nil || len(found.Needs) != 1 || found.Needs[0].Widen || found.Needs[0].Place == "" || found.Paths[0].Reason != KeyRefused {
		t.Errorf("%+v %v", found, err)
	}
	if _, err := e.Look(ctx, []string{"10.0.0.1"}); !errors.Is(err, ErrNames) {
		t.Errorf("an address: %v", err)
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if _, err := e.Look(stopped, []string{"example.org"}); !errors.Is(err, context.Canceled) {
		t.Errorf("a look that was stopped: %v", err)
	}
}

// A wildcard CNAME, which many domains have, stands in the way of no proof, and a CNAME
// that somebody made does.
func TestAProofIsWrittenUnderAWildcard(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e, ctx := w.engine(), context.Background()
	if err := e.Agree(ctx, agreement); err != nil {
		t.Fatal(err)
	}
	const record = "_acme-challenge.shop.example.org"
	w.keys = map[string]*dnsKey{"key": {zone: "example.org", may: []string{record}}}
	w.zones = map[string][]string{"example.org": {"ns1.awsdns-01.com"}, "hosting.example": {"ns1.hosting.example"}}
	w.wild = map[string]string{"example.org": "app.hosting.example"}
	look := func() Path {
		t.Helper()
		found, err := e.Look(ctx, []string{"shop.example.org"})
		if err != nil || len(found.Paths) != 1 {
			t.Fatal(found, err)
		}
		if p := found.Paths[0]; len(found.Needs) != 0 && (!slices.Equal(found.Needs[0].Records, []string{record}) || found.Needs[0].Lines["route53"] == "") {
			t.Errorf("needed is %+v for %+v", found.Needs, p)
		}
		if p := found.Paths[0]; (len(found.Needs) == 0) != (p.Place != "" || p.able) {
			t.Errorf("needed is %+v for %+v", found.Needs, p)
		}
		return found.Paths[0]
	}
	if p := look(); p.Place != "" || p.Leads != "" || p.Astray || p.Zone != "example.org" || p.Host != HostRoute53 || p.Text() != "" {
		t.Errorf("without a key: %+v", p)
	}
	if _, err := e.SetPlace(ctx, "", own("example.org"), "key"); err != nil {
		t.Fatal(err)
	}
	if p := look(); p.Place == "" || p.Leads != "" {
		t.Errorf("with a key: %+v", p)
	}
	if _, err := e.Get([]string{"shop.example.org"}); err != nil {
		t.Fatal(err)
	}
	w.run(e, func() bool { return w.only(e).Certificate != "" })

	// Somebody made one, and it leads to a name that speaks for more than proofs.
	w.cname[record] = "www.example.org"
	if p := look(); p.Place != "" || p.Leads != "www.example.org" || !p.Astray || !p.able || p.Zone != "example.org" || !strings.Contains(p.Text(), "leads to www.example.org, where no proof is written") {
		t.Errorf("led astray: %+v %q", p, p.Text())
	}
	w.keys["key"].may = nil
	if p := look(); !p.Astray || p.able || p.Zone != "example.org" || p.Host != HostRoute53 {
		t.Errorf("led astray without a key: %+v", p)
	}
	// At deSEC a whole domain may be for proofs, but not the one the name itself is in.
	w.cname[record] = "shop.example.org." + proofsZone
	w.zones[proofsZone] = []string{"ns1.desec.io"}
	w.zones["example.org"] = []string{"ns1.desec.io"}
	found, err := e.Look(ctx, []string{"shop.example.org"})
	if err != nil || found.Paths[0].Astray || found.Paths[0].Zone != proofsZone || len(found.Needs) != 1 || found.Needs[0].Host != HostDeSEC {
		t.Errorf("led to a domain for proofs: %+v %v", found, err)
	}
	w.cname[record] = "www.example.org"
	if p := look(); !p.Astray || p.Host != HostDeSEC {
		t.Errorf("led to its own domain: %+v", p)
	}
}

// Other authorities give certificates for a wildcard and a name it speaks for, and Let's
// Encrypt refuses an order with both.
func TestANameAWildcardSpeaksForIsLeftOut(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e := w.engine()
	w.ready(e)
	w.lead("example.com", "www.example.net")
	w.nap = 6 * time.Hour
	had := w.save(20*day, nil, "", "*.example.com", "example.com", "www.example.com")
	if _, err := e.TurnOn(had); err != nil {
		t.Fatal(err)
	}
	w.run(e, func() bool { r := w.only(e); return r.Certificate != had })
	c, _ := w.saved(w.only(e).Certificate)
	if want := []string{"*.example.com", "example.com"}; !slices.Equal(c.DNSNames, want) || !slices.Equal(w.only(e).Names, want) {
		t.Errorf("the new one is for %q", c.DNSNames)
	}
	if old, _ := w.saved(had); old.ReplacedBy != c.Fingerprint {
		t.Errorf("it did not take the old one's place: %q", old.ReplacedBy)
	}
	if got, ok := normal([]string{"www.Example.com.", "*.example.com"}); !ok || !slices.Equal(got, []string{"*.example.com"}) {
		t.Errorf("as typed: %q %v", got, ok)
	}
}

func TestAServerOnThisMachineIsNamedAsSuch(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	e := w.engine()
	for server, want := range map[string]error{"127.0.0.1": dnsplace.ErrAddress, "169.254.169.254": dnsplace.ErrAddress, "10.0.0.53": desec.ErrToken} {
		if _, err := e.Give(context.Background(), "", Given{Server: server, Zone: "example.org", Secret: "x"}); !errors.Is(err, want) {
			t.Errorf("%s: %v", server, err)
		}
	}
}
