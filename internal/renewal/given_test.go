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
			for _, host := range []string{"route53", "azure", "bind", "knot"} {
				if !strings.Contains(n.Lines[host], n.Records[0]) || len(n.Lines) != 4 {
					t.Errorf("%s, %s: %q", n.Zone, host, n.Lines[host])
				}
			}
		}
		return out
	}
	needs := Needs(paths, nil)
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
	needs = Needs(paths, places)
	if lines := needs[0].Lines["route53"]; needs[0].Place != "amazon" || !needs[0].Widen || !strings.Contains(lines, access) || strings.Contains(lines, "create-access-key") || needs[1].Place != "" {
		t.Errorf("%q\n%s", shape(needs), lines)
	}
	atAzure := []Place{{ID: "azure", At: At{Azure: &azuredns.Zone{App: app}}, Grants: []Grant{{Zone: "example.org"}}}}
	needs = Needs(paths, atAzure)
	if lines := needs[0].Lines["azure"]; needs[0].Place != "azure" || !strings.Contains(lines, app) || strings.Contains(lines, "create-for-rbac") {
		t.Errorf("%q\n%s", shape(needs), lines)
	}

	// One that is refused, as after its year at Azure, or that may do too much, is made
	// anew, and takes the place of the old one.
	for _, reason := range []Reason{KeyRefused, KeyTooWide} {
		paths[0].Reason = reason
		needs = Needs(paths, places)
		if lines := needs[0].Lines["route53"]; needs[0].Place != "amazon" || needs[0].Widen || strings.Contains(lines, access) || !strings.Contains(lines, "create-access-key") {
			t.Errorf("%s: %q\n%s", reason, shape(needs), lines)
		}
		needs = Needs(paths, atAzure)
		if lines := needs[0].Lines["azure"]; needs[0].Place != "azure" || needs[0].Widen || strings.Contains(lines, app) || !strings.Contains(lines, "create-for-rbac") {
			t.Errorf("%s: %q\n%s", reason, shape(needs), lines)
		}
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
	for err, part := range map[error]string{
		errors.New("something of theirs"):                                        "Rootwell could not do that",
		desec.ErrToken:                                                           "The key was refused",
		&letsencrypt.Failure{Reason: letsencrypt.ErrTerms}:                       "The terms changed",
		fmt.Errorf("%w: their words", dnsplace.ErrAnswer):                        "something Rootwell cannot use",
		errors.Join(dnsplace.ErrDown, errors.New("dial tcp 192.0.2.1: refused")): "did not answer",
	} {
		if text := Say(err); !strings.Contains(text, part) || strings.Contains(text, "their") || strings.Contains(text, "192.0.2.1") {
			t.Errorf("%v: %q", err, text)
		}
	}
}
