package desec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/desec/desectest"
	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/dnsplace"
)

const (
	token   = "tokenOfTheStandInForDeSEC1"
	tokenID = "3f2b7c1e-9a4d-4e6b-8c2f-1d5e7a9b0c3d"
	proof1  = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
	proof2  = "aaaXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
)

func start(t *testing.T, policies []desectest.Policy, zones ...string) (*desectest.DeSEC, *Client) {
	t.Helper()
	d := desectest.Start(t, &desectest.DeSEC{Token: token, ID: tokenID, Zones: zones, Policies: policies})
	c, err := NewAt(d.Endpoint(), tokenID, token, d.Client())
	if err != nil {
		t.Fatal(err)
	}
	c.calls.Sleep = func(context.Context, time.Duration) error { return nil }
	return d, c
}

func says(status int, body string) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
		return true
	}
}

func ptr(s string) *string { return &s }

func TestDeSECTokenMayWriteProofsAndNothingElse(t *testing.T) {
	const zone, sub = "example.com", "_acme-challenge.shop"
	txt := ptr("TXT")
	write := func(domain, subname, kind *string) desectest.Policy {
		return desectest.Policy{Domain: domain, Subname: subname, Type: kind, PermWrite: true}
	}
	for what, c := range map[string]struct {
		policies []desectest.Policy
		want     error
		grants   []Grant
	}{
		"one record for proofs": {desectest.Record(zone, sub), nil, []Grant{{Zone: zone, Record: sub + "." + zone}}},
		"two such records": {append(desectest.Record(zone, sub), write(ptr("example.net"), ptr("_acme-challenge"), txt)), nil,
			[]Grant{{Zone: zone, Record: sub + "." + zone}, {Zone: "example.net", Record: "_acme-challenge.example.net"}}},
		"and some it may only read": {append(desectest.Record(zone, sub), desectest.Policy{Domain: ptr(zone)}), nil, []Grant{{Zone: zone, Record: sub + "." + zone}}},
		"a zone for proofs":         {desectest.Zone("proofs.dedyn.io"), nil, []Grant{{Zone: "proofs.dedyn.io"}}},
		"one name in a zone for proofs": {desectest.Record("proofs.dedyn.io", "shop.example.com"), nil,
			[]Grant{{Zone: "proofs.dedyn.io", Record: "shop.example.com.proofs.dedyn.io"}}},
		"the top of a zone for proofs": {desectest.Record("proofs.dedyn.io", ""), nil, []Grant{{Zone: "proofs.dedyn.io", Record: "proofs.dedyn.io"}}},

		"no limits, as deSEC's pages make it": {nil, ErrOpen, nil},
		"a default that writes":               {[]desectest.Policy{{PermWrite: true}}, ErrOpen, nil},
		"a default that writes, and a limit":  {append([]desectest.Policy{{PermWrite: true}}, desectest.Record(zone, sub)[1:]...), ErrOpen, nil},
		"no default":                          {desectest.Record(zone, sub)[1:], ErrOpen, nil},
		"every record of a zone":              {[]desectest.Policy{{}, write(ptr(zone), nil, nil)}, ErrWide, nil},
		"every type at the record":            {[]desectest.Policy{{}, write(ptr(zone), ptr(sub), nil)}, ErrWide, nil},
		"another type there":                  {[]desectest.Policy{{}, write(ptr(zone), ptr(sub), ptr("CNAME"))}, ErrWide, nil},
		"TXT in every zone":                   {[]desectest.Policy{{}, write(nil, nil, txt)}, ErrWide, nil},
		"the name in every zone":              {[]desectest.Policy{{}, write(nil, ptr(sub), txt)}, ErrWide, nil},
		"a wildcard's TXT":                    {desectest.Record("proofs.dedyn.io", "*"), ErrWide, nil},
		"a wildcard below the label":          {desectest.Record(zone, "_acme-challenge.*"), ErrWide, nil},
		"a zone that holds a website":         {desectest.Zone(zone), ErrUsed, nil},
		"another name beside a website":       {desectest.Record(zone, "shop"), ErrUsed, nil},
		"its mail's record":                   {desectest.Record(zone, "_dmarc"), ErrUsed, nil},
		"the top of a zone with a website":    {desectest.Record(zone, ""), ErrUsed, nil},
		"the record, and such a name":         {append(desectest.Record(zone, sub), desectest.Record(zone, "_dmarc")[1]), ErrUsed, nil},
		"a zone that is not there":            {desectest.Zone("example.org"), ErrNoZone, nil},
		"nothing":                             {[]desectest.Policy{{}}, ErrElsewhere, nil},
		"nothing but to read":                 {[]desectest.Policy{{}, {Domain: ptr(zone), Subname: ptr(sub), Type: txt}}, ErrElsewhere, nil},
	} {
		d, client := start(t, c.policies, zone, "example.net", "proofs.dedyn.io")
		d.Put(zone, "www", "A", "192.0.2.7")
		got, err := client.Grants(context.Background())
		if !errors.Is(err, c.want) || (err == nil) != (c.want == nil) || !slices.Equal(got, c.grants) {
			t.Errorf("%s: %v, %v; want %v, %v", what, got, err, c.grants, c.want)
		}
		if len(d.Changes()) != 0 {
			t.Errorf("%s: looking at the token wrote %v", what, d.Changes())
		}
	}
}

func TestDeSECZoneForProofsHoldsNothingElse(t *testing.T) {
	const zone = "proofs.dedyn.io"
	for what, c := range map[string]struct {
		sub, kind string
		records   []string
		want      error
	}{
		"a proof left behind":        {"shop.example.com", "TXT", []string{quoted(proof1), quoted(proof2)}, nil},
		"which authorities may give": {"", "CAA", []string{`0 issue "letsencrypt.org"`}, nil},
		"an address":                 {"", "A", []string{"192.0.2.7"}, ErrUsed},
		"a website's address":        {"www", "AAAA", []string{"2001:db8::1"}, ErrUsed},
		"mail":                       {"", "MX", []string{"10 mail.example.com."}, ErrUsed},
		"another way":                {"www", "CNAME", []string{"example.com."}, ErrUsed},
		"a zone below it":            {"below", "NS", []string{"ns1.example.com."}, ErrUsed},
		"words for a mail server":    {"", "TXT", []string{`"v=spf1 -all"`}, ErrUsed},
		"such words beside a proof":  {"shop", "TXT", []string{quoted(proof1), `"google-site-verification=x"`}, ErrUsed},
		"a proof without its quotes": {"shop", "TXT", []string{proof1}, ErrUsed},
	} {
		d, client := start(t, desectest.Zone(zone), zone)
		d.Put(zone, c.sub, c.kind, c.records...)
		if _, err := client.Grants(context.Background()); !errors.Is(err, c.want) || (err == nil) != (c.want == nil) {
			t.Errorf("%s: %v, want %v", what, err, c.want)
		}
	}
	// deSEC lists 500 sets at most, and answers 400 past that.
	d, client := start(t, desectest.Zone(zone), zone)
	d.Interfere = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/domains/"+zone+"/rrsets/") {
			w.WriteHeader(http.StatusBadRequest)
			return true
		}
		return false
	}
	if _, err := client.Grants(context.Background()); !errors.Is(err, ErrUsed) {
		t.Errorf("more sets than one answer holds: %v", err)
	}
}

func TestDeSECTokenThatIsNotOneIsRefused(t *testing.T) {
	ctx := context.Background()
	d, client := start(t, desectest.Record("example.com", "_acme-challenge"), "example.com")
	d.Manages = true
	if _, err := client.Grants(ctx); !errors.Is(err, ErrManages) {
		t.Errorf("a token that can manage tokens: %v", err)
	}
	d.Manages = false
	for what, c := range map[string]struct {
		id, token string
		want      error
	}{
		"another token's ID": {"00000000-0000-4000-8000-000000000000", token, ErrTokenID},
		"a wrong token":      {tokenID, token + "x", ErrToken},
	} {
		other, err := NewAt(d.Endpoint(), c.id, c.token, d.Client())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := other.Grants(ctx); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestDeSECAnswersThatCannotBeReadRefuse(t *testing.T) {
	const words = "words that deSEC wrote"
	policies := func(status int, body string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			return strings.HasSuffix(r.URL.Path, "/policies/rrsets/") && says(status, body)(w, r)
		}
	}
	const none = `{"domain":null,"subname":null,"type":null,"perm_write":false}`
	for what, c := range map[string]struct {
		interfere func(http.ResponseWriter, *http.Request) bool
		want      error
	}{
		"not JSON":              {policies(200, `[`+words), ErrAnswer},
		"not a list":            {policies(200, none), ErrAnswer},
		"no perm_write":         {policies(200, `[{"domain":null,"subname":null,"type":null}]`), ErrAnswer},
		"perm_write is a word":  {policies(200, `[{"domain":null,"subname":null,"type":null,"perm_write":"no"}]`), ErrAnswer},
		"two defaults":          {policies(200, `[`+none+`,`+none+`]`), ErrAnswer},
		"a zone that is a path": {policies(200, `[`+none+`,{"domain":"../x.y","subname":null,"type":"TXT","perm_write":true}]`), ErrAnswer},
		"very many limits":      {policies(200, `[`+strings.Repeat(none+",", maxPolicies)+none+`]`), ErrWide},
		"too long an answer":    {policies(200, `["`+strings.Repeat("x", dnsplace.MaxAnswer)+`"]`), ErrAnswer},
		"too long, of nothing":  {policies(200, `[`+none+`]`+strings.Repeat(" ", dnsplace.MaxAnswer)), ErrAnswer},
		"a failure of theirs":   {says(502, words), ErrDown},
		"a page of nothing":     {says(404, words), ErrAnswer},
		"moved elsewhere": {func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Location", "https://example.net/")
			w.WriteHeader(302)
			return true
		}, ErrAnswer},
	} {
		d, client := start(t, nil, "example.com")
		d.Interfere = c.interfere
		_, err := client.Grants(context.Background())
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", what, err, c.want)
		}
		if err != nil && (strings.Contains(err.Error(), words) || strings.Contains(err.Error(), token)) {
			t.Errorf("%s: the error repeats what deSEC said, or the token: %v", what, err)
		}
	}
}

func TestDeSECZoneIsTheOneThatHoldsTheRecordAndMayBeWritten(t *testing.T) {
	ctx := context.Background()
	d, client := start(t, nil, "example.com", "sub.example.com", "proofs.dedyn.io")
	grants := []Grant{{Zone: "example.com", Record: "_acme-challenge.shop.example.com"}, {Zone: "proofs.dedyn.io"}}
	for record, want := range map[string]struct {
		zone string
		err  error
	}{
		"_acme-challenge.shop.example.com":  {"example.com", nil},
		"shop.example.net.proofs.dedyn.io":  {"proofs.dedyn.io", nil},
		"_acme-challenge.www.example.com":   {"", ErrElsewhere},
		"_acme-challenge.a.sub.example.com": {"", ErrElsewhere}, // the deeper zone answers for it
		"_acme-challenge.example.net":       {"", ErrElsewhere},
		"*.example.com":                     {"", ErrInput},
		"x/../y.example.com":                {"", ErrInput},
		"_acme-challenge.shop.example.com.": {"", ErrInput},
	} {
		if zone, err := client.Zone(ctx, grants, record); zone != want.zone || !errors.Is(err, want.err) || (err == nil) != (want.err == nil) {
			t.Errorf("Zone(%q) = %q, %v", record, zone, err)
		}
	}
	// Its domains are asked for once, and nothing at all about a record no grant is for.
	d.Interfere = func(http.ResponseWriter, *http.Request) bool { t.Error("deSEC was asked again"); return false }
	if zone, err := client.Zone(ctx, grants, "_acme-challenge.shop.example.com"); zone != "example.com" || err != nil {
		t.Errorf("asked a second time: %q, %v", zone, err)
	}
	// A record one of the grants is for, in a domain that is not in this account any more.
	gone := append(grants, Grant{Zone: "example.net"})
	if zone, err := client.Zone(ctx, gone, "_acme-challenge.example.net"); !errors.Is(err, ErrNoZone) {
		t.Errorf("a domain that is gone: %q, %v", zone, err)
	}

	answers := func(many bool, body string, want error) {
		t.Helper()
		d, client := start(t, nil, "example.com")
		d.Many = many
		d.Interfere = func(w http.ResponseWriter, r *http.Request) bool {
			return (r.URL.RawQuery != "") == many && says(200, body)(w, r)
		}
		if zone, err := client.Zone(ctx, grants, "_acme-challenge.shop.example.com"); !errors.Is(err, want) {
			t.Errorf("deSEC answered %s, and the zone was %q (%v)", body, zone, err)
		}
	}
	for _, many := range []bool{false, true} {
		for body, want := range map[string]error{
			`[{"name":"example.net"}]`: ErrNoZone, `[{"name":"ample.com"}]`: ErrNoZone, `[{"name":"../example.com"}]`: ErrNoZone, `[]`: ErrNoZone,
			`{"name":"example.com"}`: ErrAnswer, `[`: ErrAnswer,
		} {
			answers(many, body, want)
		}
	}
	answers(true, `[{"name":"example.com"},{"name":"com.example.com"}]`, ErrAnswer)
	// With more domains than it lists at once, it is asked who holds this one.
	d, client = start(t, nil, "example.com", "sub.example.com")
	d.Many = true
	for record, want := range map[string]error{"_acme-challenge.shop.example.com": nil, "_acme-challenge.a.sub.example.com": ErrElsewhere} {
		if zone, err := client.Zone(ctx, []Grant{{Zone: "example.com"}}, record); !errors.Is(err, want) || (zone == "example.com") != (want == nil) {
			t.Errorf("one of many: %s in %q, %v", record, zone, err)
		}
	}
	// Whichever of the two questions fails, it is asked anew the next time.
	for _, many := range []bool{false, true} {
		for status, want := range map[int]error{401: ErrToken, 500: ErrDown} {
			d, client := start(t, nil, "example.com")
			d.Many = many
			d.Interfere = func(w http.ResponseWriter, r *http.Request) bool {
				return (r.URL.RawQuery != "") == many && says(status, "")(w, r)
			}
			if zone, err := client.Zone(ctx, grants, "_acme-challenge.shop.example.com"); zone != "" || !errors.Is(err, want) {
				t.Errorf("deSEC answered %d, and the zone was %q, %v", status, zone, err)
			}
			d.Interfere = nil
			if zone, err := client.Zone(ctx, grants, "_acme-challenge.shop.example.com"); zone != "example.com" || err != nil {
				t.Errorf("after an answer of %d: %q, %v", status, zone, err)
			}
		}
	}
	// A grant for another record of the zone is none for this one, though one of the zone
	// above would hold it. The order deSEC lists its domains in says nothing.
	for _, zones := range [][]string{{"example.com", "sub.example.com"}, {"sub.example.com", "example.com"}} {
		_, client := start(t, nil, zones...)
		both := []Grant{{Zone: "example.com"}, {Zone: "sub.example.com", Record: "_acme-challenge.b.sub.example.com"}}
		if zone, err := client.Zone(ctx, both, "_acme-challenge.a.sub.example.com"); !errors.Is(err, ErrElsewhere) {
			t.Errorf("%q: %q, %v", zones, zone, err)
		}
		if zone, err := client.Zone(ctx, both, "_acme-challenge.b.sub.example.com"); zone != "sub.example.com" || err != nil {
			t.Errorf("%q: %q, %v", zones, zone, err)
		}
	}
}

func TestDeSECChangesOnlyItsOwnValues(t *testing.T) {
	ctx := context.Background()
	const zone, sub = "example.com", "_acme-challenge.shop"
	d, client := start(t, desectest.Record(zone, sub), zone)
	mine := []Proof{{Record: sub + "." + zone, Value: proof1}}
	d.Put(zone, sub, "TXT", quoted(proof2))
	if err := client.Add(ctx, zone, mine); err != nil {
		t.Fatal(err)
	}
	if got := d.Records(zone, sub); !slices.Equal(got, []string{quoted(proof2), quoted(proof1)}) {
		t.Errorf("after Add: %q", got)
	}
	if err := client.Add(ctx, zone, mine); err != nil || len(d.Changes()) != 1 {
		t.Errorf("a value already there was written again: %v, %d changes", err, len(d.Changes()))
	}
	if err := client.Remove(ctx, zone, mine); err != nil {
		t.Fatal(err)
	}
	if got := d.Records(zone, sub); !slices.Equal(got, []string{quoted(proof2)}) {
		t.Errorf("after Remove: %q", got)
	}
	if err := client.Remove(ctx, zone, mine); err != nil || len(d.Changes()) != 2 {
		t.Errorf("a value not there was removed: %v, %d changes", err, len(d.Changes()))
	}
	// A set that is there keeps how long it lives, and a new one lives shortly.
	d.Put(zone, sub, "TXT")
	if err := client.Add(ctx, zone, mine); err != nil {
		t.Fatal(err)
	}
	if c := d.Changes(); len(c) != 3 || c[0][0].TTL != 2*desectest.MinimumTTL || c[2][0].TTL != desectest.MinimumTTL {
		t.Errorf("the changes: %+v", c)
	}
	// What deSEC says of another record set is not this one's.
	another := `{"subname":"_acme-challenge.www","type":"TXT","ttl":3600,"records":["\"` + proof2 + `\""]}`
	for what, set := range map[string]string{
		"another type":    `{"subname":"_acme-challenge.shop","type":"MX","ttl":3600,"records":["\"` + proof2 + `\""]}`,
		"no records":      `{"subname":"_acme-challenge.shop","type":"TXT","ttl":3600,"records":[]}`,
		"too long a life": `{"subname":"_acme-challenge.shop","type":"TXT","ttl":99999999,"records":["\"` + proof2 + `\""]}`,
		"no time given":   `{"subname":"_acme-challenge.shop","type":"TXT","records":["\"` + proof2 + `\""]}`,
		"no name":         `{"type":"TXT","ttl":3600,"records":["\"` + proof2 + `\""]}`,
	} {
		d.Interfere = func(w http.ResponseWriter, r *http.Request) bool {
			return r.Method == http.MethodGet && r.URL.Query().Has("type") && says(200, "["+set+"]")(w, r)
		}
		if err := client.Add(ctx, zone, []Proof{{Record: sub + "." + zone, Value: proof2}}); !errors.Is(err, ErrAnswer) || len(d.Changes()) != 3 {
			t.Errorf("%s: %v", what, err)
		}
	}
	// One that stands at another name does not matter, whatever it is.
	d.Interfere = func(w http.ResponseWriter, r *http.Request) bool {
		return r.Method == http.MethodGet && r.URL.Query().Has("type") && says(200, `[{"subname":"other","type":"TXT","records":[]}]`)(w, r)
	}
	if err := client.Remove(ctx, zone, mine); err != nil || len(d.Changes()) != 3 {
		t.Errorf("a set at another name: %v", err)
	}
	for what, c := range map[string]struct {
		set  string
		want error
	}{"another name": {another, ErrAnswer}, "no such set": {"", nil},
		"another type": {`{"subname":"_acme-challenge.shop","type":"MX","ttl":3600,"records":["\"` + proof2 + `\""]}`, ErrAnswer},
		"no records":   {`{"subname":"_acme-challenge.shop","type":"TXT","ttl":3600,"records":[]}`, ErrAnswer},
		"no name":      {`{"type":"TXT","ttl":3600,"records":["\"` + proof2 + `\""]}`, ErrAnswer},
	} {
		d.Many = true
		d.Interfere = func(w http.ResponseWriter, r *http.Request) bool {
			return c.set != "" && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/TXT/") && says(200, c.set)(w, r)
		}
		if err := client.Add(ctx, zone, []Proof{{Record: sub + "." + zone, Value: proof2}}); !errors.Is(err, c.want) {
			t.Errorf("one by one, %s: %v", what, err)
		}
	}
	// One by one, what stands there stays too.
	if got := d.Records(zone, sub); !slices.Equal(got, []string{quoted(proof1), quoted(proof2)}) {
		t.Errorf("after an Add one by one: %q", got)
	}
}

// Whatever it is that fails before a change, nothing is changed.
func TestDeSECChangesNothingWithoutKnowing(t *testing.T) {
	ctx := context.Background()
	const zone, sub = "example.com", "_acme-challenge.shop"
	for _, many := range []bool{false, true} {
		d, client := start(t, desectest.Record(zone, sub), zone)
		d.Many = many
		mine := []Proof{{Record: sub + "." + zone, Value: proof1}}
		for path, of := range map[string]string{"the zone": "domains/" + zone + "/", "the records": "domains/" + zone + "/rrsets/", "one record": "domains/" + zone + "/rrsets/" + sub + "/TXT/"} {
			if (path == "one record") != many && path != "the zone" {
				continue
			}
			for status, want := range map[int]error{500: ErrDown, 401: ErrToken} {
				d.Interfere = func(w http.ResponseWriter, r *http.Request) bool {
					return r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/api/v1/"+of) && says(status, "")(w, r)
				}
				if err := client.Add(ctx, zone, mine); !errors.Is(err, want) || len(d.Changes()) != 0 {
					t.Errorf("deSEC answered %d for %s: %v, %v", status, path, err, d.Changes())
				}
			}
			d.Interfere = func(w http.ResponseWriter, r *http.Request) bool {
				return r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/api/v1/"+of) && says(200, "[")(w, r)
			}
			if err := client.Add(ctx, zone, mine); !errors.Is(err, ErrAnswer) || len(d.Changes()) != 0 {
				t.Errorf("deSEC answered half a word for %s: %v, %v", path, err, d.Changes())
			}
		}
		if !many {
			d.Interfere = func(w http.ResponseWriter, r *http.Request) bool {
				return strings.HasSuffix(r.URL.Path, "/rrsets/") && says(404, "")(w, r)
			}
			if err := client.Remove(ctx, zone, mine); !errors.Is(err, ErrNoZone) {
				t.Errorf("a zone that is gone: %v", err)
			}
		}
		d.Interfere = nil
		if err := client.Add(ctx, zone, mine); err != nil || d.Changes()[0][0].TTL != desectest.MinimumTTL {
			t.Errorf("many %v: %v, %+v", many, err, d.Changes())
		}
	}
}

// deSEC takes 50 questions a minute, and whole record sets without a condition: what
// another program writes between the look and the change is lost. So all is read at
// once, and nothing is asked between that and the change.
func TestDeSECIsAskedLittle(t *testing.T) {
	ctx := context.Background()
	const zone = "proofs.dedyn.io"
	d, client := start(t, desectest.Zone(zone), zone)
	var asked []string
	d.Interfere = func(_ http.ResponseWriter, r *http.Request) bool {
		asked = append(asked, r.Method+" "+strings.TrimPrefix(r.URL.Path, "/api/v1/")+"?"+r.URL.RawQuery)
		return false
	}
	var proofs []Proof
	grants, err := client.Grants(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := range dnsname.MaxNames {
		record := fmt.Sprintf("n%d.example.com.%s", i, zone)
		if got, err := client.Zone(ctx, grants, record); got != zone || err != nil {
			t.Fatal(got, err)
		}
		proofs = append(proofs, Proof{Record: record, Value: proof1})
	}
	if err := client.Add(ctx, zone, proofs); err != nil {
		t.Fatal(err)
	}
	if err := client.Remove(ctx, zone, proofs); err != nil {
		t.Fatal(err)
	}
	sets := "domains/" + zone + "/rrsets/?"
	want := []string{"GET auth/tokens/?", "GET auth/tokens/" + tokenID + "/policies/rrsets/?", "GET " + sets, "GET domains/?",
		"GET domains/" + zone + "/?", "GET " + sets + "type=TXT", "PATCH " + sets, "GET " + sets + "type=TXT", "PATCH " + sets}
	if !slices.Equal(asked, want) {
		t.Errorf("asked was\n%s\nand not\n%s", strings.Join(asked, "\n"), strings.Join(want, "\n"))
	}
}

func TestDeSECPathsStayBelowTheEndpoint(t *testing.T) {
	for path, want := range map[string]bool{
		"domains/": true, "domains/example.com/rrsets/@/TXT/": true,
		"": false, "/": false, "domains": false, "domains//": false, "../": false, "domains/../": false, "domains/./": false,
		"domains/?x/": false, "domains/#/": false, "domains/%2e%2e/": false, `domains/\x/`: false,
	} {
		if below(path) != want {
			t.Errorf("below(%q) = %v", path, !want)
		}
	}
	d, client := start(t, nil, "example.com")
	d.Interfere = func(http.ResponseWriter, *http.Request) bool { t.Error("deSEC was asked"); return false }
	if _, err := client.do(context.Background(), http.MethodGet, "domains/../", nil, nil, nil); !errors.Is(err, ErrInput) {
		t.Errorf("a way out: %v", err)
	}
}

func TestDeSECOneChangeCarriesEveryNameOfACertificate(t *testing.T) {
	ctx := context.Background()
	const zone = "proofs.dedyn.io"
	d, client := start(t, desectest.Zone(zone), zone)
	var proofs []Proof
	for i := range dnsname.MaxNames - 1 {
		proofs = append(proofs, Proof{Record: fmt.Sprintf("n%d.example.com.%s", i, zone), Value: proof1})
	}
	// A name and its wildcard are proven at one record.
	proofs = append(proofs, Proof{Record: proofs[0].Record, Value: proof2})
	if err := client.Add(ctx, zone, proofs); err != nil {
		t.Fatal(err)
	}
	if got := d.Records(zone, "n0.example.com"); !slices.Equal(got, []string{quoted(proof1), quoted(proof2)}) {
		t.Errorf("both values of one record: %q", got)
	}
	if err := client.Remove(ctx, zone, proofs); err != nil {
		t.Fatal(err)
	}
	changes := d.Changes()
	if len(changes) != 2 || len(changes[0]) != dnsname.MaxNames-1 || len(changes[1]) != dnsname.MaxNames-1 {
		t.Fatalf("%d requests changed something", len(changes))
	}
	for i := range dnsname.MaxNames - 1 {
		if got := d.Records(zone, fmt.Sprintf("n%d.example.com", i)); got != nil {
			t.Errorf("name %d stayed: %q", i, got)
		}
	}
	if err := client.Add(ctx, zone, append(proofs, proofs[1])); !errors.Is(err, ErrInput) {
		t.Errorf("more proofs than a certificate has names: %v", err)
	}
}

func TestDeSECRefusesWhatIsNoProof(t *testing.T) {
	d, client := start(t, desectest.Zone("example.com"), "example.com")
	d.Interfere = func(http.ResponseWriter, *http.Request) bool { t.Error("deSEC was asked"); return false }
	for what, p := range map[string]Proof{
		"another zone's record": {Record: "_acme-challenge.example.net", Value: proof1},
		"a name that is a path": {Record: "a/../b.example.com", Value: proof1},
		"a wildcard":            {Record: "*.example.com", Value: proof1},
		"words":                 {Record: "_acme-challenge.example.com", Value: "v=spf1 -all"},
		"a quote":               {Record: "_acme-challenge.example.com", Value: proof1[:42] + `"`},
		"nothing":               {Record: "_acme-challenge.example.com", Value: ""},
	} {
		if err := client.Add(context.Background(), "example.com", []Proof{p}); !errors.Is(err, ErrInput) {
			t.Errorf("%s was added: %v", what, err)
		}
		if err := client.Remove(context.Background(), "example.com", []Proof{p}); !errors.Is(err, ErrInput) {
			t.Errorf("%s was removed: %v", what, err)
		}
	}
	if err := client.Add(context.Background(), "example.com", nil); !errors.Is(err, ErrInput) {
		t.Errorf("no proof at all: %v", err)
	}
}

func TestDeSECRefusedChangeSaysWhy(t *testing.T) {
	const zone, record = "example.com", "_acme-challenge.shop.example.com"
	d, client := start(t, desectest.Record(zone, "_acme-challenge.www"), zone)
	if err := client.Add(context.Background(), zone, []Proof{{Record: record, Value: proof1}}); !errors.Is(err, ErrElsewhere) {
		t.Errorf("a record the token may not write: %v", err)
	}
	for status, want := range map[int]error{
		400: dnsplace.ErrRefused, 401: dnsplace.ErrKey, 404: dnsplace.ErrNoZone, 500: dnsplace.ErrDown, 204: dnsplace.ErrAnswer,
	} {
		d.Interfere = func(w http.ResponseWriter, r *http.Request) bool {
			return r.Method == http.MethodPatch && says(status, "")(w, r)
		}
		if err := client.Add(context.Background(), zone, []Proof{{Record: record, Value: proof1}}); !errors.Is(err, want) {
			t.Errorf("%d: %v, want %v", status, err, want)
		}
	}
}

func TestDeSECWaitsAsAskedAndNoLonger(t *testing.T) {
	for what, c := range map[string]struct {
		after  string
		busy   int // answers before the last
		slept  int
		want   error
		waited time.Duration
	}{
		"a short wait":       {"2", 1, 1, nil, 0},
		"two short waits":    {"2", 2, 2, nil, 0},
		"always busy":        {"2", 9, dnsplace.Tries - 1, ErrBusy, 2 * time.Second},
		"a long wait":        {"3600", 9, 0, ErrBusy, time.Hour},
		"no word how long":   {"", 9, 0, ErrBusy, 0},
		"words for a number": {"soon", 9, 0, ErrBusy, 0},
		"a wait of years":    {"99999999", 9, 0, ErrBusy, 0},
		"a wait in the past": {"-5", 9, 0, ErrBusy, 0},
	} {
		d, client := start(t, desectest.Record("example.com", "_acme-challenge"), "example.com")
		left, slept := c.busy, 0
		d.Interfere = func(w http.ResponseWriter, _ *http.Request) bool {
			if left == 0 {
				return false
			}
			left--
			w.Header().Set("Retry-After", c.after)
			w.WriteHeader(http.StatusTooManyRequests)
			return true
		}
		client.calls.Sleep = func(context.Context, time.Duration) error { slept++; return nil }
		_, err := client.Grants(context.Background())
		if !errors.Is(err, c.want) || (err == nil) != (c.want == nil) || slept != c.slept || dnsplace.Wait(err) != c.waited {
			t.Errorf("%s: %v after %d waits, to wait %v", what, err, slept, dnsplace.Wait(err))
		}
	}
}

func TestDeSECOutOfReachAndStopped(t *testing.T) {
	d, client := start(t, nil, "example.com")
	stopped, stop := context.WithCancel(context.Background())
	stop()
	if _, err := client.Grants(stopped); !errors.Is(err, context.Canceled) {
		t.Errorf("a stopped look: %v", err)
	}
	other, err := NewAt(strings.Replace(d.Endpoint(), "https://127.0.0.1:", "https://127.0.0.1:1", 1), tokenID, token, d.Client())
	if err == nil {
		_, err = other.Grants(context.Background())
	}
	if !errors.Is(err, ErrDown) && !errors.Is(err, ErrInput) {
		t.Errorf("no deSEC there: %v", err)
	}
	// A server with a certificate of its own maker is not deSEC.
	plain, err := NewAt(d.Endpoint(), tokenID, token, &http.Client{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Grants(context.Background()); !errors.Is(err, ErrDown) {
		t.Errorf("a server nobody vouches for: %v", err)
	}
}

func TestDeSECClientTakesOnlyWhatItCanSend(t *testing.T) {
	for what, c := range map[string]struct{ endpoint, id, token string }{
		"no HTTPS":             {"http://desec.io/api/v1/", tokenID, token},
		"a name and password":  {"https://a:b@desec.io/api/v1/", tokenID, token},
		"no slash":             {"https://desec.io/api/v1", tokenID, token},
		"a question":           {"https://desec.io/api/v1/?a", tokenID, token},
		"no ID":                {Endpoint, "", token},
		"an ID in capitals":    {Endpoint, strings.ToUpper(tokenID), token},
		"an ID that is a path": {Endpoint, "3f2b7c1e-9a4d-4e6b-8c2f-1d5e7a9b0/3d", token},
		"no token":             {Endpoint, tokenID, ""},
		"a line in a token":    {Endpoint, tokenID, "a\r\nX: y"},
		"a space in a token":   {Endpoint, tokenID, "a b"},
		"a very long token":    {Endpoint, tokenID, strings.Repeat("a", maxToken+1)},
	} {
		if _, err := NewAt(c.endpoint, c.id, c.token, &http.Client{}); !errors.Is(err, ErrInput) {
			t.Errorf("%s: %v", what, err)
		}
	}
	client, err := New(tokenID, token)
	if err != nil || client.endpoint.String() != "https://desec.io/api/v1/" {
		t.Fatalf("New: %v", err)
	}
}

// said answers every request with 200 and one body, but for the question whether
// the token can manage tokens.
type said []byte

func (s said) RoundTrip(r *http.Request) (*http.Response, error) {
	status, body := http.StatusOK, []byte(s)
	if strings.HasSuffix(r.URL.Path, "/auth/tokens/") {
		status, body = http.StatusForbidden, nil
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

// FuzzDeSECAnswer holds the client to what a server can send: any bytes, from
// which no grant, zone or value comes that is not one.
func FuzzDeSECAnswer(f *testing.F) {
	const zone, record = "example.com", "_acme-challenge.example.com"
	f.Add([]byte(`[{"domain":null,"subname":null,"type":null,"perm_write":false},{"domain":"example.com","subname":"_acme-challenge","type":"TXT","perm_write":true}]`))
	f.Add([]byte(`[{"domain":null,"subname":null,"type":null,"perm_write":false},{"domain":"example.com","subname":null,"type":"TXT","perm_write":true}]`))
	f.Add([]byte(`[{"name":"example.com","minimum_ttl":3600}]`))
	f.Add([]byte(`{"name":"example.com","minimum_ttl":3600}`))
	f.Add([]byte(`{"subname":"_acme-challenge","type":"TXT","ttl":3600,"records":["\"` + proof2 + `\""]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		client, err := NewAt(Endpoint, tokenID, token, &http.Client{Transport: said(body)})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		grants, err := client.Grants(ctx)
		if err == nil && len(grants) == 0 {
			t.Error("a token that may write nothing was taken")
		}
		for _, g := range grants {
			if !dnsname.Record(g.Zone) || g.Record != "" && !dnsname.Record(g.Record) {
				t.Errorf("a grant for %+v", g)
			}
		}
		if got, err := client.Zone(ctx, []Grant{{Zone: zone}}, record); err == nil && got != zone {
			t.Errorf("the record is in %q", got)
		}
		_ = client.Add(ctx, zone, []Proof{{Record: record, Value: proof1}})
		_ = client.Remove(ctx, zone, []Proof{{Record: record, Value: proof1}})
	})
}
