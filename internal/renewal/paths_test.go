package renewal

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/rootwell/internal/desec"
	"github.com/denyfirst/rootwell/internal/dnslook"
	"github.com/denyfirst/rootwell/internal/vault"
)

// shape is a path in one line, for a test to compare.
func shape(p Path) string {
	place := "no key"
	if p.Place != "" {
		place = "a key"
	}
	return fmt.Sprintf("%s %q leads=%q zone=%q host=%q %q %s reason=%q", p.Record, p.Names, p.Leads, p.Zone, p.Host, p.Servers, place, p.Reason)
}

func TestTheWayOfEachProofIsShown(t *testing.T) {
	w := newWorld(t)
	e := w.engine()
	ctx := context.Background()
	amazon := []string{"ns-1.awsdns-01.com", "ns-2.awsdns-02.co.uk"}
	w.zones = map[string][]string{"example.org": amazon, "example.com": {"ns1.host.example"}, proofsZone: {"ns1.desec.io", "ns2.desec.org"}}
	paths := func(names ...string) []string {
		t.Helper()
		found, err := e.Paths(ctx, names)
		if err != nil {
			t.Fatal(err)
		}
		out := make([]string, len(found))
		for i, p := range found {
			out[i] = shape(p)
		}
		return out
	}
	want := func(got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("got  %q\nwant %q", got, want)
		}
	}
	shop := `_acme-challenge.shop.example.org ["shop.example.org"] leads="" zone="example.org" host="route53" ["ns-1.awsdns-01.com" "ns-2.awsdns-02.co.uk"] no key reason=""`

	// Before there is any key: where each is held, a name with its wildcard once, and one
	// that the wildcard speaks for not at all.
	want(paths("shop.example.org"), shop)
	want(paths("*.Example.org", "shop.example.org", "example.org", "www.example.com", "nobody.example"),
		`_acme-challenge.example.org ["*.example.org" "example.org"] leads="" zone="example.org" host="route53" ["ns-1.awsdns-01.com" "ns-2.awsdns-02.co.uk"] no key reason=""`,
		`_acme-challenge.nobody.example ["nobody.example"] leads="" zone="" host="" [] no key reason=""`,
		`_acme-challenge.www.example.com ["www.example.com"] leads="" zone="example.com" host="" ["ns1.host.example"] no key reason=""`)

	// A CNAME leads into the zone for proofs, whose key is given.
	w.lead("www.example.com")
	want(paths("www.example.com"),
		`_acme-challenge.www.example.com ["www.example.com"] leads="www.example.com.proofs.example.net" zone="proofs.example.net" host="desec" ["ns1.desec.io" "ns2.desec.org"] no key reason=""`)
	w.ready(e)
	want(paths("www.example.com", "shop.example.org"), shop,
		`_acme-challenge.www.example.com ["www.example.com"] leads="www.example.com.proofs.example.net" zone="proofs.example.net" host="" [] a key reason=""`)

	// A key that may do too much is told, and not that there is none.
	w.wide = desec.ErrWide
	want(paths("www.example.com"),
		`_acme-challenge.www.example.com ["www.example.com"] leads="www.example.com.proofs.example.net" zone="proofs.example.net" host="desec" ["ns1.desec.io" "ns2.desec.org"] no key reason="dns-key-wide"`)
	w.wide = nil

	// What a person is to do about a CNAME that leads where no proof is written: in a
	// domain of somebody else, in one that nobody has, and where the key was refused.
	w.zones["example.com"] = []string{"ns1.desec.io"}
	w.cname["_acme-challenge.www.example.com"] = "www.example.org"
	for to, astray := range map[string]bool{"www.example.org": true, "www.nobody.example": true, "_acme-challenge.nobody.example": true, "_acme-challenge.example.org": false} {
		w.cname["_acme-challenge.www.example.com"] = to
		found, err := e.Paths(ctx, []string{"www.example.com"})
		if err != nil || found[0].Astray != astray || found[0].Leads != to || strings.Contains(found[0].Text(), to) != astray {
			t.Errorf("it leads to %s: %+v %q %v", to, found, found[0].Text(), err)
		}
		if astray && (found[0].Zone != "example.com" || found[0].Host != HostDeSEC) {
			t.Errorf("without the CNAME to %s: %+v", to, found[0])
		}
	}
	w.cname["_acme-challenge.www.example.com"] = "www.example.com." + proofsZone
	w.wide = desec.ErrToken
	if found, err := e.Paths(ctx, []string{"www.example.com"}); err != nil || found[0].Astray || found[0].Reason != KeyRefused || found[0].Text() != KeyRefused.Text([]string{"www.example.com"}) {
		t.Errorf("the key there is refused: %+v %v", found, err)
	}
	w.zones[proofsZone] = []string{"ns1.host.example"}
	if found, err := e.Paths(ctx, []string{"www.example.com"}); err != nil || found[0].Astray || found[0].Reason != KeyRefused {
		t.Errorf("it is refused at a server of one's own: %+v %v", found, err)
	}
	w.zones[proofsZone] = []string{"ns1.desec.io", "ns2.desec.org"}
	w.wide = nil
	// A name nobody has lacks more than a key, and no CNAME is in its way.
	if found, err := e.Paths(ctx, []string{"nobody.example"}); err != nil || found[0].Astray || found[0].Text() != "" {
		t.Errorf("a name nobody has: %+v %v", found, err)
	}

	// Links in a circle lead nowhere; a DNS that does not answer says nothing.
	w.cname["_acme-challenge.round.example.org"] = "circle"
	want(paths("round.example.org"),
		`_acme-challenge.round.example.org ["round.example.org"] leads="" zone="" host="" [] no key reason="circle"`)
	w.silent = true
	want(paths("www.example.com"),
		`_acme-challenge.www.example.com ["www.example.com"] leads="" zone="" host="" [] no key reason="dns-silent"`)
	w.silent = false
	e.resolver = func() (resolver, error) { return half{w.dns()}, nil }
	want(paths("shop.example.org"),
		`_acme-challenge.shop.example.org ["shop.example.org"] leads="" zone="" host="" [] no key reason="dns-silent"`)
	e.resolver = func() (resolver, error) { return nil, errors.New("no resolver") }
	want(paths("www.example.com"),
		`_acme-challenge.www.example.com ["www.example.com"] leads="" zone="" host="" [] no key reason="dns-silent"`)

	// Nothing went out that changes anything.
	for _, l := range w.log {
		if len(l) > 3 && (l[:3] == "add" || l[:3] == "rem") {
			t.Errorf("a look wrote: %s", l)
		}
	}
}

func TestNoWayForNamesThatHaveNone(t *testing.T) {
	w := newWorld(t)
	e := w.engine()
	for _, names := range [][]string{nil, {"example"}, {"192.0.2.1"}, {"a b.example"}, {"*.*.example.org"}} {
		if _, err := e.Paths(context.Background(), names); !errors.Is(err, ErrNames) {
			t.Errorf("%q: %v", names, err)
		}
	}
	stopped, stop := context.WithCancel(context.Background())
	stop()
	w.ready(e)
	w.lead("www.example.com")
	e.resolver = func() (resolver, error) { return cut{w.dns()}, nil }
	if _, err := e.Paths(stopped, []string{"www.example.com"}); !errors.Is(err, context.Canceled) {
		t.Errorf("a look that was stopped: %v", err)
	}
	e.resolver = func() (resolver, error) { return w.dns(), nil }
	if err := w.v.Update(func(t *vault.Tx) error { return t.Put(kindPlace, "x", []byte("{")) }); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Paths(context.Background(), []string{"www.example.com"}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a damaged place: %v", err)
	}
}

// half is a DNS that leads to a record, and does not say which zone holds it.
type half struct{ names }

func (half) Zone(context.Context, string) (string, []string, error) {
	return "", nil, dnslook.ErrNoAnswer
}

// cut is a DNS that says why it stops when it is stopped.
type cut struct{ names }

func (c cut) Follow(ctx context.Context, name string) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return c.names.Follow(ctx, name)
}

func TestTheServersOfAServiceTellIt(t *testing.T) {
	for want, all := range map[Host][][]string{
		HostDeSEC:   {{"ns1.desec.io", "ns2.desec.org"}},
		HostRoute53: {{"ns-1.awsdns-01.com", "ns-2.awsdns-02.co.uk", "ns-3.awsdns-03.net", "ns-4.awsdns-04.org"}},
		HostAzure:   {{"ns1-01.azure-dns.com", "ns2-01.azure-dns.net", "ns3-01.azure-dns.org", "ns4-01.azure-dns.info"}},
		"": {nil, {"ns1.host.example"}, {"ns1.desec.io", "ns1.host.example"}, {"ns-1.awsdns-01.com", "ns1-01.azure-dns.com"},
			{"desec.io.example"}, {"ns1.notdesec.io"}, {"ns1.notdesec.org"}, {"awsdns-01.com"}},
	} {
		for _, servers := range all {
			if got := hostOf(servers); got != want {
				t.Errorf("%q is at %q, not %q", servers, got, want)
			}
		}
	}
}
