package renewal

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/denyfirst/rootwell/internal/dnslook"
	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/dnsplace"
)

// Host is a service that holds a zone and can give a key for proofs alone. It is ""
// where the zone is at none of them, or its servers do not say so.
type Host string

const (
	HostDeSEC   Host = "desec"
	HostRoute53 Host = "route53"
	HostAzure   Host = "azure"
)

// hostOf tells by the names of a zone's servers where it is. Each service gives its
// customers servers under names of its own.
func hostOf(servers []string) Host {
	all := func(is func(string) bool) bool {
		return len(servers) > 0 && !slices.ContainsFunc(servers, func(s string) bool { return !is(s) })
	}
	switch {
	case all(func(s string) bool { return strings.HasSuffix(s, ".desec.io") || strings.HasSuffix(s, ".desec.org") }):
		return HostDeSEC
	case all(func(s string) bool { return strings.Contains(s, ".awsdns-") }):
		return HostRoute53
	case all(func(s string) bool { return strings.Contains(s, ".azure-dns.") }):
		return HostAzure
	}
	return ""
}

// Path is the way of a proof from a name to the place that shows it.
type Path struct {
	// Record is where Let's Encrypt looks for the proof of Names.
	Record string
	Names  []string
	// Leads is where a CNAME at Record leads, or "" when there is none.
	Leads string
	// Zone holds the record, or what it leads to, at Host. Servers are the names of
	// its name servers.
	Zone    string
	Host    Host
	Servers []string
	// Place is the ID of the place whose key may write the proof there, or "" when no
	// key may. Reason is then why one that is for it could not be used, or why the DNS
	// did not say more, and "" when there is simply none yet.
	Place  string
	Reason Reason
}

// Paths looks where the proofs of names would go, and which of the DNS keys may write
// them. Nothing is written anywhere.
func (e *Engine) Paths(ctx context.Context, names []string) ([]Path, error) {
	names, ok := normal(names)
	if !ok {
		return nil, ErrNames
	}
	homes, err := e.openPlaces()
	if err != nil {
		return nil, err
	}
	dns, err := e.resolver()
	if err != nil {
		dns = nil // said for every record
	}
	var out []Path
	for _, name := range names {
		record := dnsname.Challenge(name)
		// A name and its wildcard are proven at one record.
		if at := slices.IndexFunc(out, func(p Path) bool { return p.Record == record }); at >= 0 {
			out[at].Names = append(out[at].Names, name)
			continue
		}
		p := Path{Record: record, Names: []string{name}}
		if dns == nil {
			p.Reason = Unanswered
		} else if err := p.look(ctx, dns, homes); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// look finds the way of p. It fails only when ctx ends.
func (p *Path) look(ctx context.Context, dns resolver, homes []opened) error {
	at, err := dns.Follow(ctx, p.Record)
	if err == nil {
		if at != p.Record {
			p.Leads = at
		}
		var place opened
		if place, p.Zone, err = home(ctx, homes, at); err == nil {
			p.Place = place.id
			return nil
		}
		if errors.Is(err, dnsplace.ErrElsewhere) {
			err = nil // no key is for it
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		p.Reason = explain(err).reason
	}
	if at == "" {
		return nil
	}
	if p.Zone, p.Servers, err = dns.Zone(ctx, at); err != nil && p.Reason == "" && !errors.Is(err, dnslook.ErrNoZone) {
		p.Reason = explain(err).reason
	}
	p.Host = hostOf(p.Servers)
	return ctx.Err()
}
