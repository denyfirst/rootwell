// Package desectest is a stand-in for deSEC, for tests alone. It keeps record
// sets for the zones it is given and answers the part of deSEC's API that
// internal/desec uses, as deSEC documents it. It is strict: a request it does not
// expect fails the test that started it.
package desectest

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// MinimumTTL is the shortest time to live of every zone.
const MinimumTTL = 3600

// Change is one record set a change left behind: none of its records when it went.
type Change struct {
	Zone, Sub string
	Records   []string
	TTL       int
}

// Policy is one limit of the token, as deSEC lists them; a nil field matches
// every value.
type Policy struct {
	Domain    *string `json:"domain"`
	Subname   *string `json:"subname"`
	Type      *string `json:"type"`
	PermWrite bool    `json:"perm_write"`
}

// Record limits a token to sub's TXT records in zone.
func Record(zone, sub string) []Policy {
	txt := "TXT"
	return []Policy{{}, {Domain: &zone, Subname: &sub, Type: &txt, PermWrite: true}}
}

// Zone limits a token to the TXT records of zone.
func Zone(zone string) []Policy {
	txt := "TXT"
	return []Policy{{}, {Domain: &zone, Type: &txt, PermWrite: true}}
}

// Set is a record set, as deSEC lists it.
type Set struct {
	Subname string   `json:"subname"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	Records []string `json:"records"`
}

// DeSEC is an account with one token.
type DeSEC struct {
	Token   string // the only token taken
	ID      string // the token's ID
	Zones   []string
	Manages bool // the token may manage tokens
	Many    bool // there is more than deSEC lists at once
	// Policies are the token's limits. Without any it may write everything, as
	// at deSEC.
	Policies []Policy

	// Interfere, when set, sees each request first and may answer it, returning
	// true.
	Interfere func(w http.ResponseWriter, r *http.Request) bool
	// Changed, when set, is told what one request changes before it is kept. An
	// error answers 503, and nothing is kept.
	Changed func([]Change) error

	t       testing.TB
	srv     *httptest.Server
	mu      sync.Mutex
	sets    map[string][]Set
	changes [][]Change
}

// Start serves d over HTTPS on this computer until the test ends.
func Start(t testing.TB, d *DeSEC) *DeSEC {
	t.Helper()
	d.t, d.sets = t, map[string][]Set{}
	for _, z := range d.Zones {
		// A new zone has its name servers, and nothing else.
		d.sets[z] = []Set{{Type: "NS", TTL: MinimumTTL, Records: []string{"ns1.desec.io.", "ns2.desec.org."}}}
	}
	d.srv = httptest.NewTLSServer(http.HandlerFunc(d.serve))
	t.Cleanup(d.srv.Close)
	return d
}

// Endpoint is the API's address, as desec.NewAt takes it.
func (d *DeSEC) Endpoint() string { return d.srv.URL + "/api/v1/" }

// Client is an HTTP client that believes the stand-in's certificate.
func (d *DeSEC) Client() *http.Client { return d.srv.Client() }

// Records returns the TXT records at sub in zone, as deSEC keeps them.
func (d *DeSEC) Records(zone, sub string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if at := d.find(zone, sub, "TXT"); at >= 0 {
		return slices.Clone(d.sets[zone][at].Records)
	}
	return nil
}

// Put sets the records of one type at sub in zone, as if written elsewhere.
func (d *DeSEC) Put(zone, sub, kind string, records ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.keep(zone, Set{Subname: sub, Type: kind, TTL: 2 * MinimumTTL, Records: records})
}

// Limit gives the token policies in place of those it has.
func (d *DeSEC) Limit(policies []Policy) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.Policies = slices.Clone(policies)
}

// Changes returns what each request changed, in order.
func (d *DeSEC) Changes() [][]Change {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.changes)
}

// find is the place of one record set, or -1. d.mu is held.
func (d *DeSEC) find(zone, sub, kind string) int {
	return slices.IndexFunc(d.sets[zone], func(s Set) bool { return s.Subname == sub && s.Type == kind })
}

// keep puts s in its zone, or takes the set away when s has no records. d.mu is
// held.
func (d *DeSEC) keep(zone string, s Set) {
	at := d.find(zone, s.Subname, s.Type)
	switch {
	case at < 0 && len(s.Records) > 0:
		d.sets[zone] = append(d.sets[zone], s)
	case at >= 0 && len(s.Records) > 0:
		d.sets[zone][at] = s
	case at >= 0:
		d.sets[zone] = slices.Delete(d.sets[zone], at, at+1)
	}
}

// mayWrite reports whether the token may write a record set. As at deSEC, the
// limit that names the most of it decides, the zone counting most and the type
// least, and a token without limits may write everything. d.mu is held.
func (d *DeSEC) mayWrite(zone, sub, kind string) bool {
	if len(d.Policies) == 0 {
		return true
	}
	may, best := false, -1
	for _, p := range d.Policies {
		worth, fits := 0, true
		for _, m := range []struct {
			field *string
			value string
			worth int
		}{{p.Domain, zone, 4}, {p.Subname, sub, 2}, {p.Type, kind, 1}} {
			if m.field == nil {
				continue
			}
			fits = fits && *m.field == m.value
			worth += m.worth
		}
		if fits && worth > best {
			may, best = p.PermWrite, worth
		}
	}
	return may
}

func (d *DeSEC) answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

// detail is an answer with words of deSEC's own, which no error may repeat.
func (d *DeSEC) detail(w http.ResponseWriter, status int) {
	d.answer(w, status, map[string]string{"detail": "words that deSEC wrote"})
}

func (d *DeSEC) serve(w http.ResponseWriter, r *http.Request) {
	if d.Interfere != nil && d.Interfere(w, r) {
		return
	}
	if r.Header.Get("Authorization") != "Token "+d.Token {
		d.detail(w, http.StatusUnauthorized)
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/api/v1/")
	if !ok || !strings.HasSuffix(path, "/") {
		d.t.Errorf("desectest: unexpected path %q", r.URL.Path)
		d.detail(w, http.StatusNotFound)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	parts := strings.Split(strings.TrimSuffix(path, "/"), "/")
	get := r.Method == http.MethodGet
	if parts[0] == "domains" && len(parts) > 1 && !slices.Contains(d.Zones, parts[1]) {
		d.detail(w, http.StatusNotFound)
		return
	}
	switch {
	case get && path == "auth/tokens/":
		if d.Manages {
			d.answer(w, http.StatusOK, []any{})
			return
		}
		d.detail(w, http.StatusForbidden)
	case get && len(parts) == 5 && parts[0] == "auth" && parts[1] == "tokens" && parts[3] == "policies" && parts[4] == "rrsets":
		// deSEC shows a token its own limits, and refuses every other ID.
		if parts[2] != d.ID {
			d.detail(w, http.StatusForbidden)
			return
		}
		d.answer(w, http.StatusOK, append([]Policy{}, d.Policies...))
	case get && path == "domains/":
		q := r.URL.Query()
		if len(q) == 0 && d.Many {
			d.detail(w, http.StatusBadRequest)
			return
		}
		if len(q) == 0 {
			out := []any{}
			for _, z := range d.Zones {
				out = append(out, map[string]any{"name": z, "minimum_ttl": MinimumTTL})
			}
			d.answer(w, http.StatusOK, out)
			return
		}
		if len(q) != 1 || len(q["owns_qname"]) != 1 {
			d.t.Errorf("desectest: unexpected query %q", r.URL.RawQuery)
			d.detail(w, http.StatusBadRequest)
			return
		}
		name, zone := q.Get("owns_qname"), ""
		for _, z := range d.Zones {
			if (name == z || strings.HasSuffix(name, "."+z)) && len(z) > len(zone) {
				zone = z
			}
		}
		out := []any{}
		if zone != "" {
			out = append(out, map[string]any{"name": zone, "minimum_ttl": MinimumTTL})
		}
		d.answer(w, http.StatusOK, out)
	case get && len(parts) == 2 && parts[0] == "domains":
		d.answer(w, http.StatusOK, map[string]any{"name": parts[1], "minimum_ttl": MinimumTTL})
	case get && len(parts) == 3 && parts[0] == "domains" && parts[2] == "rrsets":
		q := r.URL.Query()
		if len(q) != 0 && (len(q) != 1 || len(q["type"]) != 1) {
			d.t.Errorf("desectest: unexpected query %q", r.URL.RawQuery)
			d.detail(w, http.StatusBadRequest)
			return
		}
		if d.Many {
			d.detail(w, http.StatusBadRequest)
			return
		}
		d.answer(w, http.StatusOK, slices.DeleteFunc(append([]Set{}, d.sets[parts[1]]...), func(s Set) bool { return len(q) != 0 && s.Type != q.Get("type") }))
	case get && len(parts) == 5 && parts[0] == "domains" && parts[2] == "rrsets" && parts[4] == "TXT":
		sub := parts[3]
		if sub == "@" {
			sub = ""
		}
		at := d.find(parts[1], sub, "TXT")
		if at < 0 {
			d.detail(w, http.StatusNotFound)
			return
		}
		d.answer(w, http.StatusOK, d.sets[parts[1]][at])
	case r.Method == http.MethodPatch && len(parts) == 3 && parts[0] == "domains" && parts[2] == "rrsets":
		d.patch(w, r, parts[1])
	default:
		d.t.Errorf("desectest: unexpected %s %s", r.Method, r.URL.Path)
		d.detail(w, http.StatusMethodNotAllowed)
	}
}

// patch takes a change of one or more TXT record sets, all of it or none. d.mu is
// held.
func (d *DeSEC) patch(w http.ResponseWriter, r *http.Request, zone string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	var asked []struct {
		Subname *string  `json:"subname"`
		Type    string   `json:"type"`
		TTL     int      `json:"ttl"`
		Records []string `json:"records"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err != nil || r.Header.Get("Content-Type") != "application/json" || dec.Decode(&asked) != nil || len(asked) == 0 {
		d.t.Errorf("desectest: unexpected change %s", body)
		d.detail(w, http.StatusBadRequest)
		return
	}
	var changes []Change
	for i, s := range asked {
		bad := s.Subname == nil || s.Type != "TXT" || s.Records == nil || s.TTL < MinimumTTL || s.TTL > 86400
		for _, rec := range s.Records {
			bad = bad || len(rec) < 2 || rec[0] != '"' || rec[len(rec)-1] != '"'
		}
		for _, other := range asked[:i] {
			bad = bad || *other.Subname == *s.Subname // deSEC takes each set once
		}
		if bad {
			d.t.Errorf("desectest: unexpected change %s", body)
			d.detail(w, http.StatusBadRequest)
			return
		}
		if !d.mayWrite(zone, *s.Subname, s.Type) {
			d.detail(w, http.StatusForbidden)
			return
		}
		changes = append(changes, Change{Zone: zone, Sub: *s.Subname, Records: slices.Clone(s.Records), TTL: s.TTL})
	}
	if d.Changed != nil && d.Changed(changes) != nil {
		d.detail(w, http.StatusServiceUnavailable)
		return
	}
	for _, s := range asked {
		d.keep(zone, Set{Subname: *s.Subname, Type: s.Type, TTL: s.TTL, Records: s.Records})
	}
	d.changes = append(d.changes, changes)
	d.answer(w, http.StatusOK, []any{})
}
