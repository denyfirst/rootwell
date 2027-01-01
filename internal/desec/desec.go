// Package desec writes the records that prove a name at deSEC (https://desec.io),
// with a token that can do nothing else (ADR 0135).
//
// deSEC lets a token be limited to one record set, or to the TXT records of one
// zone, and lets it read its own limits. So a token that could do more is refused
// before it is used: one that can manage tokens could give itself any power, and
// one that writes by default, or anything but TXT, or in a zone that holds
// something else than proofs, could move a website or its mail. deSEC does not show a
// token whether it may also make or delete domains. Those made on its pages may not,
// and to delete one takes the right to write all that is in it.
//
// The client adds and removes only its own values, so another value in the same
// record set stays. deSEC takes whole sets alone, and not on the condition that they
// are as they were read: what another program writes in the moment between is lost, so
// all are read at once, right before they are written. It follows no redirect, sends the token to deSEC alone and
// over HTTPS, reads bounded answers, and never puts the token or anything deSEC
// sent into an error.
package desec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/dnsplace"
)

// Endpoint is deSEC's API.
const Endpoint = "https://desec.io/api/v1/"

const (
	// maxToken is the longest token taken. deSEC's are 28 characters.
	maxToken = 128
	// maxPolicies bounds the limits of one token that are looked at. Each names a
	// zone, and a zone is asked for what it holds.
	maxPolicies = 64
	// maxProofs bounds one change: every name of the largest certificate.
	maxProofs = dnsname.MaxNames
	// maxTTL is the longest time to live deSEC takes.
	maxTTL = 86400
)

// Refusals and failures. Those every place has are dnsplace's. None holds the token
// or deSEC's own words.
var (
	ErrInput     = dnsplace.ErrInput
	ErrToken     = dnsplace.ErrKey
	ErrWide      = dnsplace.ErrWide
	ErrElsewhere = dnsplace.ErrElsewhere
	ErrNoZone    = dnsplace.ErrNoZone
	ErrRefused   = dnsplace.ErrRefused
	ErrBusy      = dnsplace.ErrBusy
	ErrAnswer    = dnsplace.ErrAnswer
	ErrDown      = dnsplace.ErrDown

	// ErrTokenID is an ID that is not the token's own: deSEC shows a token only
	// its own limits.
	ErrTokenID = errors.New("desec: the ID is not the token's")
	// ErrManages is a token that can manage deSEC tokens.
	ErrManages = errors.New("desec: the token can manage tokens")
	// ErrOpen is a token that may write every record nothing else is said about,
	// as those made on deSEC's own pages may.
	ErrOpen = errors.New("desec: the token may write by default")
	// ErrUsed is a token that may write in a zone which holds something else than
	// proofs, at names that are not for proofs.
	ErrUsed = errors.New("desec: the zone the token may write in holds something else than proofs")
)

// Proof is one value to be shown at one record.
type Proof = dnsplace.Proof

// Grant is one thing a token may write: the TXT records at Record, or those
// anywhere in Zone when Record is empty.
type Grant = dnsplace.Grant

// Client speaks to deSEC with one token.
type Client struct {
	endpoint *url.URL
	calls    *dnsplace.Calls
	id       string
	token    string
	// domains are the account's, once they were asked for. They are nil where deSEC has
	// more than it lists at once.
	domains []string
	listed  bool
}

// New returns a client of deSEC with the token whose ID is id.
func New(id, token string) (*Client, error) {
	return NewAt(Endpoint, id, token, dnsplace.HTTP())
}

// NewAt returns a client of the API at endpoint. Tests alone use it, for a deSEC
// of their own; internal/architecture holds the program to New.
func NewAt(endpoint, id, token string, hc *http.Client) (*Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!strings.HasSuffix(u.Path, "/") || !ValidID(id) || !ValidToken(token) || hc == nil {
		return nil, ErrInput
	}
	return &Client{endpoint: u, calls: dnsplace.Through(hc), id: id, token: token}, nil
}

// ValidID reports whether id is a token's ID as deSEC writes it: a UUID in small
// letters. It goes into an address as it is.
func ValidID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ValidToken reports whether token can be sent: printable ASCII without a space,
// so it cannot leave the header it travels in.
func ValidToken(token string) bool {
	if token == "" || len(token) > maxToken {
		return false
	}
	for i := range len(token) {
		if token[i] <= ' ' || token[i] > '~' {
			return false
		}
	}
	return true
}

// policy is one of a token's limits, as deSEC lists them. A field left null
// matches every value.
type policy struct {
	Domain    *string `json:"domain"`
	Subname   *string `json:"subname"`
	Type      *string `json:"type"`
	PermWrite *bool   `json:"perm_write"`
}

// Grants returns what the token may write, and refuses one that may write more
// than proofs. Nothing is written.
func (c *Client) Grants(ctx context.Context) ([]Grant, error) {
	// deSEC lists tokens only to one that can manage them, and answers 403 to
	// every other.
	switch status, err := c.do(ctx, http.MethodGet, "auth/tokens/", nil, nil, nil); {
	case err != nil:
		return nil, err
	case status == http.StatusOK:
		return nil, ErrManages
	case status != http.StatusForbidden:
		return nil, failure(status)
	}
	var policies []policy
	status, err := c.do(ctx, http.MethodGet, "auth/tokens/"+c.id+"/policies/rrsets/", nil, nil, &policies)
	switch {
	case err != nil:
		return nil, err
	case status == http.StatusForbidden || status == http.StatusNotFound:
		return nil, ErrTokenID
	case status != http.StatusOK:
		return nil, failure(status)
	case len(policies) > maxPolicies:
		return nil, ErrWide
	}
	var grants []Grant
	defaults := 0
	for _, p := range policies {
		if p.PermWrite == nil {
			return nil, ErrAnswer
		}
		if p.Domain == nil && p.Subname == nil && p.Type == nil {
			defaults++
			if *p.PermWrite {
				return nil, ErrOpen
			}
			continue
		}
		if !*p.PermWrite {
			continue
		}
		if p.Domain == nil || p.Type == nil || *p.Type != "TXT" {
			return nil, ErrWide
		}
		grant := Grant{Zone: *p.Domain}
		if !dnsname.Record(grant.Zone) {
			return nil, ErrAnswer
		}
		if p.Subname != nil {
			// A wildcard's own records are not proofs: they would answer for
			// every name of the zone.
			if grant.Record = join(*p.Subname, grant.Zone); !dnsname.Record(grant.Record) {
				return nil, ErrWide
			}
		}
		grants = append(grants, grant)
	}
	switch {
	case defaults == 0:
		// deSEC takes no other limit before the default one: a token without it
		// has none, and may write everything.
		return nil, ErrOpen
	case defaults > 1:
		return nil, ErrAnswer
	case len(grants) == 0:
		return nil, ErrElsewhere
	}
	seen := map[string]bool{}
	for _, g := range grants {
		if sub, _ := dnsname.Under(g.Record, g.Zone); g.Record != "" && dnsname.IsChallenge(sub) || seen[g.Zone] {
			continue
		}
		seen[g.Zone] = true
		if err := c.onlyProofs(ctx, g.Zone); err != nil {
			return nil, err
		}
	}
	return grants, nil
}

// ownTypes are the types a zone has of its own at its top, whatever it is for.
var ownTypes = []string{"NS", "SOA", "CAA", "DNSKEY", "DS", "CDS", "CDNSKEY"}

// onlyProofs refuses a zone that holds anything else than proofs: a TXT record
// elsewhere can speak for a mail server or a whole domain.
func (c *Client) onlyProofs(ctx context.Context, zone string) error {
	var sets []rrset
	status, err := c.do(ctx, http.MethodGet, "domains/"+zone+"/rrsets/", nil, nil, &sets)
	switch {
	case err != nil:
		return err
	case status == http.StatusNotFound:
		return ErrNoZone
	case status == http.StatusBadRequest:
		// More than fits one answer. Proofs go when they were used, so a zone
		// for them never holds so many.
		return ErrUsed
	case status != http.StatusOK:
		return failure(status)
	}
	for _, s := range sets {
		if s.Subname == nil || s.Type == "" {
			return ErrAnswer
		}
		if *s.Subname == "" && slices.Contains(ownTypes, s.Type) {
			continue
		}
		if s.Type != "TXT" || slices.ContainsFunc(s.Records, func(r string) bool {
			value, ok := strings.CutPrefix(r, `"`)
			value, end := strings.CutSuffix(value, `"`)
			return !ok || !end || !dnsname.Proof(value)
		}) {
			return ErrUsed
		}
	}
	return nil
}

// Zone returns the account's zone that holds record, when grants let the token
// write there. deSEC lets few questions through in a minute, so it is not asked about a
// record no grant is for, and for its domains only once.
func (c *Client) Zone(ctx context.Context, grants []Grant, record string) (string, error) {
	if !dnsname.Record(record) {
		return "", ErrInput
	}
	if !slices.ContainsFunc(grants, func(g Grant) bool { return g.Holds(record) }) {
		return "", ErrElsewhere
	}
	zone, err := c.zoneOf(ctx, record)
	switch {
	case err != nil:
		return "", err
	case zone == "":
		return "", ErrNoZone
	case !slices.ContainsFunc(grants, func(g Grant) bool { return g.Zone == zone && g.Holds(record) }):
		return "", ErrElsewhere
	}
	return zone, nil
}

// zoneOf returns the account's zone that holds record, or "".
func (c *Client) zoneOf(ctx context.Context, record string) (string, error) {
	if !c.listed {
		names, status, err := c.names(ctx, nil)
		if err == nil && status != http.StatusOK && status != http.StatusBadRequest {
			err = failure(status)
		}
		if err != nil {
			return "", err
		}
		c.domains, c.listed = names, true
	}
	all := c.domains
	if all == nil { // too many for one answer: it is asked who holds this one
		names, status, err := c.names(ctx, url.Values{"owns_qname": {record}})
		switch {
		case err != nil:
			return "", err
		case status != http.StatusOK:
			return "", failure(status)
		case len(names) > 1:
			return "", ErrAnswer
		}
		all = names
	}
	zone := ""
	for _, name := range all {
		if _, in := dnsname.Under(record, name); in && len(name) > len(zone) {
			zone = name
		}
	}
	return zone, nil
}

// names are those of the account's domains that query is for, and nil when deSEC did
// not list any.
func (c *Client) names(ctx context.Context, query url.Values) ([]string, int, error) {
	var zones []struct {
		Name string `json:"name"`
	}
	status, err := c.do(ctx, http.MethodGet, "domains/", query, nil, &zones)
	if err != nil || status != http.StatusOK {
		return nil, status, err
	}
	names := []string{}
	for _, z := range zones {
		if dnsname.Record(z.Name) { // no other goes into an address
			names = append(names, z.Name)
		}
	}
	return names, status, nil
}

// rrset is a record set as deSEC writes and reads it.
type rrset struct {
	Subname *string  `json:"subname"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl,omitempty"`
	Records []string `json:"records"`
}

func quoted(value string) string { return `"` + value + `"` }

func join(sub, zone string) string {
	if sub == "" {
		return zone
	}
	return sub + "." + zone
}

// Add shows proofs in zone, in one change.
func (c *Client) Add(ctx context.Context, zone string, proofs []Proof) error {
	return c.change(ctx, zone, proofs, true)
}

// Remove takes proofs out of zone, in one change. One that is not there is no
// error, and a record set goes with its last value.
func (c *Client) Remove(ctx context.Context, zone string, proofs []Proof) error {
	return c.change(ctx, zone, proofs, false)
}

func (c *Client) change(ctx context.Context, zone string, proofs []Proof, add bool) error {
	if !dnsname.Record(zone) || len(proofs) == 0 || len(proofs) > maxProofs {
		return ErrInput
	}
	// A name and its wildcard are proven at one record, by two values.
	var subs []string
	values := map[string][]string{}
	for _, p := range proofs {
		sub, ok := dnsname.Under(p.Record, zone)
		if !ok || !dnsname.Record(p.Record) || !dnsname.Proof(p.Value) {
			return ErrInput
		}
		if values[sub] == nil {
			subs = append(subs, sub)
		}
		values[sub] = append(values[sub], quoted(p.Value))
	}
	shortest := 0
	if add {
		var err error
		if shortest, err = c.shortestTTL(ctx, zone); err != nil {
			return err
		}
	}
	// Nothing is asked between this and the change.
	there, err := c.read(ctx, zone, subs)
	if err != nil {
		return err
	}
	var sets []rrset
	for _, sub := range subs {
		set := there[sub]
		after, changed := slices.Clone(set.Records), false
		for _, v := range values[sub] {
			switch at := slices.Index(after, v); {
			case add && at < 0:
				after, changed = append(after, v), true
			case !add && at >= 0:
				after, changed = slices.Delete(after, at, at+1), true
			}
		}
		if !changed {
			continue
		}
		if len(set.Records) == 0 {
			set = rrset{Subname: &sub, Type: "TXT", TTL: shortest}
		}
		set.Records = after // none left takes the set away
		sets = append(sets, set)
	}
	if len(sets) == 0 {
		return nil
	}
	body, err := json.Marshal(sets)
	if err != nil {
		return ErrInput
	}
	status, err := c.do(ctx, http.MethodPatch, "domains/"+zone+"/rrsets/", nil, body, nil)
	switch {
	case err != nil:
		return err
	case status == http.StatusNotFound:
		return ErrNoZone
	case status == http.StatusForbidden:
		return ErrElsewhere
	case status == http.StatusOK:
		return nil
	}
	return failure(status)
}

// read returns the TXT record sets of zone at each of subs that has one.
func (c *Client) read(ctx context.Context, zone string, subs []string) (map[string]rrset, error) {
	there := map[string]rrset{}
	var all []rrset
	switch status, err := c.do(ctx, http.MethodGet, "domains/"+zone+"/rrsets/", url.Values{"type": {"TXT"}}, nil, &all); {
	case err != nil:
		return nil, err
	case status == http.StatusNotFound:
		return nil, ErrNoZone
	case status == http.StatusBadRequest: // too many for one answer
		for _, sub := range subs {
			set, found, err := c.readOne(ctx, zone, sub)
			if err != nil {
				return nil, err
			}
			if found {
				there[sub] = set
			}
		}
		return there, nil
	case status != http.StatusOK:
		return nil, failure(status)
	}
	for _, set := range all {
		switch {
		case set.Subname == nil || set.Type != "TXT":
			return nil, ErrAnswer
		case !slices.Contains(subs, *set.Subname):
			continue
		case !set.whole():
			return nil, ErrAnswer
		}
		there[*set.Subname] = set
	}
	return there, nil
}

// whole reports whether deSEC said all there is to say of a record set that is there.
func (s rrset) whole() bool { return s.TTL >= 1 && s.TTL <= maxTTL && len(s.Records) > 0 }

// readOne returns the TXT record set at sub in zone, and whether there is one.
func (c *Client) readOne(ctx context.Context, zone, sub string) (rrset, bool, error) {
	at := sub
	if at == "" {
		at = "@"
	}
	var got rrset
	status, err := c.do(ctx, http.MethodGet, "domains/"+zone+"/rrsets/"+at+"/TXT/", nil, nil, &got)
	switch {
	case err != nil:
		return rrset{}, false, err
	case status == http.StatusNotFound:
		return rrset{}, false, nil
	case status != http.StatusOK:
		return rrset{}, false, failure(status)
	case got.Subname == nil || *got.Subname != sub || got.Type != "TXT" || !got.whole():
		return rrset{}, false, ErrAnswer
	}
	return got, true, nil
}

// shortestTTL is the shortest time to live zone takes, so a proof that is gone is
// soon forgotten.
func (c *Client) shortestTTL(ctx context.Context, zone string) (int, error) {
	var z struct {
		Name    string `json:"name"`
		Minimum int    `json:"minimum_ttl"`
	}
	status, err := c.do(ctx, http.MethodGet, "domains/"+zone+"/", nil, nil, &z)
	switch {
	case err != nil:
		return 0, err
	case status == http.StatusNotFound:
		return 0, ErrNoZone
	case status != http.StatusOK:
		return 0, failure(status)
	case z.Name != zone || z.Minimum < 1 || z.Minimum > maxTTL:
		return 0, ErrAnswer
	}
	return z.Minimum, nil
}

// failure names what a status means.
func failure(status int) error {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return ErrToken
	case status == http.StatusBadRequest:
		return ErrRefused
	case status >= 500:
		return ErrDown
	}
	return ErrAnswer
}

// do sends one request below the endpoint, with body when there is one, and reads
// an answer of 200 into into.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body []byte, into any) (int, error) {
	if !below(path) {
		return 0, ErrInput
	}
	// The endpoint ends in a slash and so does path, as deSEC needs.
	target := *c.endpoint
	target.Path += path
	target.RawPath = ""
	target.RawQuery = query.Encode()
	a, err := c.calls.Do(ctx, func() (*http.Request, error) {
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, target.String(), reader)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Token "+c.token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "Rootwell")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	}, dnsplace.TooMany)
	if err != nil {
		return 0, err
	}
	if a.Status == http.StatusOK && into != nil && json.Unmarshal(a.Body, into) != nil {
		return 0, ErrAnswer
	}
	return a.Status, nil
}

// below reports whether path, relative and ending in a slash, stays below the
// endpoint as it is. The client builds its paths from names dnsname.Record took,
// so this refuses only a path that should never have been built.
func below(path string) bool {
	rest, ok := strings.CutSuffix(path, "/")
	if !ok || rest == "" {
		return false
	}
	for part := range strings.SplitSeq(rest, "/") {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, `?#%\`) {
			return false
		}
	}
	return true
}
