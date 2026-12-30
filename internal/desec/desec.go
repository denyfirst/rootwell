// Package desec writes the records that prove a name at deSEC (https://desec.io),
// with a token that can do nothing else (ADR 0135).
//
// deSEC lets a token be limited to one record set, or to the TXT records of one
// zone, and lets it read its own limits. So a token that could do more is refused
// before it is used: one that can manage tokens could give itself any power, and
// one that writes by default, or anything but TXT, or in a zone that holds
// something else than proofs, could move a website or its mail.
//
// The client adds and removes only its own values, so another value in the same
// record set stays. It follows no redirect, sends the token to deSEC alone and
// over HTTPS, reads bounded answers, and never puts the token or anything deSEC
// sent into an error.
package desec

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/dnsname"
)

// Endpoint is deSEC's API.
const Endpoint = "https://desec.io/api/v1/"

const (
	// maxToken is the longest token taken. deSEC's are 28 characters.
	maxToken = 128
	// maxAnswer bounds every answer read.
	maxAnswer = 1 << 20
	// maxPolicies bounds the limits of one token that are looked at. Each names a
	// zone, and a zone is asked for what it holds.
	maxPolicies = 64
	// maxProofs bounds one change: every name of the largest certificate.
	maxProofs = dnsname.MaxNames
	// maxWait is the longest deSEC may ask to wait before a request is sent again,
	// and tries is how often one is sent. A longer wait is left to the caller.
	maxWait = 30 * time.Second
	tries   = 3
	// maxTTL is the longest time to live deSEC takes.
	maxTTL = 86400
)

// Refusals and failures. None holds the token or deSEC's own words.
var (
	// ErrInput is something the client does not send.
	ErrInput = errors.New("desec: invalid input")
	// ErrToken is a token deSEC refused: wrong, ended, or used from an address it
	// is not allowed from.
	ErrToken = errors.New("desec: the token was refused")
	// ErrTokenID is an ID that is not the token's own: deSEC shows a token only
	// its own limits.
	ErrTokenID = errors.New("desec: the ID is not the token's")
	// ErrManages is a token that can manage deSEC tokens.
	ErrManages = errors.New("desec: the token can manage tokens")
	// ErrOpen is a token that may write every record nothing else is said about,
	// as those made on deSEC's own pages may.
	ErrOpen = errors.New("desec: the token may write by default")
	// ErrWide is a token that may write something else than TXT records, or in
	// every zone.
	ErrWide = errors.New("desec: the token may write more than TXT records of one zone")
	// ErrUsed is a token that may write in a zone which holds something else than
	// proofs, at names that are not for proofs.
	ErrUsed = errors.New("desec: the zone the token may write in holds something else than proofs")
	// ErrElsewhere is a record the token may not write.
	ErrElsewhere = errors.New("desec: the token may not write this record")
	// ErrNoZone is a name that no zone of the account holds.
	ErrNoZone = errors.New("desec: no zone of the account holds the name")
	// ErrRefused is a change deSEC refused as invalid.
	ErrRefused = errors.New("desec: the change was refused")
	// ErrBusy is deSEC asking to wait longer than the client does. Wait says how
	// long.
	ErrBusy = errors.New("desec: deSEC asks to wait")
	// ErrAnswer is an answer that could not be read, or one that is not expected.
	ErrAnswer = errors.New("desec: the answer could not be read")
	// ErrDown is deSEC out of reach, or failing on its side.
	ErrDown = errors.New("desec: deSEC could not be reached")
)

// busy is ErrBusy with the wait deSEC asked for.
type busy struct{ wait time.Duration }

func (busy) Error() string { return ErrBusy.Error() }
func (busy) Unwrap() error { return ErrBusy }

// Wait is how long deSEC asked to wait, when err is ErrBusy and it said so.
func Wait(err error) time.Duration {
	var b busy
	if errors.As(err, &b) {
		return b.wait
	}
	return 0
}

// Proof is one value to be shown at one record.
type Proof struct {
	Record string // the record's name, inside the zone
	Value  string // dnsname.Proof takes it
}

// Grant is one thing a token may write: the TXT records at Record, or those
// anywhere in Zone when Record is empty.
type Grant struct {
	Zone   string
	Record string
}

// Client speaks to deSEC with one token.
type Client struct {
	endpoint *url.URL
	http     *http.Client
	id       string
	token    string
	sleep    func(context.Context, time.Duration) error
}

// New returns a client of deSEC with the token whose ID is id.
func New(id, token string) (*Client, error) {
	return NewAt(Endpoint, id, token, &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second,
			IdleConnTimeout: 30 * time.Second, MaxIdleConns: 2, MaxConnsPerHost: 2,
			MaxResponseHeaderBytes: 64 << 10, ForceAttemptHTTP2: true,
		},
	})
}

// NewAt returns a client of the API at endpoint. Tests alone use it, for a deSEC
// of their own; internal/architecture holds the program to New.
func NewAt(endpoint, id, token string, hc *http.Client) (*Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!strings.HasSuffix(u.Path, "/") || !ValidID(id) || !ValidToken(token) || hc == nil {
		return nil, ErrInput
	}
	own := *hc
	own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{endpoint: u, http: &own, id: id, token: token, sleep: sleep}, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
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
// write there.
func (c *Client) Zone(ctx context.Context, grants []Grant, record string) (string, error) {
	if !dnsname.Record(record) {
		return "", ErrInput
	}
	var zones []struct {
		Name string `json:"name"`
	}
	status, err := c.do(ctx, http.MethodGet, "domains/", url.Values{"owns_qname": {record}}, nil, &zones)
	switch {
	case err != nil:
		return "", err
	case status != http.StatusOK:
		return "", failure(status)
	case len(zones) == 0:
		return "", ErrNoZone
	case len(zones) > 1:
		return "", ErrAnswer
	}
	zone := zones[0].Name
	if _, ok := dnsname.Under(record, zone); !ok || !dnsname.Record(zone) {
		return "", ErrAnswer
	}
	if !slices.ContainsFunc(grants, func(g Grant) bool {
		return g.Zone == zone && (g.Record == "" || g.Record == record)
	}) {
		return "", ErrElsewhere
	}
	return zone, nil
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
	var sets []rrset
	shortest := 0
	for _, sub := range subs {
		set, found, err := c.read(ctx, zone, sub)
		if err != nil {
			return err
		}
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
		if !found {
			if shortest == 0 {
				if shortest, err = c.shortestTTL(ctx, zone); err != nil {
					return err
				}
			}
			set.TTL = shortest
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

// read returns the TXT record set at sub in zone, and whether there is one.
func (c *Client) read(ctx context.Context, zone, sub string) (rrset, bool, error) {
	at := sub
	if at == "" {
		at = "@"
	}
	set := rrset{Subname: &sub, Type: "TXT"}
	var got rrset
	status, err := c.do(ctx, http.MethodGet, "domains/"+zone+"/rrsets/"+at+"/TXT/", nil, nil, &got)
	switch {
	case err != nil:
		return set, false, err
	case status == http.StatusNotFound:
		return set, false, nil
	case status != http.StatusOK:
		return set, false, failure(status)
	case got.Subname == nil || *got.Subname != sub || got.Type != "TXT" || got.TTL < 1 || got.TTL > maxTTL || len(got.Records) == 0:
		return set, false, ErrAnswer
	}
	set.TTL, set.Records = got.TTL, got.Records
	return set, true, nil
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
// an answer of 200 into into. While deSEC answers 429 with a short wait, the
// request is sent again.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body []byte, into any) (int, error) {
	if !below(path) {
		return 0, ErrInput
	}
	// The endpoint ends in a slash and so does path, as deSEC needs.
	target := *c.endpoint
	target.Path += path
	target.RawPath = ""
	target.RawQuery = query.Encode()
	for try := 1; ; try++ {
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, target.String(), reader)
		if err != nil {
			return 0, ErrInput
		}
		req.Header.Set("Authorization", "Token "+c.token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "Rootwell")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := c.http.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, ErrDown
		}
		data, readErr := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
		_ = res.Body.Close()
		switch {
		case ctx.Err() != nil:
			return 0, ctx.Err()
		case readErr != nil:
			return 0, ErrDown
		case len(data) > maxAnswer:
			return 0, ErrAnswer
		}
		if res.StatusCode == http.StatusTooManyRequests {
			pause, ok := retryAfter(res.Header.Get("Retry-After"))
			if !ok || pause > maxWait || try >= tries {
				return 0, busy{pause}
			}
			if err := c.sleep(ctx, pause); err != nil {
				return 0, err
			}
			continue
		}
		if res.StatusCode == http.StatusOK && into != nil && json.Unmarshal(data, into) != nil {
			return 0, ErrAnswer
		}
		return res.StatusCode, nil
	}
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

// retryAfter reads a wait in whole seconds, as deSEC sends it.
func retryAfter(value string) (time.Duration, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n < 0 || n > 86400 {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}
