// Package route53 writes the records that prove a name at Amazon Route 53, in one
// hosted zone, with an access key that can do nothing else (ADR 0135).
//
// A policy at Amazon can limit a key to TXT records at names of its own choice.
// What a key may do cannot be asked, so internal/dnsplace finds out: Amazon looks at
// the rights first, and only then finds that what should be deleted is not there.
//
// Amazon keeps the values of one record as one set and changes a set as a whole. The
// client therefore names the set it read when it puts another in its place, and
// Amazon refuses that when somebody changed it meanwhile: no value of another
// program is lost.
package route53

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/dnsplace"
)

// Endpoint is Route 53's API, for every region but those in China and for the
// government of the United States.
const Endpoint = "https://route53.amazonaws.com/2013-04-01/"

const (
	// region and service are what a request to Endpoint is signed for.
	region  = "us-east-1"
	service = "route53"
	// namespace is that of every message.
	namespace = "https://route53.amazonaws.com/doc/2013-04-01/"
	// ttl is the time to live of a new record, so a proof that is gone is soon
	// forgotten.
	ttl = 60
	// maxTTL is the longest time to live there is.
	maxTTL = 1<<31 - 1
	// clocks is how far a clock may be off before Amazon refuses a signature: five
	// minutes.
	clocks = 5 * time.Minute
)

// Zone is a hosted zone, and the access key for it. It holds no secret.
type Zone struct {
	ID        string `json:"id"`         // of the hosted zone, such as Z1PA6795UKMFR9
	AccessKey string `json:"access_key"` // the key's ID, such as AKIAIOSFODNN7EXAMPLE
}

// Valid reports whether z can be asked for. A key that begins with ASIA lives for
// hours, and needs a token of its own beside it, so it is none for this.
func (z Zone) Valid() bool {
	return len(z.ID) > 1 && len(z.ID) <= 32 && z.ID[0] == 'Z' && capitals(z.ID) &&
		len(z.AccessKey) >= 16 && len(z.AccessKey) <= 128 && capitals(z.AccessKey) && !strings.HasPrefix(z.AccessKey, "ASIA")
}

func capitals(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return (r < 'A' || r > 'Z') && (r < '0' || r > '9') })
}

// ValidSecret reports whether secret can be an access key's.
func ValidSecret(secret string) bool {
	return len(secret) >= 16 && len(secret) <= 128 && !strings.ContainsFunc(secret, func(r rune) bool { return r <= ' ' || r > '~' })
}

type client struct {
	endpoint *url.URL
	calls    *dnsplace.Calls
	at       Zone
	secret   string
	now      func() time.Time
}

// New returns the place z, opened with the access key's secret.
func New(z Zone, secret string) (*dnsplace.Place, error) {
	return NewAt(Endpoint, z, secret, dnsplace.HTTP())
}

// NewAt returns the place z of the API at endpoint. Tests alone use it, for a Route
// 53 of their own; internal/architecture holds the program to New.
func NewAt(endpoint string, z Zone, secret string, hc *http.Client) (*dnsplace.Place, error) {
	c, err := newClient(endpoint, z, secret, hc)
	if err != nil {
		return nil, err
	}
	return dnsplace.Hold(c), nil
}

func newClient(endpoint string, z Zone, secret string, hc *http.Client) (*client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!strings.HasSuffix(u.Path, "/") || !z.Valid() || !ValidSecret(secret) || hc == nil {
		return nil, dnsplace.ErrInput
	}
	return &client{endpoint: u, calls: dnsplace.Through(hc), at: z, secret: secret, now: time.Now}, nil
}

// Name asks for the hosted zone's name. A zone that only a network of one's own at
// Amazon sees is refused.
func (c *client) Name(ctx context.Context) (string, error) {
	var got struct {
		XMLName xml.Name `xml:"GetHostedZoneResponse"`
		Name    string   `xml:"HostedZone>Name"`
		Private bool     `xml:"HostedZone>Config>PrivateZone"`
	}
	code, err := c.do(ctx, http.MethodGet, "", nil, nil, &got)
	switch {
	case err != nil:
		return "", err
	case code != "":
		return "", failure(code)
	case got.Private:
		return "", dnsplace.ErrPrivate
	}
	return plain(got.Name), nil
}

// plain is a name as Amazon writes it, in small letters and without the last dot.
// One with other characters than a proof's record has comes with escapes, and is not
// one of ours.
func plain(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

// change is one change of a record set. The fields stand in the order Amazon wants.
type change struct {
	Action string `xml:"Action"`
	Set    set    `xml:"ResourceRecordSet"`
}

type set struct {
	Name   string  `xml:"Name"`
	Type   string  `xml:"Type"`
	TTL    int64   `xml:"TTL"`
	Values []value `xml:"ResourceRecords>ResourceRecord"`
}

// value is a record's content as Amazon writes it: a text stands in quotes.
type value struct {
	Value string `xml:"Value"`
}

// quoted is the value of a TXT record that says text, which has no quote in it.
func quoted(text string) value { return value{`"` + text + `"`} }

type changes struct {
	XMLName   xml.Name `xml:"ChangeResourceRecordSetsRequest"`
	Namespace string   `xml:"xmlns,attr"`
	Changes   []change `xml:"ChangeBatch>Changes>Change"`
}

// send sends all of a batch, of which Amazon makes all or nothing. It returns the
// code of a refusal, or "".
func (c *client) send(ctx context.Context, batch []change) (string, error) {
	body, err := xml.Marshal(changes{Namespace: namespace, Changes: batch})
	if err != nil {
		return "", dnsplace.ErrInput
	}
	return c.do(ctx, http.MethodPost, "/rrset/", nil, body, nil)
}

// May asks to delete a record set that is not there.
func (c *client) May(ctx context.Context, name, kind string) (bool, error) {
	content := value{"192.0.2.1"} // an address that belongs to nobody (RFC 5737)
	if kind == "TXT" {
		content = quoted(dnsplace.Nobodys())
	}
	code, err := c.send(ctx, []change{{"DELETE", set{name, kind, maxTTL, []value{content}}}})
	switch {
	case err != nil:
		return false, err
	case denied(code):
		return false, nil
	case code == notThere:
		return true, nil
	case code == "":
		return false, dnsplace.ErrAnswer // it was there, against all odds, or nothing was looked at
	}
	return false, failure(code)
}

// Change reads each record's set and puts another in its place. When somebody else
// changed one in between, it begins anew.
func (c *client) Change(ctx context.Context, sets []dnsplace.Set, add bool) error {
	for range dnsplace.Tries {
		var batch []change
		for _, s := range sets {
			old, err := c.read(ctx, s.Record)
			if err != nil {
				return err
			}
			after := set{s.Record, "TXT", ttl, slices.Clone(old.Values)}
			if len(old.Values) > 0 {
				after.TTL = old.TTL
			}
			for _, v := range s.Values {
				at := slices.Index(after.Values, quoted(v))
				if add && at < 0 {
					after.Values = append(after.Values, quoted(v))
				} else if !add && at >= 0 {
					after.Values = slices.Delete(after.Values, at, at+1)
				}
			}
			if slices.Equal(after.Values, old.Values) {
				continue
			}
			if len(old.Values) > 0 {
				batch = append(batch, change{"DELETE", old})
			}
			if len(after.Values) > 0 {
				batch = append(batch, change{"CREATE", after})
			}
		}
		if len(batch) == 0 {
			return nil
		}
		code, err := c.send(ctx, batch)
		switch {
		case err != nil:
			return err
		case code == "":
			return nil
		case code != notThere:
			return failure(code)
		}
	}
	return dnsplace.ErrRefused
}

// read returns the TXT record set at record, without values when there is none.
func (c *client) read(ctx context.Context, record string) (set, error) {
	var got struct {
		XMLName xml.Name `xml:"ListResourceRecordSetsResponse"`
		Sets    []struct {
			set
			// Several sets at one name, chosen by where the question comes from, or a
			// name for something else at Amazon.
			Identifier string    `xml:"SetIdentifier"`
			Alias      *struct{} `xml:"AliasTarget"`
		} `xml:"ResourceRecordSets>ResourceRecordSet"`
	}
	// The list begins at this name and type, or after it when it is not there.
	code, err := c.do(ctx, http.MethodGet, "/rrset", url.Values{"name": {record}, "type": {"TXT"}, "maxitems": {"1"}}, nil, &got)
	switch {
	case err != nil:
		return set{}, err
	case code != "":
		return set{}, failure(code)
	case len(got.Sets) == 0 || plain(got.Sets[0].Name) != record || got.Sets[0].Type != "TXT":
		return set{}, nil
	}
	s := got.Sets[0]
	if s.Identifier != "" || s.Alias != nil {
		return set{}, dnsplace.ErrRefused
	}
	if s.TTL < 0 || s.TTL > maxTTL || len(s.Values) == 0 {
		return set{}, dnsplace.ErrAnswer
	}
	s.Name = record // as it is asked for, without Amazon's last dot
	return s.set, nil
}

// notThere is the code for a batch Amazon looked at and cannot make: what it names is
// not as it says.
const notThere = "InvalidChangeBatch"

// denied reports whether code says that the key is known and has no right to it.
func denied(code string) bool {
	return code == "AccessDenied" || code == "AccessDeniedException"
}

// failure names what a code means.
func failure(code string) error {
	switch code {
	case "AccessDenied", "AccessDeniedException":
		return dnsplace.ErrElsewhere
	case "NoSuchHostedZone":
		return dnsplace.ErrNoZone
	case notThere, "InvalidInput":
		return dnsplace.ErrRefused
	case codeKey:
		return dnsplace.ErrKey
	case codeClock:
		return dnsplace.ErrClock
	case codeDown:
		return dnsplace.ErrDown
	}
	return dnsplace.ErrAnswer
}

// Codes of our own, for answers that are told apart by their status.
const (
	codeKey   = "key"
	codeClock = "clock"
	codeDown  = "down"
	codeNone  = "none"
)

// problem reads the code of a refusal. Amazon sends it in one of two shapes.
func problem(a dnsplace.Answer, now time.Time) string {
	var got struct {
		XMLName xml.Name
		Code    string `xml:"Error>Code"`
	}
	if xml.Unmarshal(a.Body, &got) != nil {
		got.Code = ""
	}
	if got.XMLName.Local == notThere {
		return notThere
	}
	switch {
	case denied(got.Code), got.Code == "NoSuchHostedZone", got.Code == notThere, got.Code == "InvalidInput":
		return got.Code
	case a.Status >= 500:
		return codeDown
	case a.Status == http.StatusUnauthorized || a.Status == http.StatusForbidden:
		// Every other refusal of this kind is about the key itself or its signature,
		// and a signature is only as good as the clock.
		if at, err := http.ParseTime(a.Header.Get("Date")); err == nil && at.Sub(now).Abs() >= clocks-time.Minute {
			return codeClock
		}
		return codeKey
	}
	return codeNone
}

// asksToWait is for the two answers with which Route 53 wants a request later: too
// many of them, and one while the one before it is still being made.
func asksToWait(a dnsplace.Answer, try int) (time.Duration, bool) {
	if a.Status < 400 || a.Status >= 500 {
		return 0, false
	}
	var got struct {
		Code string `xml:"Error>Code"`
	}
	_ = xml.Unmarshal(a.Body, &got)
	switch {
	case a.Status == http.StatusTooManyRequests, got.Code == "Throttling", got.Code == "ThrottlingException", got.Code == "PriorRequestNotComplete":
		return time.Duration(try) * 2 * time.Second, true
	}
	return 0, false
}

// do sends one request about the hosted zone, signed, and reads an answer of 200
// into into. It returns the code of a refusal, or "".
func (c *client) do(ctx context.Context, method, path string, query url.Values, body []byte, into any) (string, error) {
	target := *c.endpoint
	target.Path += "hostedzone/" + c.at.ID + path
	target.RawPath = ""
	target.RawQuery = query.Encode() // sorted, and written as Amazon signs it: no value holds a space
	a, err := c.calls.Do(ctx, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "Rootwell")
		if body != nil {
			req.Header.Set("Content-Type", "application/xml")
		}
		sign(req, body, service, c.at.AccessKey, c.secret, c.now())
		return req, nil
	}, asksToWait)
	switch {
	case err != nil:
		return "", err
	case a.Status != http.StatusOK:
		return problem(a, c.now()), nil
	case into != nil && xml.Unmarshal(a.Body, into) != nil:
		return "", dnsplace.ErrAnswer
	}
	return "", nil
}

// sign signs req with Amazon's Signature Version 4: what is asked, of whom, and when.
// The secret itself is not sent.
func sign(req *http.Request, body []byte, service, accessKey, secret string, now time.Time) {
	at := now.UTC().Format("20060102T150405Z")
	req.Header.Set("X-Amz-Date", at)
	names, headers := "host;x-amz-date", "host:"+req.URL.Host+"\nx-amz-date:"+at+"\n"
	if kind := req.Header.Get("Content-Type"); kind != "" {
		names, headers = "content-type;"+names, "content-type:"+kind+"\n"+headers
	}
	hash := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	asked := strings.Join([]string{req.Method, req.URL.EscapedPath(), req.URL.RawQuery, headers, names, hash(body)}, "\n")
	scope := at[:8] + "/" + region + "/" + service + "/aws4_request"
	key := []byte("AWS4" + secret)
	for _, part := range []string{at[:8], region, service, "aws4_request"} {
		key = mac(key, part)
	}
	signature := hex.EncodeToString(mac(key, "AWS4-HMAC-SHA256\n"+at+"\n"+scope+"\n"+hash([]byte(asked))))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+", SignedHeaders="+names+", Signature="+signature)
}

func mac(key []byte, text string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(text)) // never fails
	return h.Sum(nil)
}
