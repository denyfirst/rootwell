package route53

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/dnsplace"
)

const (
	hosted = "Z1PA6795UKMFR9"
	access = "AKIDEXAMPLEOFNOBODY1"
	secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	zone   = "example.com"
	record = "_acme-challenge.shop.example.com"
	proof1 = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
	proof2 = "aaaXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
	others = "somebody else's words"
)

// amazon is a stand-in for Route 53 with one hosted zone and one key. It answers what
// the connector uses, as Amazon documents it, and is strict: a request it does not
// expect fails the test.
type amazon struct {
	t   *testing.T
	srv *httptest.Server

	mu      sync.Mutex
	name    string
	private bool
	sets    map[string]kept // by name and type
	may     func(action, name, kind string) bool
	reads   bool // whether the key may read
	batches []string
	// interfere may answer in Amazon's place, or change something before it does.
	interfere func(w http.ResponseWriter, r *http.Request) bool
	now       time.Time
}

type kept struct {
	ttl    int64
	values []string
	extra  string // more elements of the set
}

func start(t *testing.T, may func(action, name, kind string) bool) (*amazon, *client) {
	t.Helper()
	a := &amazon{t: t, name: zone, sets: map[string]kept{}, may: may, reads: true, now: time.Now()}
	a.srv = httptest.NewTLSServer(a)
	t.Cleanup(a.srv.Close)
	c, err := newClient(a.srv.URL+"/2013-04-01/", Zone{ID: hosted, AccessKey: access}, secret, a.srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	c.calls.Sleep = func(context.Context, time.Duration) error { return nil }
	c.now = func() time.Time { return a.now }
	return a, c
}

// proofsAt lets a key write TXT records at names alone.
func proofsAt(names ...string) func(string, string, string) bool {
	return func(_, name, kind string) bool { return kind == "TXT" && slices.Contains(names, name) }
}

func refuse(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "text/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><ErrorResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><Error><Type>Sender</Type><Code>%s</Code><Message>words</Message></Error><RequestId>1</RequestId></ErrorResponse>`, code)
}

func (a *amazon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	if strings.Contains(fmt.Sprint(r.Header, r.URL, string(body)), secret) {
		a.t.Error("the secret itself was sent")
	}
	if a.interfere != nil && a.interfere(w, r) {
		return
	}
	// The signature is the one of this very request.
	again, _ := http.NewRequest(r.Method, "https://"+r.Host+r.URL.RequestURI(), bytes.NewReader(body))
	again.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	at, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil {
		a.t.Errorf("the date %q", r.Header.Get("X-Amz-Date"))
	}
	sign(again, body, "route53", access, secret, at)
	switch {
	case !strings.Contains(r.Header.Get("Authorization"), "Credential="+access+"/"):
		refuse(w, 403, "InvalidClientTokenId")
		return
	case again.Header.Get("Authorization") != r.Header.Get("Authorization"), time.Since(at).Abs() > 5*time.Minute:
		refuse(w, 403, "SignatureDoesNotMatch")
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/2013-04-01/hostedzone/")
	id, rest, _ := strings.Cut(path, "/")
	if !ok || r.Header.Get("User-Agent") != "Rootwell" {
		a.t.Errorf("not expected: %s %s", r.Method, r.URL)
	}
	switch {
	case id != hosted:
		refuse(w, 404, "NoSuchHostedZone")
	case r.Method == http.MethodGet && !a.reads:
		refuse(w, 403, "AccessDenied")
	case r.Method == http.MethodGet && rest == "" && r.URL.RawQuery == "":
		_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><GetHostedZoneResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><HostedZone><Id>/hostedzone/%s</Id><Name>%s.</Name><CallerReference>x</CallerReference><Config><PrivateZone>%v</PrivateZone></Config><ResourceRecordSetCount>2</ResourceRecordSetCount></HostedZone></GetHostedZoneResponse>`, hosted, a.name, a.private)
	case r.Method == http.MethodGet && rest == "rrset":
		a.list(w, r)
	case r.Method == http.MethodPost && rest == "rrset/" && r.URL.RawQuery == "" && r.Header.Get("Content-Type") == "application/xml":
		a.change(w, body)
	default:
		a.t.Errorf("not expected: %s %s", r.Method, r.URL)
		refuse(w, 400, "InvalidInput")
	}
}

func (a *amazon) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("maxitems") != "1" || q.Get("type") != "TXT" || q.Get("name") == "" || len(q) != 3 {
		a.t.Errorf("the list was asked for with %q", r.URL.RawQuery)
	}
	var names []string
	for name := range a.sets {
		if name >= q.Get("name")+" TXT" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var b strings.Builder
	if len(names) > 0 {
		name, kind, _ := strings.Cut(names[0], " ")
		s := a.sets[names[0]]
		fmt.Fprintf(&b, "<ResourceRecordSet><Name>%s.</Name><Type>%s</Type>%s<TTL>%d</TTL><ResourceRecords>", name, kind, s.extra, s.ttl)
		for _, v := range s.values {
			b.WriteString("<ResourceRecord><Value>")
			_ = xml.EscapeText(&b, []byte(v))
			b.WriteString("</Value></ResourceRecord>")
		}
		b.WriteString("</ResourceRecords></ResourceRecordSet>")
	}
	_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ResourceRecordSets>%s</ResourceRecordSets><IsTruncated>%v</IsTruncated><MaxItems>1</MaxItems></ListResourceRecordSetsResponse>`, b.String(), len(names) > 1)
}

// change makes all of a batch or nothing. It is read here by a reader of its own.
func (a *amazon) change(w http.ResponseWriter, body []byte) {
	var got struct {
		XMLName xml.Name `xml:"https://route53.amazonaws.com/doc/2013-04-01/ ChangeResourceRecordSetsRequest"`
		Batch   struct {
			Changes []struct {
				Action string `xml:"Action"`
				Set    struct {
					Name    string `xml:"Name"`
					Type    string `xml:"Type"`
					TTL     int64  `xml:"TTL"`
					Records []struct {
						Value string `xml:"Value"`
					} `xml:"ResourceRecords>ResourceRecord"`
				} `xml:"ResourceRecordSet"`
			} `xml:"Changes>Change"`
		} `xml:"ChangeBatch"`
	}
	if err := xml.Unmarshal(body, &got); err != nil || len(got.Batch.Changes) == 0 {
		a.t.Errorf("a batch that cannot be read: %v\n%s", err, body)
		refuse(w, 400, "InvalidInput")
		return
	}
	for _, c := range got.Batch.Changes {
		if !a.may(c.Action, c.Set.Name, c.Set.Type) {
			refuse(w, 403, "AccessDenied")
			return
		}
	}
	after := map[string]kept{}
	for k, v := range a.sets {
		after[k] = v
	}
	var batch []string
	for _, c := range got.Batch.Changes {
		var values []string
		for _, r := range c.Set.Records {
			values = append(values, r.Value)
		}
		at := c.Set.Name + " " + c.Set.Type
		old, there := after[at]
		switch {
		case c.Action == "DELETE" && there && old.ttl == c.Set.TTL && slices.Equal(old.values, values):
			delete(after, at)
		case c.Action == "CREATE" && !there && len(values) > 0:
			after[at] = kept{ttl: c.Set.TTL, values: values}
		default:
			w.WriteHeader(400)
			_, _ = fmt.Fprint(w, `<?xml version="1.0"?><InvalidChangeBatch xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><Messages><Message>words</Message></Messages><RequestId>1</RequestId></InvalidChangeBatch>`)
			return
		}
		batch = append(batch, c.Action+" "+at)
	}
	a.sets = after
	a.batches = append(a.batches, strings.Join(batch, ", "))
	_, _ = fmt.Fprint(w, `<?xml version="1.0"?><ChangeResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeInfo><Id>/change/C1</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>`)
}

func (a *amazon) set(name string, k kept) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sets[name+" TXT"] = k
}

func (a *amazon) shown(name string) kept {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sets[name+" TXT"]
}

func (a *amazon) meddle(f func(w http.ResponseWriter, r *http.Request) bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.interfere = f
}

func proof(record, value string) dnsplace.Proof { return dnsplace.Proof{Record: record, Value: value} }

// said answers every request alike.
type said struct {
	status int
	body   []byte
}

func (s said) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Host != "route53.amazonaws.com" || r.URL.Scheme != "https" {
		return nil, fmt.Errorf("asked was %s", r.URL)
	}
	return &http.Response{StatusCode: s.status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(s.body)), Request: r}, nil
}

func text(s string) string { return quoted(s).Value }
