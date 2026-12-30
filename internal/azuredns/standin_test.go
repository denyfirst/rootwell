package azuredns

import (
	"bytes"
	"context"
	"encoding/json"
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
	tenant       = "11111111-2222-3333-4444-555555555555"
	app          = "66666666-7777-8888-9999-000000000000"
	subscription = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	secret       = "secret~Of.The-StandIn_ForAzure000"
	pass         = "pass.of.an-hour"
	zone         = "example.com"
	record       = "_acme-challenge.shop.example.com"
	proof1       = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
	proof2       = "aaaXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
	others       = "somebody else's words"
)

func zoneID(name string) string {
	return "/subscriptions/" + subscription + "/resourceGroups/dns-group/providers/Microsoft.Network/dnszones/" + name
}

// azure is a stand-in for Azure's sign-in and its DNS, with one application. It
// answers what the connector uses, as Azure documents it, and is strict: a request it
// does not expect fails the test.
type azure struct {
	t   *testing.T
	srv *httptest.Server

	mu     sync.Mutex
	zones  []string
	sets   map[string]*kept // by zone, type and name
	marks  int
	may    func(action, kind, sub string) bool
	writes []string
	passes int
	// interfere may answer in Azure's place, or change something before it does.
	interfere func(w http.ResponseWriter, r *http.Request) bool
}

type kept struct {
	mark     string
	ttl      int64
	texts    [][]string
	metadata string
}

func start(t *testing.T, may func(action, kind, sub string) bool, zones ...string) (*azure, *client) {
	t.Helper()
	if zones == nil {
		zones = []string{zone}
	}
	a := &azure{t: t, zones: zones, sets: map[string]*kept{}, may: may}
	a.srv = httptest.NewTLSServer(a)
	t.Cleanup(a.srv.Close)
	c, err := newClient(a.srv.URL+"/", a.srv.URL+"/", Zone{Tenant: tenant, App: app, ID: zoneID(zones[0])}, secret, a.srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	c.calls.Sleep = func(context.Context, time.Duration) error { return nil }
	return a, c
}

// proofsAt lets the application read and write the TXT sets of subs alone.
func proofsAt(subs ...string) func(string, string, string) bool {
	return func(_, kind, sub string) bool { return kind == "TXT" && slices.Contains(subs, sub) }
}

func refuse(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"error":{"code":%q,"message":"words"}}`, code)
}

func (a *azure) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	if r.URL.Path == "/"+tenant+"/oauth2/v2.0/token" {
		a.enter(w, r, string(body))
		return
	}
	if strings.Contains(fmt.Sprint(r.Header, r.URL, string(body)), secret) {
		a.t.Error("the secret was sent to somebody else than the sign-in")
	}
	if a.interfere != nil && a.interfere(w, r) {
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+pass {
		refuse(w, 401, "InvalidAuthenticationToken")
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/subscriptions/"+subscription+"/resourceGroups/dns-group/providers/Microsoft.Network/dnsZones/")
	parts := strings.Split(path, "/")
	if !ok || len(parts) != 3 || r.URL.RawQuery != "api-version=2018-05-01" || r.Header.Get("User-Agent") != "Rootwell" {
		a.t.Errorf("not expected: %s %s", r.Method, r.URL)
		refuse(w, 400, "InvalidResourceType")
		return
	}
	in, kind, sub := parts[0], parts[1], parts[2]
	action := map[string]string{http.MethodGet: "read", http.MethodPut: "write"}[r.Method]
	switch {
	case action == "" || kind != "TXT" && kind != "A":
		a.t.Errorf("not expected: %s %s", r.Method, r.URL)
	case !a.may(action, kind, sub):
		refuse(w, 403, "AuthorizationFailed")
	case !slices.Contains(a.zones, in):
		refuse(w, 404, "ParentResourceNotFound")
	case action == "read":
		if s := a.sets[in+" "+kind+" "+sub]; s != nil {
			a.show(w, 200, sub, s)
		} else {
			refuse(w, 404, "NotFound")
		}
	default:
		a.write(w, r, in, kind, sub, body)
	}
}

func (a *azure) enter(w http.ResponseWriter, r *http.Request, body string) {
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		a.t.Errorf("not expected: %s %s", r.Method, r.URL)
	}
	if body != "client_id="+app+"&client_secret="+secret+"&grant_type=client_credentials&scope=https%3A%2F%2Fmanagement.azure.com%2F.default" {
		w.WriteHeader(401)
		_, _ = fmt.Fprint(w, `{"error":"invalid_client","error_description":"words","error_codes":[7000215]}`)
		return
	}
	a.passes++
	_, _ = fmt.Fprintf(w, `{"token_type":"Bearer","expires_in":3599,"ext_expires_in":3599,"access_token":%q}`, pass)
}

func (a *azure) write(w http.ResponseWriter, r *http.Request, in, kind, sub string, body []byte) {
	var got struct {
		Properties struct {
			TTL      int64             `json:"TTL"`
			Metadata map[string]string `json:"metadata"`
			Texts    []struct {
				Value []string `json:"value"`
			} `json:"TXTRecords"`
			Addresses []struct {
				Address string `json:"ipv4Address"`
			} `json:"ARecords"`
		} `json:"properties"`
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(&got); err != nil || got.Properties.TTL < 1 || (kind == "A") != (got.Properties.Addresses != nil) || r.Header.Get("Content-Type") != "application/json" {
		a.t.Errorf("a set that cannot be read: %v\n%s", err, body)
		refuse(w, 400, "BadRequest")
		return
	}
	at := in + " " + kind + " " + sub
	old := a.sets[at]
	match, none := r.Header.Get("If-Match"), r.Header.Get("If-None-Match")
	if match == "" && none != "*" || match != "" && none != "" {
		a.t.Errorf("a set was written over whatever is there: %q %q", match, none)
	}
	if match != "" && (old == nil || old.mark != match) || none != "" && old != nil {
		refuse(w, 412, "PreconditionFailed")
		return
	}
	a.marks++
	s := &kept{mark: fmt.Sprintf("mark-%d", a.marks), ttl: got.Properties.TTL}
	for _, v := range got.Properties.Texts {
		s.texts = append(s.texts, v.Value)
	}
	if got.Properties.Metadata != nil {
		m, _ := json.Marshal(got.Properties.Metadata)
		s.metadata = string(m)
	}
	a.sets[at] = s
	a.writes = append(a.writes, sub)
	a.show(w, map[bool]int{true: 201, false: 200}[old == nil], sub, s)
}

func (a *azure) show(w http.ResponseWriter, status int, sub string, s *kept) {
	texts := []map[string][]string{}
	for _, t := range s.texts {
		texts = append(texts, map[string][]string{"value": t})
	}
	properties := map[string]any{"fqdn": sub + "." + zone + ".", "TTL": s.ttl, "TXTRecords": texts, "provisioningState": "Succeeded", "targetResource": map[string]any{}}
	if s.metadata != "" {
		properties["metadata"] = json.RawMessage(s.metadata)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"id": "x", "name": sub, "type": "Microsoft.Network/dnszones/TXT", "etag": s.mark, "properties": properties})
}

func (a *azure) set(sub string, k kept) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sets[a.zones[0]+" TXT "+sub] = &k
}

func (a *azure) shown(sub string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := a.sets[a.zones[0]+" TXT "+sub]
	if k == nil {
		return "none"
	}
	return fmt.Sprint(k.ttl, k.texts, k.metadata)
}

func proof(record, value string) dnsplace.Proof { return dnsplace.Proof{Record: record, Value: value} }

// said answers every request alike, once the application is let in.
type said struct {
	status int
	body   []byte
}

func (s said) RoundTrip(r *http.Request) (*http.Response, error) {
	switch {
	case r.URL.Scheme != "https":
	case r.URL.Host == "login.microsoftonline.com":
		return said{200, []byte(`{"token_type":"Bearer","access_token":"` + pass + `"}`)}.answer(r), nil
	case r.URL.Host == "management.azure.com":
		return s.answer(r), nil
	}
	return nil, fmt.Errorf("asked was %s", r.URL)
}

func (s said) answer(r *http.Request) *http.Response {
	return &http.Response{StatusCode: s.status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(s.body)), Request: r}
}
