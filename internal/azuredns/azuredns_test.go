package azuredns

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/dnsplace"
)

const sub = "_acme-challenge.shop"

func TestAzureApplicationIsHeldToProofs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for what, c := range map[string]struct {
		may          func(action, kind, sub string) bool
		grants, zone error
	}{
		"proofs at the record": {proofsAt(sub), nil, nil},
		"another record":       {proofsAt("_acme-challenge.www"), nil, dnsplace.ErrElsewhere},
		"every text":           {func(_, kind, _ string) bool { return kind == "TXT" }, dnsplace.ErrWide, dnsplace.ErrWide},
		"every address":        {func(_, kind, _ string) bool { return kind == "A" }, dnsplace.ErrWide, dnsplace.ErrWide},
		"the whole record":     {func(_, _, at string) bool { return at == sub }, nil, dnsplace.ErrWide},
		"everything":           {func(string, string, string) bool { return true }, dnsplace.ErrWide, dnsplace.ErrWide},
		"nothing but to read":  {func(action, _, _ string) bool { return action == "read" }, nil, dnsplace.ErrElsewhere},
	} {
		for _, before := range []*kept{nil, {"mark-x", 300, [][]string{{others}}, ""}} {
			a, client := start(t, c.may)
			if before != nil {
				a.set(sub, *before)
			}
			was := a.shown(sub)
			p := dnsplace.Hold(client)
			if grants, err := p.Grants(ctx); !errors.Is(err, c.grants) || err == nil && !slices.Equal(grants, []dnsplace.Grant{{Zone: zone}}) {
				t.Errorf("a role for %s: %v %v", what, grants, err)
			}
			if got, err := p.Zone(ctx, record); !errors.Is(err, c.zone) || err == nil && got != zone {
				t.Errorf("a role for %s at the record: %q %v", what, got, err)
			}
			if len(a.writes) != 0 || a.shown(sub) != was || a.passes != 1 {
				t.Errorf("a role for %s: asking changed something: %q, with %d passes", what, a.writes, a.passes)
			}
		}
	}
}

func TestAzureChangesOnlyItsOwnValues(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	a, client := start(t, proofsAt(sub, "_acme-challenge"))
	a.set(sub, kept{"mark-x", 300, [][]string{{others[:4], others[4:]}}, `{"owner":"the mail team"}`})
	p := dnsplace.Hold(client)
	before := "300 [[" + others[:4] + " " + others[4:] + "]"
	const metadata, top = `]{"owner":"the mail team"}`, "_acme-challenge.example.com"
	for _, step := range []struct {
		do     func(context.Context, string, []dnsplace.Proof) error
		proofs []dnsplace.Proof
		first  string
		second string
		writes []string
	}{
		{p.Remove, []dnsplace.Proof{proof(top, proof1)}, before + metadata, "none", nil},
		{p.Add, []dnsplace.Proof{proof(record, proof1), proof(top, proof1), proof(record, proof2)},
			before + " [" + proof1 + "] [" + proof2 + "]" + metadata, "60 [[" + proof1 + "]]", []string{sub, "_acme-challenge"}},
		{p.Add, []dnsplace.Proof{proof(record, proof2), proof(top, proof1)},
			before + " [" + proof1 + "] [" + proof2 + "]" + metadata, "60 [[" + proof1 + "]]", nil},
		{p.Remove, []dnsplace.Proof{proof(record, proof1), proof(top, proof2)},
			before + " [" + proof2 + "]" + metadata, "60 [[" + proof1 + "]]", []string{sub}},
		// The last value goes, and the set stays, with the role that was given for it.
		{p.Remove, []dnsplace.Proof{proof(record, proof2), proof(top, proof1)}, before + metadata, "60 []", []string{sub, "_acme-challenge"}},
		{p.Add, []dnsplace.Proof{proof(top, proof2)}, before + metadata, "60 [[" + proof2 + "]]", []string{"_acme-challenge"}},
	} {
		a.writes = nil
		if err := step.do(ctx, zone, step.proofs); err != nil {
			t.Fatal(err)
		}
		if first, second := a.shown(sub), a.shown("_acme-challenge"); first != step.first || second != step.second {
			t.Errorf("after %v there is %s and %s", step.proofs, first, second)
		}
		if !slices.Equal(a.writes, step.writes) {
			t.Errorf("after %v written was %q, not %q", step.proofs, a.writes, step.writes)
		}
	}

	// A text in several strings is one value: here it is one of ours.
	a.set(sub, kept{"mark-y", 300, [][]string{{proof1[:9], proof1[9:]}, {others}}, ""})
	if err := p.Remove(ctx, zone, []dnsplace.Proof{proof(record, proof1)}); err != nil || a.shown(sub) != "300 [["+others+"]]" {
		t.Errorf("a proof in two strings: %v, there is %s", err, a.shown(sub))
	}

	// The top of a zone that is for proofs has a sign for its name.
	const own = "_acme-challenge.proofs.example.com"
	b, all := start(t, func(string, string, string) bool { return true }, own)
	q := dnsplace.Hold(all)
	if got, err := q.Zone(ctx, own); err != nil || got != own {
		t.Errorf("a zone for proofs: %q %v", got, err)
	}
	many := []dnsplace.Proof{proof(own, proof1)}
	for i := range dnsname.MaxNames - 1 {
		many = append(many, proof(fmt.Sprintf("n%d.example.org.%s", i, own), proof1))
	}
	if err := q.Add(ctx, own, many); err != nil || len(b.sets) != dnsname.MaxNames || b.shown("@") != "60 [["+proof1+"]]" {
		t.Errorf("%d names: %v, %d sets", len(many), err, len(b.sets))
	}
}

func TestAzureLosesNoValueOfAnother(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, times := range []int{1, 2, 3} {
		for _, first := range []bool{true, false} {
			a, client := start(t, proofsAt(sub))
			if !first {
				a.set(sub, kept{"mark-x", 300, nil, ""})
			}
			n := 0
			a.interfere = func(_ http.ResponseWriter, r *http.Request) bool {
				if r.Method == http.MethodPut && strings.Contains(r.URL.Path, sub) && r.Header.Get("If-Match") != noMark && n < times {
					n++
					var texts [][]string
					if old := a.sets[zone+" TXT "+sub]; old != nil {
						texts = old.texts
					}
					a.sets[zone+" TXT "+sub] = &kept{fmt.Sprint("another-", n), 120, append(slices.Clone(texts), []string{fmt.Sprint("another", n)}), ""}
				}
				return false
			}
			err := dnsplace.Hold(client).Add(ctx, zone, []dnsplace.Proof{proof(record, proof1)})
			got := a.sets[zone+" TXT "+sub].texts
			if times < 3 && (err != nil || len(got) != times+1 || got[times][0] != proof1) {
				t.Errorf("another came %d times: %q %v", times, got, err)
			}
			if times == 3 && (!errors.Is(err, dnsplace.ErrRefused) || len(got) != 3) {
				t.Errorf("another came every time: %q %v", got, err)
			}
		}
	}
}

func TestAzureRefusalsAndFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	says := func(status int, body string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return true
		}
	}
	code := func(status int, code string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, _ *http.Request) bool { refuse(w, status, code); return true }
	}
	for what, c := range map[string]struct {
		says func(http.ResponseWriter, *http.Request) bool
		want error
	}{
		"a pass that ended":  {code(401, "ExpiredAuthenticationToken"), dnsplace.ErrKey},
		"no such group":      {code(404, "ResourceGroupNotFound"), dnsplace.ErrNoZone},
		"no such account":    {code(404, "SubscriptionNotFound"), dnsplace.ErrNoZone},
		"no such account ID": {code(404, "InvalidSubscriptionId"), dnsplace.ErrNoZone},
		"no such zone":       {code(404, "ParentResourceNotFound"), dnsplace.ErrNoZone},
		"not that input":     {code(400, "BadRequest"), dnsplace.ErrRefused},
		"a lock":             {code(409, "ScopeLocked"), dnsplace.ErrRefused},
		"busy":               {says(429, ""), dnsplace.ErrBusy},
		"a fault of its own": {says(500, "words"), dnsplace.ErrDown},
		"sent on":            {says(302, ""), dnsplace.ErrAnswer},
		"nothing":            {says(204, ""), dnsplace.ErrAnswer},
		"accepted for later": {says(202, ""), dnsplace.ErrAnswer},
		"no answer at all":   {func(http.ResponseWriter, *http.Request) bool { panic(http.ErrAbortHandler) }, dnsplace.ErrDown},
	} {
		a, client := start(t, proofsAt(sub))
		a.interfere = c.says
		if err := client.Change(ctx, []dnsplace.Set{{Record: record, Values: []string{proof1}}}, true); !errors.Is(err, c.want) {
			t.Errorf("%s, asked for a change: %v, not %v", what, err, c.want)
		}
		if may, err := client.May(ctx, record, "TXT"); may || !errors.Is(err, c.want) {
			t.Errorf("%s, asked for the right: %v %v, not %v", what, may, err, c.want)
		}
	}
	// It is read, and writing it is refused.
	for status, want := range map[int]error{401: dnsplace.ErrKey, 403: dnsplace.ErrElsewhere, 404: dnsplace.ErrNoZone, 400: dnsplace.ErrRefused, 503: dnsplace.ErrDown, 204: dnsplace.ErrAnswer} {
		a, client := start(t, proofsAt(sub))
		a.interfere = func(w http.ResponseWriter, r *http.Request) bool {
			return r.Method == http.MethodPut && says(status, "")(w, r)
		}
		if err := client.Change(ctx, []dnsplace.Set{{Record: record, Values: []string{proof1}}}, true); !errors.Is(err, want) {
			t.Errorf("a write answered with %d: %v, not %v", status, err, want)
		}
	}
	for what, c := range map[string]struct {
		says func(http.ResponseWriter, *http.Request) bool
		may  bool
		want error
	}{
		"no right":         {code(403, "AuthorizationFailed"), false, nil},
		"another mark":     {code(412, "PreconditionFailed"), true, nil},
		"no such set":      {code(404, "NotFound"), true, nil},
		"written, somehow": {says(200, "{}"), false, dnsplace.ErrAnswer},
		"made, somehow":    {says(201, "{}"), false, dnsplace.ErrAnswer},
	} {
		a, client := start(t, proofsAt(sub))
		a.interfere = c.says
		if may, err := client.May(ctx, record, "TXT"); may != c.may || !errors.Is(err, c.want) {
			t.Errorf("%s: %v %v", what, may, err)
		}
	}
	for what, body := range map[string]string{
		"no words":          "",
		"another shape":     `{"etag":7}`,
		"no mark":           `{"properties":{"TTL":60,"TXTRecords":[]}}`,
		"a mark in lines":   `{"etag":"a\nb","properties":{"TTL":60,"TXTRecords":[]}}`,
		"no time to live":   `{"etag":"a","properties":{"TXTRecords":[]}}`,
		"half a set":        `{"etag":"a","properties":{"TTL":60,`,
		"texts of no shape": `{"etag":"a","properties":{"TTL":60,"TXTRecords":["words"]}}`,
	} {
		a, client := start(t, proofsAt(sub))
		a.interfere = func(w http.ResponseWriter, r *http.Request) bool {
			return r.Method == http.MethodGet && says(200, body)(w, r)
		}
		if err := client.Change(ctx, []dnsplace.Set{{Record: record, Values: []string{proof1}}}, true); !errors.Is(err, dnsplace.ErrAnswer) || len(a.writes) != 0 {
			t.Errorf("%s: %v, written was %q", what, err, a.writes)
		}
	}
	_, client := start(t, proofsAt(sub), "example.com")
	if _, _, err := client.do(ctx, http.MethodGet, "TXT", "_acme-challenge.example.org", "", nil, nil); !errors.Is(err, dnsplace.ErrInput) {
		t.Errorf("a record of another zone: %v", err)
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if _, err := client.May(stopped, record, "TXT"); !errors.Is(err, context.Canceled) {
		t.Errorf("after the stop: %v", err)
	}
}

func TestAzureLetsTheApplicationIn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, client := start(t, proofsAt(sub))
	client.secret = "another-secret-of-nobody"
	if _, err := client.May(ctx, record, "TXT"); !errors.Is(err, dnsplace.ErrKey) || client.pass != "" {
		t.Errorf("a wrong secret: %v", err)
	}
	for what, c := range map[string]struct {
		status int
		body   string
		want   error
	}{
		"good":                  {200, `{"token_type":"bearer","access_token":"a.b"}`, nil},
		"no such directory":     {400, `{"error":"invalid_request"}`, dnsplace.ErrKey},
		"no such application":   {401, ``, dnsplace.ErrKey},
		"forbidden":             {403, ``, dnsplace.ErrKey},
		"busy":                  {429, ``, dnsplace.ErrBusy},
		"down":                  {503, ``, dnsplace.ErrDown},
		"sent on":               {302, ``, dnsplace.ErrAnswer},
		"another kind of pass":  {200, `{"token_type":"MAC","access_token":"a.b"}`, dnsplace.ErrAnswer},
		"no pass":               {200, `{"token_type":"Bearer"}`, dnsplace.ErrAnswer},
		"a pass of lines":       {200, `{"token_type":"Bearer","access_token":"a\nX: b"}`, dnsplace.ErrAnswer},
		"a pass that is a book": {200, `{"token_type":"Bearer","access_token":"` + strings.Repeat("a", maxPass+1) + `"}`, dnsplace.ErrAnswer},
		"words":                 {200, `words`, dnsplace.ErrAnswer},
	} {
		login := loginOnly{c.status, c.body}
		client, err := newClient(Login, Manager, Zone{Tenant: tenant, App: app, ID: zoneID(zone)}, secret, &http.Client{Transport: login})
		if err != nil {
			t.Fatal(err)
		}
		client.calls.Sleep = func(context.Context, time.Duration) error { return nil }
		if err := client.enter(ctx); !errors.Is(err, c.want) || (client.pass == "a.b") != (err == nil) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

type loginOnly struct {
	status int
	body   string
}

func (l loginOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() != "https://login.microsoftonline.com/"+tenant+"/oauth2/v2.0/token" {
		return nil, fmt.Errorf("asked was %s", r.URL)
	}
	return said{l.status, []byte(l.body)}.answer(r), nil
}

func TestAzureTakesOnlyWhatItCanSend(t *testing.T) {
	t.Parallel()
	good := Zone{Tenant: tenant, App: app, ID: zoneID(zone)}
	id := func(id string) Zone { return Zone{Tenant: tenant, App: app, ID: id} }
	for what, c := range map[string]struct {
		login, manager string
		zone           Zone
		secret         string
	}{
		"no TLS to sign in":     {"http://login.microsoftonline.com/", Manager, good, secret},
		"no TLS to manage":      {Login, "http://management.azure.com/", good, secret},
		"no slash":              {"https://login.microsoftonline.com", Manager, good, secret},
		"a name in it":          {Login, "https://me@management.azure.com/", good, secret},
		"no directory":          {Login, Manager, Zone{App: app, ID: good.ID}, secret},
		"a directory's name":    {Login, Manager, Zone{Tenant: "example.onmicrosoft.com", App: app, ID: good.ID}, secret},
		"a directory's path":    {Login, Manager, Zone{Tenant: tenant[:35] + "/", App: app, ID: good.ID}, secret},
		"no application":        {Login, Manager, Zone{Tenant: tenant, ID: good.ID}, secret},
		"an ID without lines":   {Login, Manager, Zone{Tenant: tenant, App: strings.ReplaceAll(app, "-", "0"), ID: good.ID}, secret},
		"no zone":               {Login, Manager, id(""), secret},
		"a zone's name":         {Login, Manager, id(zone), secret},
		"a private zone":        {Login, Manager, id(strings.Replace(good.ID, "dnszones", "privateDnsZones", 1)), secret},
		"a record":              {Login, Manager, id(good.ID + "/TXT/" + sub), secret},
		"no group":              {Login, Manager, id(strings.Replace(good.ID, "dns-group", "", 1)), secret},
		"a group that leaves":   {Login, Manager, id(strings.Replace(good.ID, "dns-group", "..", 1)), secret},
		"a group with a sign":   {Login, Manager, id(strings.Replace(good.ID, "dns-group", "a?b", 1)), secret},
		"a group with a space":  {Login, Manager, id(strings.Replace(good.ID, "dns-group", "a b", 1)), secret},
		"a long group":          {Login, Manager, id(strings.Replace(good.ID, "dns-group", strings.Repeat("a", 91), 1)), secret},
		"no subscription":       {Login, Manager, id(strings.Replace(good.ID, subscription, "main", 1)), secret},
		"another service":       {Login, Manager, id(strings.Replace(good.ID, "Microsoft.Network", "Microsoft.Compute", 1)), secret},
		"a zone that is no one": {Login, Manager, id(good.ID[:len(good.ID)-len(zone)] + "exa mple.com"), secret},
		"no secret":             {Login, Manager, good, ""},
		"a short secret":        {Login, Manager, good, secret[:15]},
		"a long secret":         {Login, Manager, good, strings.Repeat("a", 257)},
		"a secret with a line":  {Login, Manager, good, secret + "\n"},
	} {
		if p, err := NewAt(c.login, c.manager, c.zone, c.secret, &http.Client{}); !errors.Is(err, dnsplace.ErrInput) || p != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	if _, err := NewAt(Login, Manager, good, secret, nil); !errors.Is(err, dnsplace.ErrInput) {
		t.Errorf("no client: %v", err)
	}
	// Azure's own pages and tools write the same ID in several ways.
	for _, same := range []string{good.ID, strings.Replace(good.ID, "dnszones", "dnsZones", 1), strings.Replace(good.ID, "resourceGroups", "resourcegroups", 1),
		strings.ToUpper(good.ID), strings.Replace(good.ID, "dns-group", "Group_(of).one", 1)} {
		if p, err := New(id(same), secret); err != nil || p == nil {
			t.Errorf("%s: %v", same, err)
		} else if z, err := p.Zone(context.Background(), "www.example.org"); !errors.Is(err, dnsplace.ErrElsewhere) {
			t.Errorf("%s: %q %v", same, z, err)
		}
	}
	if Login != "https://login.microsoftonline.com/" || Manager != "https://management.azure.com/" {
		t.Error("it goes somewhere else")
	}
}

func FuzzAzureAnswer(f *testing.F) {
	f.Add(200, []byte(`{"etag":"a","properties":{"TTL":60,"TXTRecords":[{"value":["a","b"]}]}}`))
	f.Add(403, []byte(`{"error":{"code":"AuthorizationFailed"}}`))
	f.Add(404, []byte(`{"error":{"code":"NotFound"}}`))
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		if status < 200 || status > 599 {
			return
		}
		c, err := newClient(Login, Manager, Zone{Tenant: tenant, App: app, ID: zoneID(zone)}, secret, &http.Client{Transport: said{status, body}})
		if err != nil {
			t.Fatal(err)
		}
		c.calls.Sleep = func(context.Context, time.Duration) error { return nil }
		p := dnsplace.Hold(c)
		if got, err := p.Zone(context.Background(), record); err == nil {
			t.Errorf("one answer to everything, and the record is in %q", got)
		}
		_ = p.Remove(context.Background(), zone, []dnsplace.Proof{proof(record, proof1)})
	})
}
