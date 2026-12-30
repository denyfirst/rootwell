package route53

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

// The examples Amazon publishes for Signature Version 4.
func TestSignatureIsAmazons(t *testing.T) {
	t.Parallel()
	const id, key = "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	at := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	for _, c := range []struct{ service, method, address, kind, signed, signature, body string }{
		{"service", "POST", "https://example.amazonaws.com/", "application/x-www-form-urlencoded",
			"content-type;host;x-amz-date", "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a", "Param1=value1"},
		{"iam", "GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", "application/x-www-form-urlencoded; charset=utf-8",
			"content-type;host;x-amz-date", "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7", ""},
		{"service", "GET", "https://example.amazonaws.com/", "", "host;x-amz-date", "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31", ""},
		{"service", "POST", "https://example.amazonaws.com/", "", "host;x-amz-date", "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b", ""},
	} {
		req, err := http.NewRequest(c.method, c.address, nil)
		if err != nil {
			t.Fatal(err)
		}
		if c.kind != "" {
			req.Header.Set("Content-Type", c.kind)
		}
		sign(req, []byte(c.body), c.service, id, key, at.In(time.FixedZone("elsewhere", 4*3600)))
		want := "AWS4-HMAC-SHA256 Credential=" + id + "/20150830/us-east-1/" + c.service + "/aws4_request, SignedHeaders=" + c.signed + ", Signature=" + c.signature
		if got := req.Header.Get("Authorization"); got != want {
			t.Errorf("%s %s:\n%s, not\n%s", c.method, c.address, got, want)
		}
	}
}

func TestRoute53KeyIsHeldToProofs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for what, c := range map[string]struct {
		may          func(action, name, kind string) bool
		grants, zone error
	}{
		"proofs at the record":  {proofsAt(record), nil, nil},
		"another record":        {proofsAt("_acme-challenge.www.example.com"), nil, dnsplace.ErrElsewhere},
		"every text":            {func(_, _, kind string) bool { return kind == "TXT" }, dnsplace.ErrWide, dnsplace.ErrWide},
		"every address":         {func(_, _, kind string) bool { return kind == "A" }, dnsplace.ErrWide, dnsplace.ErrWide},
		"the record's address":  {func(_, name, _ string) bool { return name == record }, nil, dnsplace.ErrWide},
		"everything":            {func(string, string, string) bool { return true }, dnsplace.ErrWide, dnsplace.ErrWide},
		"nothing but to read":   {proofsAt(), nil, dnsplace.ErrElsewhere},
		"all that ends in name": {func(_, name, kind string) bool { return kind == "TXT" && strings.HasSuffix(name, "."+zone) }, dnsplace.ErrWide, dnsplace.ErrWide},
	} {
		a, client := start(t, c.may)
		a.set(record, kept{300, []string{text(others)}, ""})
		p := dnsplace.Hold(client)
		if grants, err := p.Grants(ctx); !errors.Is(err, c.grants) || err == nil && !slices.Equal(grants, []dnsplace.Grant{{Zone: zone}}) {
			t.Errorf("a key for %s: %v %v", what, grants, err)
		}
		if got, err := p.Zone(ctx, record); !errors.Is(err, c.zone) || err == nil && got != zone {
			t.Errorf("a key for %s at the record: %q %v", what, got, err)
		}
		if len(a.batches) != 0 || !slices.Equal(a.shown(record).values, []string{text(others)}) {
			t.Errorf("a key for %s: asking changed something: %q", what, a.batches)
		}
	}

	a, client := start(t, proofsAt(record))
	a.name, a.private = "example.com", true
	if _, err := dnsplace.Hold(client).Grants(ctx); !errors.Is(err, dnsplace.ErrPrivate) {
		t.Errorf("a zone the internet does not see: %v", err)
	}
	a.private, a.reads = false, false
	if _, err := dnsplace.Hold(client).Grants(ctx); !errors.Is(err, dnsplace.ErrElsewhere) {
		t.Errorf("a key that may not read: %v", err)
	}
	a.reads, a.name = true, `exa\040mple.com`
	if _, err := dnsplace.Hold(client).Grants(ctx); !errors.Is(err, dnsplace.ErrAnswer) {
		t.Errorf("a zone with a name of its own kind: %v", err)
	}
	a.name = "EXAMPLE.com"
	if g, err := dnsplace.Hold(client).Grants(ctx); err != nil || g[0].Zone != zone {
		t.Errorf("a zone in capitals: %v %v", g, err)
	}
}

func TestRoute53ChangesOnlyItsOwnValues(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const second = "_acme-challenge.www.example.com"
	a, client := start(t, proofsAt(record, second))
	a.set("_dmarc.example.com", kept{300, []string{text("v=DMARC1; p=none")}, ""})
	a.set(record, kept{300, []string{text(others)}, ""})
	p := dnsplace.Hold(client)
	for _, step := range []struct {
		do     func(context.Context, string, []dnsplace.Proof) error
		proofs []dnsplace.Proof
		first  kept
		second kept
		batch  string // "" when nothing is sent
	}{
		{p.Add, []dnsplace.Proof{proof(record, proof1), proof(second, proof1), proof(record, proof2)},
			kept{300, []string{text(others), text(proof1), text(proof2)}, ""}, kept{60, []string{text(proof1)}, ""},
			"DELETE " + record + " TXT, CREATE " + record + " TXT, CREATE " + second + " TXT"},
		{p.Add, []dnsplace.Proof{proof(record, proof2), proof(second, proof1)},
			kept{300, []string{text(others), text(proof1), text(proof2)}, ""}, kept{60, []string{text(proof1)}, ""}, ""},
		{p.Remove, []dnsplace.Proof{proof(record, proof1), proof(second, proof2)},
			kept{300, []string{text(others), text(proof2)}, ""}, kept{60, []string{text(proof1)}, ""},
			"DELETE " + record + " TXT, CREATE " + record + " TXT"},
		{p.Remove, []dnsplace.Proof{proof(record, proof1), proof(record, proof2), proof(second, proof1)},
			kept{300, []string{text(others)}, ""}, kept{},
			"DELETE " + record + " TXT, CREATE " + record + " TXT, DELETE " + second + " TXT"},
		{p.Remove, []dnsplace.Proof{proof(second, proof1)}, kept{300, []string{text(others)}, ""}, kept{}, ""},
	} {
		a.batches = nil
		if err := step.do(ctx, zone, step.proofs); err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(a.shown(record), a.shown(second)); got != fmt.Sprint(step.first, step.second) {
			t.Errorf("after %v there is %s", step.proofs, got)
		}
		if got := strings.Join(a.batches, "; "); got != step.batch {
			t.Errorf("after %v changed was %q, not %q", step.proofs, got, step.batch)
		}
	}
	// A set of another kind at the record is none of ours.
	delete(a.sets, record+" TXT")
	a.sets[record+" ZZZ"] = kept{300, []string{"1 2 3"}, ""}
	if err := p.Add(ctx, zone, []dnsplace.Proof{proof(record, proof1)}); err != nil || a.shown(record).ttl != 60 || len(a.sets[record+" ZZZ"].values) != 1 {
		t.Errorf("beside a set of another kind: %v, there is %v", err, a.shown(record))
	}
	if got := a.shown("_dmarc.example.com"); got.values[0] != text("v=DMARC1; p=none") {
		t.Errorf("a record beside them is %v", got)
	}

	// Every name of the largest certificate goes in one batch.
	const own = "_acme-challenge.proofs.example.com"
	b, big := start(t, func(string, string, string) bool { return true })
	b.name = own
	var many []dnsplace.Proof
	for i := range dnsname.MaxNames {
		many = append(many, proof(fmt.Sprintf("n%d.example.org.%s", i, own), proof1))
	}
	if err := dnsplace.Hold(big).Add(ctx, own, many); err != nil || len(b.batches) != 1 || len(b.sets) != dnsname.MaxNames {
		t.Errorf("%d names: %v, %d batches, %d sets", len(many), err, len(b.batches), len(b.sets))
	}
}

// Amazon keeps one set for a record. When another program changes it between the
// reading and the writing, its value stays.
func TestRoute53LosesNoValueOfAnother(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, times := range []int{1, 2, 3} {
		a, client := start(t, proofsAt(record))
		p := dnsplace.Hold(client)
		if _, err := p.Zone(ctx, record); err != nil {
			t.Fatal(err)
		}
		n := 0
		a.meddle(func(_ http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodPost && n < times {
				n++
				old := a.sets[record+" TXT"]
				a.sets[record+" TXT"] = kept{120, append(slices.Clone(old.values), text(fmt.Sprint("another", n))), ""}
			}
			return false
		})
		err := p.Add(ctx, zone, []dnsplace.Proof{proof(record, proof1)})
		got := a.shown(record).values
		if times < 3 && (err != nil || len(got) != times+1 || got[times] != text(proof1)) {
			t.Errorf("another came %d times: %q %v", times, got, err)
		}
		if times == 3 && (!errors.Is(err, dnsplace.ErrRefused) || len(got) != 3) {
			t.Errorf("another came every time: %q %v", got, err)
		}
	}
}

func TestRoute53LeavesSetsItCannotKeep(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for what, k := range map[string]struct {
		kept
		want error
	}{
		"one of several sets":  {kept{300, []string{text(others)}, "<SetIdentifier>west</SetIdentifier><Weight>3</Weight>"}, dnsplace.ErrRefused},
		"a name for something": {kept{300, []string{text(others)}, "<AliasTarget><DNSName>x.</DNSName></AliasTarget>"}, dnsplace.ErrRefused},
		"a set of nothing":     {kept{300, nil, ""}, dnsplace.ErrAnswer},
		"a time below nothing": {kept{-1, []string{text(others)}, ""}, dnsplace.ErrAnswer},
		"a time too long":      {kept{1 << 31, []string{text(others)}, ""}, dnsplace.ErrAnswer},
	} {
		a, client := start(t, proofsAt(record))
		a.set(record, k.kept)
		if err := dnsplace.Hold(client).Add(ctx, zone, []dnsplace.Proof{proof(record, proof1)}); !errors.Is(err, k.want) || len(a.batches) != 0 {
			t.Errorf("%s: %v, and changed was %q", what, err, a.batches)
		}
	}
}

func TestRoute53RefusalsAndFailures(t *testing.T) {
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
	late := func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Date", time.Now().Add(-6*time.Minute).UTC().Format(http.TimeFormat))
		refuse(w, 403, "SignatureDoesNotMatch")
		return true
	}
	for what, c := range map[string]struct {
		says func(http.ResponseWriter, *http.Request) bool
		want error
	}{
		"an unknown key":          {code(403, "InvalidClientTokenId"), dnsplace.ErrKey},
		"an ended key":            {code(403, "UnrecognizedClientException"), dnsplace.ErrKey},
		"a wrong secret":          {code(403, "SignatureDoesNotMatch"), dnsplace.ErrKey},
		"a clock six minutes off": {late, dnsplace.ErrClock},
		"no zone":                 {code(404, "NoSuchHostedZone"), dnsplace.ErrNoZone},
		"not that input":          {code(400, "InvalidInput"), dnsplace.ErrRefused},
		"busy for a while":        {code(400, "Throttling"), dnsplace.ErrBusy},
		"busy, in other words":    {code(400, "ThrottlingException"), dnsplace.ErrBusy},
		"the one before it":       {code(400, "PriorRequestNotComplete"), dnsplace.ErrBusy},
		"busy by its status":      {says(429, ""), dnsplace.ErrBusy},
		"a fault of its own":      {says(500, "words"), dnsplace.ErrDown},
		"out of order":            {code(503, "ServiceUnavailable"), dnsplace.ErrDown},
		"busy and out of order":   {code(503, "Throttling"), dnsplace.ErrDown},
		"something new":           {code(400, "SomethingNew"), dnsplace.ErrAnswer},
		"words":                   {says(400, "words"), dnsplace.ErrAnswer},
		"sent on":                 {says(302, ""), dnsplace.ErrAnswer},
		"no words":                {says(200, ""), dnsplace.ErrAnswer},
		"another message":         {says(200, "<Other/>"), dnsplace.ErrAnswer},
		"half a message":          {says(200, "<GetHostedZoneResponse><HostedZone>"), dnsplace.ErrAnswer},
		"no answer at all":        {func(http.ResponseWriter, *http.Request) bool { panic(http.ErrAbortHandler) }, dnsplace.ErrDown},
	} {
		a, client := start(t, proofsAt(record))
		client.now = time.Now
		a.meddle(c.says)
		if _, err := client.Name(ctx); !errors.Is(err, c.want) {
			t.Errorf("%s, asked for the zone: %v, not %v", what, err, c.want)
		}
		if _, err := client.read(ctx, record); !errors.Is(err, c.want) {
			t.Errorf("%s, asked for the set: %v, not %v", what, err, c.want)
		}
		if what == "no words" || what == "another message" || what == "half a message" {
			continue // nothing is read from the answer to a change that was made
		}
		if err := client.Change(ctx, []dnsplace.Set{{Record: record, Values: []string{proof1}}}, true); !errors.Is(err, c.want) {
			t.Errorf("%s, asked for a change: %v, not %v", what, err, c.want)
		}
		// Only a refusal of the right itself says that the key is narrow.
		if may, err := client.May(ctx, record, "TXT"); may || !errors.Is(err, c.want) {
			t.Errorf("%s, asked for the right: %v %v, not %v", what, may, err, c.want)
		}
	}
	for what, c := range map[string]struct {
		says func(http.ResponseWriter, *http.Request) bool
		may  bool
		want error
	}{
		"no right":               {code(403, "AccessDenied"), false, nil},
		"no right, as elsewhere": {code(403, "AccessDeniedException"), false, nil},
		"not there":              {code(400, "InvalidChangeBatch"), true, nil},
		"not there, in short":    {says(400, `<InvalidChangeBatch><Messages><Message>x</Message></Messages></InvalidChangeBatch>`), true, nil},
		"made":                   {says(200, "<ChangeResourceRecordSetsResponse/>"), false, dnsplace.ErrAnswer},
	} {
		a, client := start(t, proofsAt(record))
		a.meddle(c.says)
		if may, err := client.May(ctx, record, "TXT"); may != c.may || !errors.Is(err, c.want) {
			t.Errorf("%s: %v %v", what, may, err)
		}
	}

	// A wrong key, by itself and with a clock that is behind.
	a, client := start(t, proofsAt(record))
	client.secret = "another-secret-of-nobody"
	if _, err := client.Name(ctx); !errors.Is(err, dnsplace.ErrKey) {
		t.Errorf("a wrong secret: %v", err)
	}
	client.secret, a.now = secret, time.Now().Add(-time.Hour)
	if _, err := client.Name(ctx); !errors.Is(err, dnsplace.ErrClock) {
		t.Errorf("a clock an hour behind: %v", err)
	}
	a.now = time.Now()
	client.at.ID = "Z000000000000"
	if _, err := client.Name(ctx); !errors.Is(err, dnsplace.ErrNoZone) {
		t.Errorf("another zone: %v", err)
	}
}

func TestRoute53WaitsForAMoment(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	a, client := start(t, proofsAt(record))
	var slept []time.Duration
	client.calls.Sleep = func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }
	n := 0
	a.meddle(func(w http.ResponseWriter, _ *http.Request) bool {
		if n++; n > 2 {
			return false
		}
		refuse(w, 400, "Throttling")
		return true
	})
	if name, err := client.Name(ctx); err != nil || name != zone || !slices.Equal(slept, []time.Duration{2 * time.Second, 4 * time.Second}) {
		t.Errorf("%q %v after %v", name, err, slept)
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if _, err := client.Name(stopped); !errors.Is(err, context.Canceled) {
		t.Errorf("after the stop: %v", err)
	}
}

func TestRoute53TakesOnlyWhatItCanSend(t *testing.T) {
	t.Parallel()
	good := Zone{ID: hosted, AccessKey: access}
	for what, c := range map[string]struct {
		endpoint string
		zone     Zone
		secret   string
	}{
		"no TLS":               {"http://route53.amazonaws.com/2013-04-01/", good, secret},
		"no host":              {"https:///2013-04-01/", good, secret},
		"no slash":             {"https://route53.amazonaws.com/2013-04-01", good, secret},
		"a name in it":         {"https://me@route53.amazonaws.com/2013-04-01/", good, secret},
		"a question in it":     {Endpoint + "?a=b", good, secret},
		"no zone":              {Endpoint, Zone{AccessKey: access}, secret},
		"a zone's short ID":    {Endpoint, Zone{ID: "Z", AccessKey: access}, secret},
		"a zone's long ID":     {Endpoint, Zone{ID: "Z" + strings.Repeat("A", 32), AccessKey: access}, secret},
		"a zone's path":        {Endpoint, Zone{ID: "Z1/../Z2", AccessKey: access}, secret},
		"a zone in small":      {Endpoint, Zone{ID: "z1pa6795ukmfr9", AccessKey: access}, secret},
		"a zone half in small": {Endpoint, Zone{ID: "Z1pa6795ukmfr9", AccessKey: access}, secret},
		"a key in small":       {Endpoint, Zone{ID: hosted, AccessKey: strings.ToLower(access)}, secret},
		"another thing's ID":   {Endpoint, Zone{ID: "C1PA6795UKMFR9", AccessKey: access}, secret},
		"no key":               {Endpoint, Zone{ID: hosted}, secret},
		"a short key":          {Endpoint, Zone{ID: hosted, AccessKey: "AKIA00000000000"}, secret},
		"a long key":           {Endpoint, Zone{ID: hosted, AccessKey: strings.Repeat("A", 129)}, secret},
		"a key for some time":  {Endpoint, Zone{ID: hosted, AccessKey: "ASIA0000000000000000"}, secret},
		"a key with a comma":   {Endpoint, Zone{ID: hosted, AccessKey: access + ",a"}, secret},
		"no secret":            {Endpoint, good, ""},
		"a short secret":       {Endpoint, good, secret[:15]},
		"a long secret":        {Endpoint, good, strings.Repeat("a", 129)},
		"a secret with words":  {Endpoint, good, "aaaaaaaa aaaaaaaa"},
		"a secret with a line": {Endpoint, good, secret + "\n"},
	} {
		if p, err := NewAt(c.endpoint, c.zone, c.secret, &http.Client{}); !errors.Is(err, dnsplace.ErrInput) || p != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	if _, err := NewAt(Endpoint, good, secret, nil); !errors.Is(err, dnsplace.ErrInput) {
		t.Errorf("no client: %v", err)
	}
	if p, err := New(good, secret); err != nil || p == nil {
		t.Errorf("New: %v", err)
	}
	if Endpoint != "https://route53.amazonaws.com/2013-04-01/" {
		t.Error("it goes somewhere else")
	}
}

func FuzzRoute53Answer(f *testing.F) {
	f.Add(200, []byte(`<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>a.</Name></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>`))
	f.Add(200, []byte(`<GetHostedZoneResponse><HostedZone><Name>example.com.</Name></HostedZone></GetHostedZoneResponse>`))
	f.Add(403, []byte(`<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>`))
	f.Add(400, []byte(`<InvalidChangeBatch/>`))
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		if status < 200 || status > 599 {
			return
		}
		c, err := newClient(Endpoint, Zone{ID: hosted, AccessKey: access}, secret, &http.Client{Transport: said{status, body}})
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
