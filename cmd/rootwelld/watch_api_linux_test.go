//go:build linux

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/denyfirst/rootwell/internal/alerts"
	"github.com/denyfirst/rootwell/internal/watchstore"
	"github.com/denyfirst/rootwell/internal/websitechain"
	"github.com/denyfirst/rootwell/internal/websiteprobe"
)

func watched(t *testing.T, e *testEnv, cookie *http.Cookie) []watchstore.Site {
	t.Helper()
	w := apiCall(e.g, "GET", "/api/watch", "", cookie, "", true)
	var out watchOutput
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("watch list: %d %s", w.Code, w.Body)
	}
	return out.Sites
}

func TestLinuxASiteIsWatchedInCheckFormAndStoppingNeedsAFreshCode(t *testing.T) {
	_, cookie, e := readyGate(t)
	if sites := watched(t, e, cookie); len(sites) != 0 {
		t.Fatalf("a new vault watches %v", sites)
	}
	if w := post(t, e, cookie, "/api/watch/add", map[string]any{"target": "https://Shop.Example:443"}); w.code != http.StatusCreated {
		t.Fatalf("watch: %d %s", w.code, w.body)
	}
	if w := post(t, e, cookie, "/api/watch/add", map[string]any{"target": "shop.example"}); w.code != http.StatusConflict {
		t.Fatalf("watched twice: %d %s", w.code, w.body)
	}
	if w := post(t, e, cookie, "/api/watch/add", map[string]any{"target": "intranet.lab:8443"}); w.code != http.StatusCreated {
		t.Fatalf("watch with a port: %d %s", w.code, w.body)
	}
	for _, bad := range []string{"localhost", "shop.example/path", "user@shop.example", "127.0.0.1", ""} {
		if w := post(t, e, cookie, "/api/watch/add", map[string]any{"target": bad}); w.code != http.StatusBadRequest {
			t.Fatalf("%q was watched: %d %s", bad, w.code, w.body)
		}
	}
	if sites := watched(t, e, cookie); len(sites) != 2 || sites[0].Target != "intranet.lab:8443" || sites[1].Target != "shop.example" {
		t.Fatalf("the list: %+v", sites)
	}
	if w := apiCall(e.g, "POST", "/api/watch/add", `{"target":"x.example"}`, cookie, "https://evil.invalid", true); w.Code != http.StatusForbidden {
		t.Fatalf("another site: %d", w.Code)
	}
	if w := apiCall(e.g, "POST", "/api/watch/add", `{"target":"x.example","extra":1}`, cookie, "https://"+localHost, true); w.Code != http.StatusBadRequest {
		t.Fatalf("an unknown field: %d", w.Code)
	}
	e.clock.add(freshLife)
	if w := post(t, e, cookie, "/api/watch/remove", map[string]any{"target": "shop.example"}); w.code != http.StatusPreconditionRequired {
		t.Fatalf("stop watching without a fresh code: %d %s", w.code, w.body)
	}
	fresh := apiCall(e.g, "POST", "/api/fresh", `{"code":"`+e.code(t)+`"}`, cookie, "https://"+localHost, true)
	if fresh.Code != http.StatusNoContent {
		t.Fatalf("fresh code: %d", fresh.Code)
	}
	cookie = sessionCookie(t, fresh)
	if w := post(t, e, cookie, "/api/watch/remove", map[string]any{"target": "shop.example"}); w.code != http.StatusNoContent {
		t.Fatalf("stop watching: %d %s", w.code, w.body)
	}
	if sites := watched(t, e, cookie); len(sites) != 1 {
		t.Fatalf("after stopping: %+v", sites)
	}
}

func TestLinuxWatchedSitesAreCheckedEverySixHoursAsWebsiteCheckDoes(t *testing.T) {
	g, cookie, e := readyGate(t)
	for _, target := range []string{"shop.example", "down.example"} {
		if w := post(t, e, cookie, "/api/watch/add", map[string]any{"target": target}); w.code != http.StatusCreated {
			t.Fatalf("watch %s: %d", target, w.code)
		}
	}
	leaf := "AA"
	var checked []string
	var last time.Time
	g.websiteCheck = func(ctx context.Context, target websiteprobe.Target, _ []*x509.Certificate, permit func() bool) (websitechain.Report, error) {
		if !permit() {
			t.Fatal("a watched check without permission")
		}
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > websiteprobe.Timeout+time.Second {
			t.Fatal("no deadline")
		}
		g.mu.Lock()
		busy, at := g.websiteBusy, g.websiteLast
		g.mu.Unlock()
		if !busy || (!last.IsZero() && at.Sub(last) < websiteGap) {
			t.Fatal("a watched check did not take Website check's turn")
		}
		last = at
		checked = append(checked, target.String())
		if target.Host == "down.example" {
			return websitechain.Report{}, &websiteprobe.Failure{Err: websiteprobe.ErrRefused, Address: "192.0.2.7"}
		}
		return websitechain.Report{State: "verified", Presented: []websitechain.Certificate{{Fingerprint: leaf, Subject: "shop.example", NotAfter: "2027-01-01T00:00:00Z", Position: 1}}}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// The turn waits for the 5-second gap on the real clock; the test clock
	// starts far enough apart.
	g.now = func() time.Time { return time.Now() }
	if err := g.checkWatched(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Join(checked, ",") != "down.example,shop.example" {
		t.Fatalf("checked %v", checked)
	}
	sites, err := g.watches.List()
	if err != nil || sites[0].State != "unreachable" || !strings.Contains(sites[0].Problem, "Nothing answers on port 443 at 192.0.2.7") || sites[1].State != "verified" || sites[1].Leaf != "AA" {
		t.Fatalf("recorded %+v", sites)
	}
	// Within six hours, nothing is checked again.
	if err := g.checkWatched(ctx); err != nil || len(checked) != 2 {
		t.Fatalf("checked again: %v %v", checked, err)
	}
}

func TestAWatchMessageSaysWhatChanged(t *testing.T) {
	link := siteLink("rootwell.lab.test:4180")
	subject, text := watchMessage(watchstore.Change{NewCertificate: true, PreviousEnd: "2026-12-01T00:00:00Z",
		Site: watchstore.Site{Target: "shop.example", NotAfter: "2027-03-01T00:00:00Z"}}, false, link)
	if subject != "Rootwell: shop.example now serves another certificate" ||
		!strings.Contains(text, "shop.example now serves another certificate, until 1 Mar 2027. The one it served before was valid until 1 Dec 2026.") ||
		!strings.Contains(text, "https://rootwell.lab.test:4180/website-check#shop.example") ||
		!strings.Contains(text, "Rootwell checks this website every six hours") {
		t.Fatalf("%s\n%s", subject, text)
	}
	subject, text = watchMessage(watchstore.Change{Problems: []string{"The chain is incomplete.", "It ends soon."}, Site: watchstore.Site{Target: "intranet.lab:8443"}}, false, siteLink(""))
	if subject != "Rootwell: intranet.lab:8443 has a problem" || !strings.HasPrefix(text, "The chain is incomplete. It ends soon.\n") || strings.Contains(text, "https://") {
		t.Fatalf("%s\n%s", subject, text)
	}
	_, text = watchMessage(watchstore.Change{NewCertificate: true, Problems: []string{"The chain is incomplete."}, Site: watchstore.Site{Target: "shop.example"}}, false, link)
	if !strings.HasPrefix(text, "shop.example now serves another certificate.\nIt also has a problem: The chain is incomplete.\n") {
		t.Fatalf("another certificate with one problem:\n%s", text)
	}
	// A renewed certificate that arrived is told in other words than somebody else's.
	subject, text = watchMessage(watchstore.Change{NewCertificate: true, PreviousEnd: "2026-12-01T00:00:00Z",
		Site: watchstore.Site{Target: "shop.example", NotAfter: "2027-03-01T00:00:00Z"}}, true, link)
	if subject != "Rootwell: shop.example now serves the certificate you keep in Rootwell" ||
		!strings.HasPrefix(text, "shop.example now serves the certificate you keep in Rootwell, until 1 Mar 2027. The one it served before was valid until 1 Dec 2026.\n") {
		t.Fatalf("one that is kept here: %s\n%s", subject, text)
	}
}

// A site whose certificate ends soon, and was told so, is then answered by a
// server that sends the same chain without its key. The person is told, and
// told that; and trouble with one site's alert keeps no other from its check
// (ADR 0114).
func TestLinuxACopiedChainIsToldOnASiteThatEndsSoon(t *testing.T) {
	g, cookie, e := readyGate(t)
	for _, target := range []string{"shop.example", "wiki.example"} {
		if w := post(t, e, cookie, "/api/watch/add", map[string]any{"target": target}); w.code != http.StatusCreated {
			t.Fatalf("watch: %d", w.code)
		}
	}
	copied := false
	g.websiteCheck = func(context.Context, websiteprobe.Target, []*x509.Certificate, func() bool) (websitechain.Report, error) {
		// The next site needs no 5-second gap on this test's clock.
		g.mu.Lock()
		g.websiteLast = time.Time{}
		g.mu.Unlock()
		report := websitechain.Report{State: "attention", Findings: []websitechain.Finding{{Code: "expires-soon", Level: "attention"}},
			Presented: []websitechain.Certificate{{Fingerprint: "AA", NotAfter: "2027-01-10T00:00:00Z", Position: 1}}}
		if copied {
			report.Findings = append(report.Findings, websitechain.Finding{Code: "handshake-incomplete", Level: "attention"})
		}
		return report, nil
	}
	var said []string
	answer := func(string) (bool, error) { return true, nil }
	g.notify = func(_ context.Context, subject, text string) (bool, error) {
		said = append(said, subject+": "+strings.SplitN(text, "\n", 2)[0])
		return answer(subject)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	at := time.Now()
	check := func() error {
		at = at.Add(watchstore.Every)
		g.now = func() time.Time { return at }
		said = nil
		return g.checkWatched(ctx)
	}
	if err := check(); err != nil || len(said) != 0 {
		t.Fatalf("the first check: %v, said %q", err, said)
	}
	copied = true
	want := []string{"Rootwell: shop.example has a problem: Rootwell could not confirm that the server holds the certificate's key.",
		"Rootwell: wiki.example has a problem: Rootwell could not confirm that the server holds the certificate's key."}
	// The first alert arrives but cannot be recorded; the second cannot be
	// sent at all. Both sites are checked, and the first trouble is named.
	answer = func(subject string) (bool, error) {
		if strings.Contains(subject, "shop.example") {
			return true, alerts.ErrNotRecorded
		}
		return false, alerts.ErrUnavailable
	}
	if err := check(); !errors.Is(err, alerts.ErrNotRecorded) || !slices.Equal(said, want) {
		t.Fatalf("a copied chain: %v, said %q", err, said)
	}
	sites, err := g.watches.List()
	if err != nil || len(sites) != 2 {
		t.Fatalf("the sites: %+v %v", sites, err)
	}
	for _, site := range sites {
		if site.Problem != "Rootwell could not confirm that the server holds the certificate's key." {
			t.Fatalf("the page shows %+v", site)
		}
	}
	// What arrived is not said again; what did not is.
	answer = func(string) (bool, error) { return true, nil }
	if err := check(); err != nil || !slices.Equal(said, want[1:]) {
		t.Fatalf("the next check: %v, said %q", err, said)
	}
	if err := check(); err != nil || len(said) != 0 {
		t.Fatalf("once both are told: %v, said %q", err, said)
	}
}

// An issuer and the website certificate end soon, one after the other, and the
// issuer is put right in between. Each is told, once and by its own name: real
// chains, through the real report (ADR 0115).
func TestLinuxEachCertificateThatEndsSoonIsTold(t *testing.T) {
	g, cookie, e := readyGate(t)
	if w := post(t, e, cookie, "/api/watch/add", map[string]any{"target": "shop.example"}); w.code != http.StatusCreated {
		t.Fatalf("watch: %d", w.code)
	}
	const day = 24 * time.Hour
	start := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rootKey, issuerKey, leafKey := key(), key(), key()
	made := int64(0)
	certificate := func(name string, days int, public *ecdsa.PrivateKey, parent *x509.Certificate, signer *ecdsa.PrivateKey) *x509.Certificate {
		made++
		template := &x509.Certificate{SerialNumber: big.NewInt(made), Subject: pkix.Name{CommonName: name}, NotBefore: start.Add(-30 * day),
			NotAfter: start.Add(time.Duration(days) * day), BasicConstraintsValid: true, IsCA: name != "shop.example"}
		if template.IsCA {
			template.KeyUsage = x509.KeyUsageCertSign
		} else {
			template.DNSNames, template.ExtKeyUsage = []string{name}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		if parent == nil {
			parent = template
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &public.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		out, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	root := certificate("Root", 3000, rootKey, nil, rootKey)
	issuer := certificate("Issuer", 35, issuerKey, root, rootKey)
	leaf := certificate("shop.example", 40, leafKey, issuer, issuerKey)
	renewed := certificate("Issuer", 2000, issuerKey, root, rootKey)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	at := start
	g.now = func() time.Time { return at }
	g.websiteCheck = func(context.Context, websiteprobe.Target, []*x509.Certificate, func() bool) (websitechain.Report, error) {
		return websitechain.Analyze([]*x509.Certificate{leaf, issuer}, roots, "shop.example", at)
	}
	var said []string
	g.notify = func(_ context.Context, _, text string) (bool, error) {
		said = append(said, fmt.Sprintf("day %d: %s", int(at.Sub(start)/day), strings.SplitN(text, "\n", 2)[0]))
		return true, nil
	}
	for ; at.Before(start.Add(42 * day)); at = at.Add(watchstore.Every) {
		if at.Sub(start) >= 12*day {
			issuer = renewed
		}
		if err := g.checkWatched(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"day 5: An issuer certificate expires soon.", "day 10: The website certificate expires soon.", "day 40: The website certificate has expired, or is not valid yet."}
	if !slices.Equal(said, want) {
		t.Fatalf("said %q, want %q", said, want)
	}
}

// A run whose time ends after an alert could not be recorded names that, not
// only the end of its time, which is no trouble (ADR 0115).
func TestLinuxTheTroubleOfARunIsNamedWhenItsTimeEnds(t *testing.T) {
	g, cookie, e := readyGate(t)
	for _, target := range []string{"a.example", "b.example"} {
		if w := post(t, e, cookie, "/api/watch/add", map[string]any{"target": target}); w.code != http.StatusCreated {
			t.Fatalf("watch: %d", w.code)
		}
	}
	state := "verified"
	g.websiteCheck = func(context.Context, websiteprobe.Target, []*x509.Certificate, func() bool) (websitechain.Report, error) {
		g.mu.Lock()
		g.websiteLast = time.Time{}
		g.mu.Unlock()
		return websitechain.Report{State: state, Presented: []websitechain.Certificate{{Fingerprint: "AA", NotAfter: "2027-01-10T00:00:00Z", Position: 1}}}, nil
	}
	at := time.Now()
	g.now = func() time.Time { return at }
	if err := g.checkWatched(context.Background()); err != nil {
		t.Fatal(err)
	}
	run := func(trouble error) error {
		at = at.Add(watchstore.Every)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		g.notify = func(context.Context, string, string) (bool, error) {
			cancel()
			g.mu.Lock()
			g.websiteLast = at // a person's check just ran, so the next site waits
			g.mu.Unlock()
			return true, trouble
		}
		return g.checkWatched(ctx)
	}
	state = "failed"
	if err := run(alerts.ErrNotRecorded); !errors.Is(err, alerts.ErrNotRecorded) || errors.Is(err, context.Canceled) {
		t.Fatalf("an alert that could not be recorded: %v", err)
	}
	if err := run(nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("a run whose time ended: %v", err)
	}
}

// A run whose time ends during a check says nothing about that website: it
// stays as it was, and is due in the next run (ADR 0124). A website that failed
// in time is recorded, also when the run ends right after.
func TestLinuxTheEndOfARunIsNoFaultOfTheWebsite(t *testing.T) {
	g, cookie, e := readyGate(t)
	if w := post(t, e, cookie, "/api/watch/add", map[string]any{"target": "a.example"}); w.code != http.StatusCreated {
		t.Fatalf("watch: %d", w.code)
	}
	at := time.Now()
	g.now = func() time.Time { return at }
	g.notify = func(context.Context, string, string) (bool, error) { t.Error("told"); return true, nil }
	state := func() string {
		sites, err := g.watches.List()
		if err != nil || len(sites) != 1 {
			t.Fatalf("%+v %v", sites, err)
		}
		return sites[0].State
	}
	for name, end := range map[string]func(func()){
		"its time ends":  func(cancel func()) { cancel() },
		"Rootwell stops": func(func()) { g.mu.Lock(); g.closed = true; g.mu.Unlock() },
	} {
		ctx, cancel := context.WithCancel(context.Background())
		g.websiteCheck = func(context.Context, websiteprobe.Target, []*x509.Certificate, func() bool) (websitechain.Report, error) {
			end(cancel)
			return websitechain.Report{}, websiteprobe.ErrConnection
		}
		err := g.checkWatched(ctx)
		if !errors.Is(err, ctx.Err()) || state() != "" || g.websiteBusy {
			t.Fatalf("%s: %v, recorded as %q, the slot taken %v", name, err, state(), g.websiteBusy)
		}
		cancel()
		g.mu.Lock()
		g.closed, g.websiteLast = false, time.Time{}
		g.mu.Unlock()
		if due, err := g.watches.Due(at); err != nil || len(due) != 1 {
			t.Fatalf("%s: due %+v %v", name, due, err)
		}
	}
	g.notify = nil
	g.websiteCheck = func(context.Context, websiteprobe.Target, []*x509.Certificate, func() bool) (websitechain.Report, error) {
		return websitechain.Report{}, websiteprobe.ErrRefused
	}
	if err := g.checkWatched(t.Context()); err != nil || state() != watchstore.Unreachable {
		t.Fatalf("a website that does not answer: %v, recorded as %q", err, state())
	}
}

// Where the vault stops working after an alert's own trouble, a run names both.
func TestLinuxTheTroubleOfARunIsNamedWhenTheVaultFails(t *testing.T) {
	for name, arrived := range map[string]bool{"at the mark": true, "at the next site": false} {
		g, cookie, e := readyGate(t)
		for _, target := range []string{"a.example", "b.example"} {
			if w := post(t, e, cookie, "/api/watch/add", map[string]any{"target": target}); w.code != http.StatusCreated {
				t.Fatalf("watch: %d", w.code)
			}
		}
		state := "verified"
		g.websiteCheck = func(context.Context, websiteprobe.Target, []*x509.Certificate, func() bool) (websitechain.Report, error) {
			g.mu.Lock()
			g.websiteLast = time.Time{}
			g.mu.Unlock()
			return websitechain.Report{State: state, Presented: []websitechain.Certificate{{Fingerprint: "AA", NotAfter: "2027-01-10T00:00:00Z", Position: 1}}}, nil
		}
		at := time.Now()
		g.now = func() time.Time { return at }
		if err := g.checkWatched(context.Background()); err != nil {
			t.Fatal(err)
		}
		state, at = "failed", at.Add(watchstore.Every)
		g.notify = func(context.Context, string, string) (bool, error) {
			_ = e.v.Close()
			return arrived, alerts.ErrNotRecorded
		}
		if err := g.checkWatched(context.Background()); !errors.Is(err, alerts.ErrNotRecorded) || err.Error() == alerts.ErrNotRecorded.Error() {
			t.Errorf("the vault fails %s: %v", name, err)
		}
	}
}

// A watched change no channel delivered is said again at the next check, until
// one does; then the site is quiet (ADR 0100).
func TestLinuxAWatchedChangeNotDeliveredIsSaidAgain(t *testing.T) {
	g, cookie, e := readyGate(t)
	if w := post(t, e, cookie, "/api/watch/add", map[string]any{"target": "shop.example"}); w.code != http.StatusCreated {
		t.Fatalf("watch: %d", w.code)
	}
	leaf := "AA"
	g.websiteCheck = func(context.Context, websiteprobe.Target, []*x509.Certificate, func() bool) (websitechain.Report, error) {
		return websitechain.Report{State: "verified", Presented: []websitechain.Certificate{{Fingerprint: leaf, Subject: "shop.example", NotAfter: "2027-01-01T00:00:00Z", Position: 1}}}, nil
	}
	var said []string
	delivered := false
	g.notify = func(_ context.Context, subject, _ string) (bool, error) {
		said = append(said, subject)
		return delivered, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	at := time.Now()
	check := func() {
		t.Helper()
		at = at.Add(watchstore.Every)
		g.now = func() time.Time { return at }
		g.mu.Lock()
		g.websiteLast = time.Time{}
		g.mu.Unlock()
		if err := g.checkWatched(ctx); err != nil {
			t.Fatal(err)
		}
	}
	check()
	leaf = "BB"
	check()
	check()
	if len(said) != 2 || said[0] != "Rootwell: shop.example now serves another certificate" || said[1] != said[0] {
		t.Fatalf("a renewal not delivered was said %q", said)
	}
	delivered = true
	check()
	check()
	if len(said) != 3 {
		t.Fatalf("after it arrived: %q", said)
	}
	// With no alert service, a change counts as told.
	g.notify = nil
	leaf = "CC"
	check()
	g.notify = func(context.Context, string, string) (bool, error) { t.Fatal("told twice"); return true, nil }
	check()
}

// Rootwell stops while a watched website is checked: what the check found is
// written down, no alert about it goes out any more, and the next run says it
// (ADR 0125).
func TestLinuxAWatchedChangeFoundInAStopIsSaidLater(t *testing.T) {
	g, cookie, e := readyGate(t)
	if w := post(t, e, cookie, "/api/watch/add", map[string]any{"target": "shop.example"}); w.code != http.StatusCreated {
		t.Fatalf("watch: %d", w.code)
	}
	leaf, stops, said := "AA", false, 0
	g.websiteCheck = func(context.Context, websiteprobe.Target, []*x509.Certificate, func() bool) (websitechain.Report, error) {
		if stops {
			g.stop()
		}
		return websitechain.Report{State: "verified", Presented: []websitechain.Certificate{{Fingerprint: leaf, Subject: "shop.example", NotAfter: "2027-01-01T00:00:00Z", Position: 1}}}, nil
	}
	g.notify = func(context.Context, string, string) (bool, error) { said++; return true, nil }
	at := time.Now()
	for _, run := range []struct {
		leaf  string
		stops bool
		said  int
	}{{"AA", false, 0}, {"BB", true, 0}, {"BB", false, 1}, {"BB", false, 1}} {
		leaf, stops = run.leaf, run.stops
		at = at.Add(watchstore.Every)
		g.now = func() time.Time { return at }
		g.mu.Lock()
		g.stopping, g.websiteLast = false, time.Time{}
		g.mu.Unlock()
		if err := g.checkWatched(t.Context()); err != nil {
			t.Fatal(err)
		}
		if said != run.said {
			t.Fatalf("%+v: said %d times", run, said)
		}
	}
}

// The gate tells watched changes through its own alert service: it logs each
// try, and says when nothing arrived. The context is cancelled, so nothing
// leaves the machine.
func TestLinuxWatchedChangesGoThroughTheAlertService(t *testing.T) {
	g, _, _ := readyGate(t)
	if g.notify == nil {
		t.Fatal("nothing tells watched changes")
	}
	subject := "Rootwell: shop.example has a problem"
	if told, err := g.notify(context.Background(), subject, "The chain is incomplete."); !told || err != nil {
		t.Fatalf("with no channel set up: told %v, %v", told, err)
	}
	if err := g.alertStore.SetTelegram(alerts.Telegram{Token: "123456789:AAH-synthetic_token_for_tests_only_000", ChatID: "42"}, false); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if told, err := g.notify(ctx, subject, "The chain is incomplete."); told || err != nil {
		t.Fatalf("nothing arrived: told %v, %v", told, err)
	}
	_, state, err := g.alertStore.Settings()
	if err != nil || len(state.Log) != 1 || state.Log[0].Subject != subject || state.Log[0].Results["telegram"] == "" {
		t.Fatalf("the alert log: %+v %v", state.Log, err)
	}
}

// While a run of watched checks is under way, a person who checks without
// pause cannot keep it from its turns, and the run cannot keep the person from
// theirs: each check of a person's waits behind one watched check at most, and
// is answered (ADR 0101, ADR 0120).
func TestLinuxPeopleAndARunOfWatchedChecksShareTheSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, cookie, e := readyGate(t)
		for i := range 5 {
			if w := post(t, e, cookie, "/api/watch/add", map[string]any{"target": fmt.Sprintf("shop%d.example", i)}); w.code != http.StatusCreated {
				t.Fatalf("watch: %d", w.code)
			}
		}
		const takes = 10 * time.Second // each watched check, longer than the gap
		var order []string
		g.websiteCheck = func(_ context.Context, target websiteprobe.Target, _ []*x509.Certificate, _ func() bool) (websitechain.Report, error) {
			if target.Host == "website.example.org" {
				order = append(order, "person")
			} else {
				order = append(order, "watched")
				time.Sleep(takes)
			}
			return websitechain.Report{State: "verified", Presented: []websitechain.Certificate{{Fingerprint: "AA", NotAfter: "2027-01-01T00:00:00Z", Position: 1}}}, nil
		}
		// The gap waits on the bubble's clock; the session stays young.
		base, start := e.clock.now(), time.Now()
		g.now = func() time.Time { return base.Add(time.Since(start)) }
		ended := make(chan error, 1)
		go func() { ended <- g.checkWatched(t.Context()) }()
		synctest.Wait()
		for running := true; running; {
			asked := time.Now()
			w := apiCall(g, "POST", "/api/website-check", `{"target":"website.example.org","confirm":true}`, cookie, "https://"+localHost, true)
			if waited := time.Since(asked); w.Code != http.StatusOK || waited > websiteGap+takes+2*websiteLook {
				t.Fatalf("a person's check: %d %s after %v", w.Code, w.Body, waited)
			}
			select {
			case err := <-ended:
				if err != nil {
					t.Fatalf("the watched checks never got their turns: %v", err)
				}
				running = false
			default:
			}
		}
		// After the last watched check the person has the slot alone, once or
		// twice before the run says that it is over.
		turns := strings.Repeat("watched person ", 5)
		if got := strings.Join(order, " ") + " "; !strings.HasPrefix(got, turns) || strings.Contains(got[len(turns):], "watched") {
			t.Fatalf("the turns: %s", got)
		}
		sites, _ := g.watches.List()
		for _, site := range sites {
			if site.State != "verified" {
				t.Fatalf("watched %+v", sites)
			}
		}
		// Once the run is over, nothing waits: a person may again take turn
		// after turn.
		if len(sites) != 5 || g.websiteWatchWaits {
			t.Fatalf("%d sites; a finished run still waits for the slot", len(sites))
		}
	})
}
