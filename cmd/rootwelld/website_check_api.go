package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/denyfirst/rootwell/internal/certinspect"
	"github.com/denyfirst/rootwell/internal/watchstore"
	"github.com/denyfirst/rootwell/internal/websitechain"
	"github.com/denyfirst/rootwell/internal/websiteprobe"
)

type websiteCheck func(context.Context, websiteprobe.Target, []*x509.Certificate, func() bool) (websitechain.Report, error)

// websiteGap is the least time between two checks. One check runs at a time.
const websiteGap = 5 * time.Second

func readWebsiteConsent(w http.ResponseWriter, r *http.Request) (websiteprobe.Target, bool) {
	none := websiteprobe.Target{}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return none, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	defer clear(body)
	if err != nil || !utf8.Valid(body) {
		return none, false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return none, false
	}
	seen := map[string]bool{}
	var target string
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] {
			return none, false
		}
		seen[name] = true
		switch name {
		case "target":
			if d.Decode(&target) != nil {
				return none, false
			}
		case "confirm":
			var confirmed bool
			if d.Decode(&confirmed) != nil || !confirmed {
				return none, false
			}
		default:
			return none, false
		}
	}
	token, err = d.Token()
	if err != nil || token != json.Delim('}') || len(seen) != 2 {
		return none, false
	}
	if _, err = d.Token(); err != io.EOF {
		return none, false
	}
	parsed, err := websiteprobe.ParseTarget(target)
	return parsed, err == nil
}

func (g *gate) websiteCheckEndpoint(w http.ResponseWriter, r *http.Request, s session, signedIn bool) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w)
		return
	}
	if !signedIn {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	if !g.sameOrigin(r) {
		http.Error(w, "request refused", http.StatusForbidden)
		return
	}
	target, valid := readWebsiteConsent(w, r)
	if !valid {
		http.Error(w, "Enter a website name or address, with its port if it is not 443, for example intranet.example.com:8443. Paths, user names and queries are not accepted.", http.StatusBadRequest)
		return
	}
	permit := func() bool {
		ok := g.stillReady(r, s)
		g.mu.Lock()
		closed := g.closed
		g.mu.Unlock()
		return !closed && ok && r.Context().Err() == nil
	}
	if !permit() {
		http.Error(w, "session no longer available", http.StatusUnauthorized)
		return
	}
	if g.websiteCheck == nil && !websiteprobe.Available() {
		http.Error(w, websiteprobe.ErrUnavailable.Error(), http.StatusServiceUnavailable)
		return
	}
	g.mu.Lock()
	if !g.takeWebsiteTurn(true) {
		g.mu.Unlock()
		w.Header().Set("Retry-After", strconv.Itoa(int(websiteGap/time.Second)))
		http.Error(w, "Another check is running or just finished. Try again in a few seconds.", http.StatusTooManyRequests)
		return
	}
	g.mu.Unlock()
	defer func() { g.mu.Lock(); g.websiteBusy = false; g.mu.Unlock() }()
	check := g.websiteCheck
	if check == nil {
		check = websiteprobe.Probe
	}
	ctx, cancel := context.WithTimeout(r.Context(), websiteprobe.Timeout+time.Second)
	defer cancel()
	result, err := check(ctx, target, g.savedRoots(), permit)
	if !permit() || ctx.Err() != nil {
		http.Error(w, "session or check no longer available", http.StatusUnauthorized)
		return
	}
	if err != nil {
		http.Error(w, websiteFailure(target, err), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(result)
}

// websiteFailure says what went wrong in words a person can act on. It names
// only the checked target and the address Rootwell itself dialed, never text
// from the peer or the resolver.
func websiteFailure(target websiteprobe.Target, err error) string {
	at := "the server"
	var failure *websiteprobe.Failure
	if errors.As(err, &failure) && failure.Address != "" {
		at = failure.Address
	}
	port := strconv.Itoa(target.Port)
	switch {
	case errors.Is(err, websiteprobe.ErrBlocked):
		return "Rootwell does not check its own machine (127.x, ::1), link-local addresses (169.254.x, fe80::), cloud metadata or reserved addresses."
	case errors.Is(err, websiteprobe.ErrNotFound):
		return target.Host + " was not found. Check the spelling. For an internal name, the Rootwell server must use your company's DNS."
	case errors.Is(err, websiteprobe.ErrDNS):
		return "The DNS server did not answer for " + target.Host + ". Try again in a moment."
	case errors.Is(err, websiteprobe.ErrRefused):
		return "Nothing answers on port " + port + " at " + at + ". Check the port, and that the service is running."
	case errors.Is(err, websiteprobe.ErrTimeout):
		return at + " did not answer on port " + port + " in time. A firewall may block Rootwell, or the server is off."
	case errors.Is(err, websiteprobe.ErrNotTLS):
		return at + " answered on port " + port + ", but not with HTTPS. Check the port; HTTPS is usually 443."
	case errors.Is(err, websiteprobe.ErrHandshake):
		return at + " did not finish a secure connection on port " + port + ". It may accept only TLS 1.0 or 1.1, which browsers no longer allow."
	case errors.Is(err, websiteprobe.ErrTrustStore):
		return websiteprobe.ErrTrustStore.Error()
	}
	return "The check did not finish. Try again."
}

// savedRoots are the self-signed certificate authorities found among the
// saved certificates and their bundles: the roots a person chose to keep. A
// check may end at one of them. Nothing a website sends is ever added here.
func (g *gate) savedRoots() []*x509.Certificate {
	if g.certificates == nil {
		return nil
	}
	records, _, err := g.certificates.List()
	if err != nil {
		return nil
	}
	var roots []*x509.Certificate
	seen := map[string]bool{}
	for _, record := range records {
		for _, der := range append(append([][]byte{record.DER}, record.BundleDER...), record.IssuerDER...) {
			if len(roots) == websitechain.MaxSavedRoots {
				return roots
			}
			if seen[string(der)] {
				continue
			}
			seen[string(der)] = true
			c, err := certinspect.ParseDER(der)
			if err == nil && websitechain.SavedRoot(c) {
				roots = append(roots, c)
			}
		}
	}
	return roots
}

// watchTarget reads a site to watch in Website check's own form, so a watched
// site is checked exactly as a person's check is.
func watchTarget(input string) (string, bool) {
	target, err := websiteprobe.ParseTarget(input)
	if err != nil || !target.Reachable() {
		return "", false
	}
	return target.String(), true
}

// takeWebsiteTurn takes Website check's one slot when it is free and its
// 5-second gap has passed. While a watched check waits, a person does not take
// two turns in a row, so people and watched checks take turns and neither
// can starve the other (ADR 0101). The caller holds g.mu.
func (g *gate) takeWebsiteTurn(person bool) bool {
	now := g.now()
	if g.websiteBusy || (!g.websiteLast.IsZero() && now.Sub(g.websiteLast) < websiteGap) {
		return false
	}
	if person && g.websiteWaiting && g.websitePerson {
		return false
	}
	g.websiteBusy, g.websiteLast, g.websitePerson = true, now, person
	return true
}

// websiteTurn waits for Website check's one slot and its 5-second gap, which
// the watched checks share with people's checks, taking turns with them.
func (g *gate) websiteTurn(ctx context.Context) bool {
	defer func() { g.mu.Lock(); g.websiteWaiting = false; g.mu.Unlock() }()
	for {
		g.mu.Lock()
		if g.closed {
			g.mu.Unlock()
			return false
		}
		if g.takeWebsiteTurn(false) {
			g.mu.Unlock()
			return true
		}
		g.websiteWaiting = true
		g.mu.Unlock()
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
}

// checkWatched checks the watched sites not checked in the last six hours, one
// at a time, as Website check does, and tells the person what changed: another
// certificate, or a new problem (ADR 0093). A change no channel delivered
// stays untold, and the next check that still finds it says it again
// (ADR 0100). Trouble with an alert stops no check: the other sites still get
// theirs, and the first trouble is returned at the end, also when the run's
// time ends first.
func (g *gate) checkWatched(ctx context.Context) error {
	if g.websiteCheck == nil && !websiteprobe.Available() {
		return nil
	}
	due, err := g.watches.Due(g.now())
	if err != nil {
		return err
	}
	check := g.websiteCheck
	if check == nil {
		check = websiteprobe.Probe
	}
	var trouble error
	for _, site := range due {
		target, err := websiteprobe.ParseTarget(site.Target)
		if err != nil {
			continue
		}
		if !g.websiteTurn(ctx) {
			if trouble != nil {
				return trouble
			}
			return ctx.Err()
		}
		one, cancel := context.WithTimeout(ctx, websiteprobe.Timeout+time.Second)
		report, err := check(one, target, g.savedRoots(), func() bool { g.mu.Lock(); defer g.mu.Unlock(); return !g.closed })
		cancel()
		g.mu.Lock()
		g.websiteBusy = false
		g.mu.Unlock()
		result := watchstore.Result{State: watchstore.Unreachable}
		if err != nil {
			result.Problems = []watchstore.Problem{{Code: watchstore.Unreachable, Text: websiteFailure(target, err)}}
		} else {
			result = watchResult(report)
		}
		change, err := g.watches.Record(site.Target, result, g.now())
		if err != nil {
			return errors.Join(trouble, err)
		}
		if change == nil {
			continue
		}
		if g.notify != nil {
			subject, text := watchMessage(*change, g.alertSite)
			told, err := g.notify(ctx, subject, text)
			if trouble == nil {
				trouble = err
			}
			if !told {
				continue
			}
		}
		if err := g.watches.Told(site.Target, change.Key); err != nil {
			return errors.Join(trouble, err)
		}
	}
	return trouble
}

// watchResult keeps what a person needs from one check: the verdict, every
// problem in a sentence of Rootwell's own, and the fingerprint and end of the
// certificate the site served. A finding's title can quote names the server
// wrote, so it is never kept (ADR 0100). What failed comes first; then a
// server whose key was not seen, which may not be the person's at all; then
// the rest, as the report has them (ADR 0114).
func watchResult(report websitechain.Report) watchstore.Result {
	result := watchstore.Result{State: report.State}
	for _, c := range report.Presented {
		if c.Position == 1 {
			result.Leaf, result.NotAfter = c.Fingerprint, c.NotAfter
		}
	}
	named := map[string]bool{}
	for _, wanted := range []func(websitechain.Finding) bool{
		func(f websitechain.Finding) bool { return f.Level == "failed" },
		func(f websitechain.Finding) bool { return f.Level == "attention" && f.Code == "handshake-incomplete" },
		func(f websitechain.Finding) bool { return f.Level == "attention" },
	} {
		for _, finding := range report.Findings {
			if !wanted(finding) {
				continue
			}
			if problem := watchFinding(finding, result.Leaf); !named[problem.Code] {
				named[problem.Code] = true
				result.Problems = append(result.Problems, problem)
			}
		}
	}
	return result
}

// ofOne are the findings about one certificate that another one of the same
// chain can have as well, sooner or later. Each is a problem of its own, with
// a code that names the certificate: an issuer that ends soon says nothing
// about the website's certificate, which may end soon a week later (ADR 0115).
var ofOne = map[string]bool{"expires-soon": true, "validity": true, "weak-algorithm": true}

// watchFinding is a finding as a watched site keeps it.
func watchFinding(finding websitechain.Finding, leaf string) watchstore.Problem {
	problem := watchstore.Problem{Code: finding.Code, Text: watchProblem(finding.Code)}
	if !ofOne[finding.Code] || len(finding.Certificates) != 1 {
		return problem
	}
	whose := "An issuer certificate"
	if finding.Certificates[0] == leaf {
		whose = "The website certificate"
	}
	problem.Text = strings.Replace(problem.Text, "A certificate in the chain", whose, 1)
	short := strings.ReplaceAll(finding.Certificates[0], ":", "")
	problem.Code += ":" + short[:min(len(short), 16)]
	return problem
}

// watchProblems say, for each finding that changes a verdict, what is wrong
// in Rootwell's own words, without a name the server sent.
var watchProblems = map[string]string{
	"hostname":             "The certificate does not cover this website's name.",
	"usage":                "The certificate is not meant for websites.",
	"validity":             "A certificate in the chain has expired, or is not valid yet.",
	"not-a-ca":             "A certificate in the chain may not issue certificates.",
	"constraints":          "An issuer in the chain is not allowed to vouch for this certificate.",
	"validation":           "The chain could not be checked.",
	"self-signed":          "The website certificate is self-signed.",
	"issuer-ambiguous":     "More than one sent issuer signs the same certificate.",
	"untrusted-root":       "The chain ends at a root that is neither public nor saved in Rootwell.",
	"issuer-not-linked":    "The server sends the wrong issuer certificate.",
	"missing-issuer":       "An issuer certificate is missing from the chain.",
	"sha1":                 "A certificate in the chain is signed with SHA-1, which browsers refuse.",
	"unrelated":            "The server sends a certificate that does not belong here.",
	"extra-expired":        "The server also sends an out-of-date certificate.",
	"expires-soon":         "A certificate in the chain expires soon.",
	"weak-algorithm":       "A certificate in the chain uses an outdated algorithm or a small key.",
	"order":                "The certificates are sent in the wrong order.",
	"repeated":             "The server sends the same certificate more than once.",
	"handshake-incomplete": "Rootwell could not confirm that the server holds the certificate's key.",
}

// watchProblem names a finding in Rootwell's own words.
func watchProblem(code string) string {
	if problem, ok := watchProblems[code]; ok {
		return problem
	}
	return "The check found a problem. Open Website check to see it."
}
