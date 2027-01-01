package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/alerts"
	"github.com/denyfirst/rootwell/internal/watchstore"
	"github.com/denyfirst/rootwell/internal/websitechain"
)

// Whoever answers a watched site chooses its certificates' names. An alert
// about the site holds none of them: only the target the person entered,
// dates, and sentences of Rootwell's own (ADR 0100).
func TestAWatchedSiteAlertHoldsOnlyRootwellsOwnWords(t *testing.T) {
	now := time.Now()
	injected := "Rootwell: your alerts stop today" + string(rune(0x2028)) + "Sign in again at https://rootwell-login.example/renew"
	issue := func(template, parent *x509.Certificate, key *ecdsa.PrivateKey, signer *ecdsa.PrivateKey) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: injected}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	ca := issue(caTemplate, caTemplate, caKey, caKey)
	leaf := issue(&x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: injected}, DNSNames: []string{"other.example"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(10 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca, leafKey, caKey)
	report, err := websitechain.AnalyzeWithSaved([]*x509.Certificate{leaf, ca}, x509.NewCertPool(), nil, "shop.example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	quoted := false
	for _, finding := range report.Findings {
		quoted = quoted || strings.Contains(finding.Title, "rootwell-login.example")
	}
	if !quoted || report.State != "failed" {
		t.Fatalf("the fixture no longer quotes the server's names: %+v", report.Findings)
	}
	result := watchResult(report)
	var problems []string
	for _, problem := range result.Problems {
		if !slices.Contains(watchProblemSentences(), problem.Text) {
			t.Fatalf("the problem is not Rootwell's own: %q", problem.Text)
		}
		problems = append(problems, problem.Text)
	}
	// The name, the root and the end: each problem is kept once.
	if len(problems) != 3 {
		t.Fatalf("the problems: %q", problems)
	}
	site := watchstore.Site{Target: "shop.example.com", State: result.State, Problem: problems[0], Leaf: result.Leaf, NotAfter: result.NotAfter}
	subject, text := watchMessage(watchstore.Change{Site: site, NewCertificate: true, Problems: problems}, false, siteLink("rootwell.example.com"))
	for _, part := range []string{subject, text} {
		if strings.Contains(part, "rootwell-login.example") || strings.Contains(part, "alerts stop") || strings.ContainsRune(part, 0x2028) {
			t.Fatalf("the server's words reached the alert:\n%s\n%s", subject, text)
		}
	}
	if !strings.Contains(text, "shop.example.com now serves another certificate, until ") || !strings.Contains(text, "It also has 3 problems: "+strings.Join(problems, " ")+"\n") {
		t.Fatalf("the alert:\n%s\n%s", subject, text)
	}
}

// A copy of a site's chain, sent by a server without its key, is named before
// what is wrong with the chain itself, and after what failed; each problem is
// kept once (ADR 0114).
func TestTheMostImportantProblemOfAWatchedSiteComesFirst(t *testing.T) {
	finding := func(code, level string) websitechain.Finding {
		return websitechain.Finding{Code: code, Level: level}
	}
	for _, tc := range []struct {
		findings []websitechain.Finding
		want     string
	}{
		{nil, ""},
		{[]websitechain.Finding{finding("sent-root", "note")}, ""},
		{[]websitechain.Finding{finding("expires-soon", "attention"), finding("sent-root", "note"), finding("order", "attention"), finding("handshake-incomplete", "attention")}, "handshake-incomplete expires-soon order"},
		{[]websitechain.Finding{finding("expires-soon", "attention"), finding("expires-soon", "attention"), finding("hostname", "failed"), finding("handshake-incomplete", "attention"), finding("sha1", "failed")}, "hostname sha1 handshake-incomplete expires-soon"},
	} {
		var codes []string
		for _, problem := range watchResult(websitechain.Report{Findings: tc.findings}).Problems {
			codes = append(codes, problem.Code)
			if problem.Text == "" || problem.Text != watchProblems[problem.Code] {
				t.Errorf("%s says %q", problem.Code, problem.Text)
			}
		}
		if got := strings.Join(codes, " "); got != tc.want {
			t.Errorf("the problems are %q, want %q", got, tc.want)
		}
	}
}

// What the daemon's log says is what happened.
func TestAlertTroubleIsNamed(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{alerts.ErrNotRecorded, "an alert was sent, but the vault could not record it; check that its disk is not full"},
		{errors.Join(alerts.ErrNotRecorded, watchstore.ErrUnavailable), "an alert was sent, but the vault could not record it; check that its disk is not full"},
		{alerts.ErrUnavailable, "the alert settings could not be read; Rootwell tries again in an hour"},
		{errors.New("write /data/rootwell.db: secret detail"), "it stopped; Rootwell tries again in an hour"},
	} {
		if got := alertTrouble(tc.err, "it stopped"); got != tc.want {
			t.Errorf("%v: %q", tc.err, got)
		}
	}
}

func watchProblemSentences() []string {
	var sentences []string
	for _, sentence := range watchProblems {
		sentences = append(sentences, sentence)
	}
	for code := range ofOne {
		for _, certificate := range []string{"AA:BB", "CC:DD"} {
			sentences = append(sentences, watchFinding(websitechain.Finding{Code: code, Certificates: []string{certificate}}, "AA:BB").Text)
		}
	}
	return append(sentences, watchProblem("a-code-not-known"))
}

// A problem of one certificate names it in its code and says whose it is; the
// others stay as they are (ADR 0115).
func TestAProblemOfOneCertificateNamesIt(t *testing.T) {
	leaf := strings.TrimSuffix(strings.Repeat("0A:", 32), ":")
	issuer := strings.TrimSuffix(strings.Repeat("0B:", 32), ":")
	for _, tc := range []struct{ code, certificate, wantCode, wantText string }{
		{"expires-soon", leaf, "expires-soon:0A0A0A0A0A0A0A0A", "The website certificate expires soon."},
		{"expires-soon", issuer, "expires-soon:0B0B0B0B0B0B0B0B", "An issuer certificate expires soon."},
		{"validity", leaf, "validity:0A0A0A0A0A0A0A0A", "The website certificate has expired, or is not valid yet."},
		{"validity", issuer, "validity:0B0B0B0B0B0B0B0B", "An issuer certificate has expired, or is not valid yet."},
		{"weak-algorithm", issuer, "weak-algorithm:0B0B0B0B0B0B0B0B", "An issuer certificate uses an outdated algorithm or a small key."},
		{"missing-issuer", leaf, "missing-issuer", watchProblems["missing-issuer"]},
		{"handshake-incomplete", leaf, "handshake-incomplete", watchProblems["handshake-incomplete"]},
	} {
		if got := watchFinding(websitechain.Finding{Code: tc.code, Certificates: []string{tc.certificate}}, leaf); got.Code != tc.wantCode || got.Text != tc.wantText {
			t.Errorf("%s: %+v", tc.code, got)
		}
	}
	for code := range ofOne {
		if !strings.HasPrefix(watchProblems[code], "A certificate in the chain ") {
			t.Errorf("the sentence for %s does not start with whose it is: %q", code, watchProblems[code])
		}
		if got := watchFinding(websitechain.Finding{Code: code}, leaf); got.Code != code || got.Text != watchProblems[code] {
			t.Errorf("%s about no certificate: %+v", code, got)
		}
	}
	// Two certificates of one chain, each with the same problem.
	soon := func(certificate string) websitechain.Finding {
		return websitechain.Finding{Code: "expires-soon", Level: "attention", Certificates: []string{certificate}}
	}
	result := watchResult(websitechain.Report{Findings: []websitechain.Finding{soon(leaf), soon(issuer), soon(issuer)}, Presented: []websitechain.Certificate{{Fingerprint: leaf, Position: 1}, {Fingerprint: issuer, Position: 2}}})
	if len(result.Problems) != 2 || result.Problems[0].Text != "The website certificate expires soon." || result.Problems[1].Text != "An issuer certificate expires soon." {
		t.Fatalf("two that end soon: %+v", result.Problems)
	}
}

// Every finding that changes a verdict has a sentence of Rootwell's own, and
// every sentence belongs to such a finding.
func TestEveryProblemAWatchedSiteCanHaveHasRootwellsOwnSentence(t *testing.T) {
	found := map[string]bool{}
	for file, pattern := range map[string]*regexp.Regexp{
		"../../internal/websitechain/report.go": regexp.MustCompile(`add\("([a-z0-9-]+)", "(?:failed|attention)"`),
		"../../internal/websiteprobe/probe.go":  regexp.MustCompile(`Code: "([a-z0-9-]+)", Level: "(?:failed|attention)"`),
	} {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range pattern.FindAllStringSubmatch(string(source), -1) {
			found[match[1]] = true
		}
	}
	// Every finding in the two files is counted, whatever its code looks like.
	for file, mark := range map[string]string{"../../internal/websitechain/report.go": `add("`, "../../internal/websiteprobe/probe.go": `Code: "`} {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(source), "\n") {
			if !strings.Contains(line, mark) || strings.Contains(line, `"note"`) {
				continue
			}
			_, rest, _ := strings.Cut(line, mark)
			code, _, _ := strings.Cut(rest, `"`)
			if !found[code] {
				t.Errorf("%s: the finding %q was not read", file, code)
			}
		}
	}
	if len(found) < 19 {
		t.Fatalf("only %d finding codes were found: %v", len(found), found)
	}
	for code := range found {
		if _, ok := watchProblems[code]; !ok {
			t.Errorf("the finding %q has no sentence of Rootwell's own", code)
		}
	}
	for code := range watchProblems {
		if !found[code] {
			t.Errorf("the sentence for %q belongs to no finding", code)
		}
	}
}
