package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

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
	if !slices.Contains(watchProblemSentences(), result.Problem) {
		t.Fatalf("the problem is not Rootwell's own: %q", result.Problem)
	}
	site := watchstore.Site{Target: "shop.example.com", State: result.State, Problem: result.Problem, Leaf: result.Leaf, NotAfter: result.NotAfter}
	subject, text := watchMessage(watchstore.Change{Site: site, NewCertificate: true, NewProblem: true}, siteLink("rootwell.example.com"))
	for _, part := range []string{subject, text} {
		if strings.Contains(part, "rootwell-login.example") || strings.Contains(part, "alerts stop") || strings.ContainsRune(part, 0x2028) {
			t.Fatalf("the server's words reached the alert:\n%s\n%s", subject, text)
		}
	}
	if !strings.Contains(text, "shop.example.com now serves another certificate, until ") || !strings.Contains(text, "It also has a problem: "+result.Problem) {
		t.Fatalf("the alert:\n%s\n%s", subject, text)
	}
}

func watchProblemSentences() []string {
	var sentences []string
	for _, sentence := range watchProblems {
		sentences = append(sentences, sentence)
	}
	return append(sentences, watchProblem("a-code-not-known"))
}

// Every finding that changes a verdict has a sentence of Rootwell's own, and
// every sentence belongs to such a finding.
func TestEveryProblemAWatchedSiteCanHaveHasRootwellsOwnSentence(t *testing.T) {
	found := map[string]bool{}
	for file, pattern := range map[string]*regexp.Regexp{
		"../../internal/websitechain/report.go": regexp.MustCompile(`add\("([a-z-]+)", "(?:failed|attention)"`),
		"../../internal/websiteprobe/probe.go":  regexp.MustCompile(`Code: "([a-z-]+)", Level: "(?:failed|attention)"`),
	} {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range pattern.FindAllStringSubmatch(string(source), -1) {
			found[match[1]] = true
		}
	}
	if len(found) < 15 {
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
