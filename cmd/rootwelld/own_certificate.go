package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/certinspect"
	"github.com/denyfirst/rootwell/internal/certstore"
	"github.com/denyfirst/rootwell/internal/keymatch"
	"github.com/denyfirst/rootwell/internal/publicinventory"
	"github.com/denyfirst/rootwell/internal/servecert"
	"github.com/denyfirst/rootwell/internal/servingstore"
)

// An operator may have Rootwell shown at a name of theirs with a certificate
// browsers trust already, chosen among those kept here (ADR 0128). It is shown
// at that name alone: localhost and every other name keep Rootwell's own, so a
// wrong or ended certificate shuts nobody out.

// ownServing is that certificate as the server uses it. It never changes: a
// new choice is a new one.
type ownServing struct {
	name, host  string
	chosen      string           // the certificate the person chose
	fingerprint string           // the one shown: that one, or the one that took its place
	certificate *tls.Certificate // nil when there is none to show
}

// certificateFor is the operator's certificate for a client that asks for its
// name, or nil for Rootwell's own.
func (g *gate) certificateFor(hello *tls.ClientHelloInfo) *tls.Certificate {
	own := g.own.Load()
	if own == nil || !strings.EqualFold(hello.ServerName, own.name) {
		return nil
	}
	return own.certificate
}

// answersTo says whether host, a name with the port, is one of Rootwell's.
func (g *gate) answersTo(host string) bool {
	own := g.own.Load()
	return g.hosts[host] || (own != nil && host == own.host)
}

// linkHost is the host and port a link in an alert names: the operator's name
// while its certificate is good, so that the link opens.
func (g *gate) linkHost() string {
	if own := g.own.Load(); own != nil && own.certificate != nil && g.now().Before(own.certificate.Leaf.NotAfter) {
		return own.host
	}
	return linkHost(g.hosts, g.loopback)
}

// refreshOwn reads the choice again and makes the server use it. Where a newer
// certificate took the chosen one's place and covers the name, it is used, and
// is the choice from then on. It reports whether another certificate is shown.
func (g *gate) refreshOwn() (bool, error) {
	g.ownMu.Lock()
	defer g.ownMu.Unlock()
	was := g.own.Load()
	choice, ok, err := servingstore.LoadOwn(g.vault)
	if err != nil {
		return false, err
	}
	if !ok {
		g.own.Store(nil)
		return was != nil, nil
	}
	next, err := g.openOwn(choice)
	if err != nil {
		return false, err // what is shown stays
	}
	if next.fingerprint != "" && next.fingerprint != choice.Fingerprint {
		if err := servingstore.SaveOwn(g.vault, servingstore.Own{Name: choice.Name, Fingerprint: next.fingerprint}); err != nil {
			return false, err
		}
		next.chosen = next.fingerprint
	}
	g.own.Store(next)
	return was == nil || was.name != next.name || was.fingerprint != next.fingerprint, nil
}

// openOwn finds the certificate to show for a choice and opens its key. A
// chosen one that has ended is still shown: the browser then says what is
// wrong. One that is gone, or has no key, leaves none.
func (g *gate) openOwn(choice servingstore.Own) (*ownServing, error) {
	own := &ownServing{name: choice.Name, host: choice.Name + ":" + servePort, chosen: choice.Fingerprint}
	for range 5 {
		records, generation, err := g.certificates.List()
		if err != nil {
			return nil, err
		}
		best := ""
		for at, steps := choice.Fingerprint, 0; at != "" && steps <= len(records); steps++ {
			i := slices.IndexFunc(records, func(r publicinventory.Record) bool { return r.Fingerprint == at })
			if i < 0 {
				break
			}
			if err := checkOwn(records[i], choice.Name, g.now()); err == nil || (at == choice.Fingerprint && errors.Is(err, servecert.ErrOwnDates)) {
				best = at
			}
			at = records[i].ReplacedBy
		}
		if best == "" {
			return own, nil
		}
		pair, err := g.ownPair(generation, best)
		if errors.Is(err, certstore.ErrStale) || errors.Is(err, certstore.ErrNotFound) {
			continue // changed between the two reads
		}
		if err != nil {
			return nil, err
		}
		own.fingerprint, own.certificate = best, pair
		return own, nil
	}
	return nil, certstore.ErrStale
}

// ownPair opens a kept certificate with its key for the server, and its
// issuers without the root, as a website sends them.
func (g *gate) ownPair(generation uint64, fingerprint string) (*tls.Certificate, error) {
	var out *tls.Certificate
	err := g.certificates.WithCertificate(generation, fingerprint, func(r publicinventory.Record, key []byte) error {
		leaf, signer, err := keymatch.MatchedKey(r.DER, key)
		if err != nil {
			return certstore.ErrUnavailable
		}
		out = &tls.Certificate{Certificate: append([][]byte{leaf.Raw}, intermediates(r.IssuerDER)...), PrivateKey: signer, Leaf: leaf}
		return nil
	})
	return out, err
}

// checkOwn says why a kept certificate cannot be shown at name now, or nil.
func checkOwn(r publicinventory.Record, name string, now time.Time) error {
	if !r.HasPrivateKey || r.KeyStatus != "matched" {
		return servecert.ErrOwnNotUsable
	}
	leaf, err := certinspect.ParseDER(r.DER)
	if err != nil {
		return servecert.ErrOwnNotUsable
	}
	return servecert.CheckOwn(leaf, name, now)
}

// renewOwn is the regular look for a certificate that took the shown one's
// place, or whose dates have begun.
func (g *gate) renewOwn(messages io.Writer) {
	changed, err := g.refreshOwn()
	if err != nil {
		fmt.Fprintln(messages, "the certificate for a name of your own could not be read; Rootwell tries again in six hours")
		return
	}
	if own := g.own.Load(); changed && own != nil && own.certificate != nil {
		fmt.Fprintf(messages, "Browsers get your own certificate at %s, until %s.\n", own.name, own.certificate.Leaf.NotAfter.UTC().Format("2006-01-02"))
	}
}

// unlessOwn runs change unless the certificate is the one Rootwell shows, and
// keeps it from being chosen meanwhile.
func (g *gate) unlessOwn(fingerprint string, change func()) bool {
	g.ownMu.Lock()
	defer g.ownMu.Unlock()
	if own := g.own.Load(); own != nil && (fingerprint == own.chosen || fingerprint == own.fingerprint) {
		return false
	}
	change()
	return true
}

type ownOutput struct {
	Name string `json:"name"`
	// State is "used", "ended", or "gone" for one that is not here any more
	// or lost its key.
	State       string `json:"state"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Issuer      string `json:"issuer,omitempty"`
	NotAfter    string `json:"not_after,omitempty"`
}

type ownChoice struct {
	Fingerprint string   `json:"fingerprint"`
	Names       []string `json:"names"`
	Issuer      string   `json:"issuer"`
	NotAfter    string   `json:"not_after"`
}

const (
	maxOwnChoices = 100
	maxOwnNames   = 20
)

func (g *gate) ownOutput() *ownOutput {
	own := g.own.Load()
	if own == nil {
		return nil
	}
	out := &ownOutput{Name: own.name, State: "gone"}
	if own.certificate != nil {
		leaf := own.certificate.Leaf
		out.State, out.Fingerprint, out.Issuer, out.NotAfter = "used", own.fingerprint, issuerName(leaf), leaf.NotAfter.UTC().Format(time.RFC3339)
		if !g.now().Before(leaf.NotAfter) {
			out.State = "ended"
		}
	}
	return out
}

// ownChoices lists the kept certificates that could be shown, the one that
// lasts longest first.
func ownChoices(records []publicinventory.Record, now time.Time) []ownChoice {
	out := []ownChoice{}
	for _, r := range records {
		if r.ReplacedBy != "" || !r.HasPrivateKey || r.KeyStatus != "matched" {
			continue
		}
		leaf, err := certinspect.ParseDER(r.DER)
		if err != nil || servecert.OwnUsable(leaf) != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			continue
		}
		names := servecert.OwnNames(leaf)
		if len(names) == 0 {
			continue
		}
		out = append(out, ownChoice{Fingerprint: r.Fingerprint, Names: names[:min(len(names), maxOwnNames)],
			Issuer: issuerName(leaf), NotAfter: leaf.NotAfter.UTC().Format(time.RFC3339)})
	}
	slices.SortStableFunc(out, func(a, b ownChoice) int { return strings.Compare(b.NotAfter, a.NotAfter) })
	return out[:min(len(out), maxOwnChoices)]
}

func issuerName(leaf *x509.Certificate) string {
	if leaf.Issuer.CommonName != "" {
		return leaf.Issuer.CommonName
	}
	if len(leaf.Issuer.Organization) > 0 {
		return leaf.Issuer.Organization[0]
	}
	return leaf.Issuer.String()
}

// ownCertificateEndpoint chooses the certificate, and the name it is shown at.
// It needs a fresh code: from then on Rootwell answers to one more name.
func (g *gate) ownCertificateEndpoint(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := g.freshChange(w, r); !ok {
		return
	}
	var in servingstore.Own
	if !readJSON(w, r, &in) {
		return
	}
	name, err := servecert.OwnName(in.Name)
	if err != nil {
		w.Header().Set("X-Rootwell-Refusal", "own-name")
		http.Error(w, "a DNS name of at least two labels is needed", http.StatusBadRequest)
		return
	}
	g.ownMu.Lock()
	defer g.ownMu.Unlock()
	if !g.staysOpen(r.Host, name) {
		refusal(w, "own-here", "Open Rootwell at another of its names to change this one.")
		return
	}
	records, _, err := g.certificates.List()
	if err != nil {
		inventoryError(w, err)
		return
	}
	i := slices.IndexFunc(records, func(r publicinventory.Record) bool { return r.Fingerprint == in.Fingerprint })
	if i < 0 {
		inventoryError(w, certstore.ErrNotFound)
		return
	}
	switch err := checkOwn(records[i], name, g.now()); {
	case errors.Is(err, servecert.ErrOwnNotCovered):
		refusal(w, "own-not-covered", "This certificate does not cover that name.")
		return
	case err != nil:
		refusal(w, "own-not-usable", "Browsers would not take this certificate from a website.")
		return
	}
	// Opened first: what is kept is what is shown.
	next, err := g.openOwn(servingstore.Own{Name: name, Fingerprint: in.Fingerprint})
	if err != nil || next.certificate == nil {
		http.Error(w, "the certificate could not be opened", http.StatusServiceUnavailable)
		return
	}
	next.chosen = next.fingerprint
	if err := servingstore.SaveOwn(g.vault, servingstore.Own{Name: name, Fingerprint: next.chosen}); err != nil {
		http.Error(w, "the choice could not be saved", http.StatusServiceUnavailable)
		return
	}
	g.own.Store(next)
	g.writeInstallation(w)
}

// ownCertificateRemoveEndpoint goes back to Rootwell's own certificate alone.
func (g *gate) ownCertificateRemoveEndpoint(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := g.freshChange(w, r); !ok {
		return
	}
	var in struct{}
	if !readJSON(w, r, &in) {
		return
	}
	g.ownMu.Lock()
	defer g.ownMu.Unlock()
	if !g.staysOpen(r.Host, "") {
		refusal(w, "own-here", "Open Rootwell at another of its names to change this one.")
		return
	}
	if err := servingstore.RemoveOwn(g.vault); err != nil {
		http.Error(w, "the choice could not be removed", http.StatusServiceUnavailable)
		return
	}
	g.own.Store(nil)
	g.writeInstallation(w)
}

// staysOpen says whether the page that asks is still at a name of Rootwell's
// once name is the operator's: nobody saws off the branch they sit on.
func (g *gate) staysOpen(host, name string) bool {
	return g.hosts[host] || (name != "" && host == name+":"+servePort)
}
