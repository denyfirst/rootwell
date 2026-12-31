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
	"sync/atomic"
	"time"

	"github.com/denyfirst/rootwell/internal/certificatepair"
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
	alone       bool             // it was saved without its issuers' certificates
	newer       string           // why the newest that took its place is not shown, or ""
}

// certificateFor is the operator's certificate for a client that asks for its
// name, or nil for Rootwell's own, which every name it covers keeps.
func (g *gate) certificateFor(hello *tls.ClientHelloInfo) *tls.Certificate {
	own := g.own.Load()
	if own == nil || g.hosts[own.host] || !strings.EqualFold(hello.ServerName, own.name) {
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
	// A choice that cannot be written down now, with a full disk say, is shown all
	// the same: the next look finds the same one, and tries again.
	if next.fingerprint != "" && next.fingerprint != choice.Fingerprint &&
		servingstore.SaveOwn(g.vault, servingstore.Own{Name: choice.Name, Fingerprint: next.fingerprint}) == nil {
		next.chosen = next.fingerprint
	}
	g.own.Store(next)
	return was == nil || was.name != next.name || was.fingerprint != next.fingerprint, nil
}

// openOwn finds the certificate to show for a choice and opens its key. A
// chosen one that has ended is still shown: the browser then says what is
// wrong. One that is gone, or has no key, leaves none. Where the newest that
// fits cannot be opened, the one before it is shown.
func (g *gate) openOwn(choice servingstore.Own) (*ownServing, error) {
again:
	for range 5 {
		records, generation, err := g.certificates.List()
		if err != nil {
			return nil, err
		}
		own := &ownServing{name: choice.Name, host: choice.Name + ":" + servePort, chosen: choice.Fingerprint}
		fit, newer := ownLine(records, choice, g.now())
		own.newer = newer
		for _, r := range slices.Backward(fit) {
			own.certificate, err = g.ownPair(generation, r.Fingerprint)
			if err == nil {
				own.fingerprint, own.alone = r.Fingerprint, len(r.IssuerDER) == 0
				return own, nil
			}
			if errors.Is(err, certstore.ErrStale) || errors.Is(err, certstore.ErrNotFound) {
				continue again // changed between the two reads
			}
			own.newer = "unreadable"
		}
		if err != nil {
			return nil, err
		}
		return own, nil
	}
	return nil, certstore.ErrStale
}

// ownLine follows the chosen certificate to those that took its place, one after
// the other, and returns the ones that can be shown, the newest last. newer says
// why the newest of all is not among them. One that came without its issuers'
// certificates does not follow one that has them while that one is valid:
// browsers that opened Rootwell until then would refuse it (ADR 0132).
func ownLine(records []publicinventory.Record, choice servingstore.Own, now time.Time) (fit []publicinventory.Record, newer string) {
	whole := false
	for at, steps := choice.Fingerprint, 0; at != "" && steps <= len(records); steps++ {
		i := slices.IndexFunc(records, func(r publicinventory.Record) bool { return r.Fingerprint == at })
		if i < 0 {
			break
		}
		r, first := records[i], at == choice.Fingerprint
		at = r.ReplacedBy
		why := whyNotOwn(r, choice.Name, now)
		switch {
		case why == "" && whole && len(r.IssuerDER) == 0:
			newer = "issuers"
		case why == "" || (first && why == "dates"):
			fit, newer, whole = append(fit, r), "", why == "" && len(r.IssuerDER) > 0
		case !first:
			newer = why
		}
	}
	return fit, newer
}

// whyNotOwn is one word for the page on why a kept certificate cannot be shown
// at name now, or "".
func whyNotOwn(r publicinventory.Record, name string, now time.Time) string {
	switch err := checkOwn(r, name, now); {
	case err == nil:
		return ""
	case !r.HasPrivateKey || r.KeyStatus != "matched":
		return "key"
	case errors.Is(err, servecert.ErrOwnNotCovered):
		return "name"
	case errors.Is(err, servecert.ErrOwnDates):
		return "dates"
	}
	return "kind"
}

// showsOwn says whether the certificate is the one Rootwell shows.
func (g *gate) showsOwn(fingerprint string) bool {
	own := g.own.Load()
	return own != nil && fingerprint != "" && own.fingerprint == fingerprint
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
		out = &tls.Certificate{Certificate: append([][]byte{leaf.Raw}, certificatepair.Intermediates(r.IssuerDER)...), PrivateKey: signer, Leaf: leaf}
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
	own := g.own.Load()
	if !changed || own == nil {
		return
	}
	if own.certificate == nil {
		fmt.Fprintf(messages, "Your own certificate for %s is not kept here any more, or has no key. Choose another on the Installation page, at https://%s.\n", own.name, localHost)
		return
	}
	until := own.certificate.Leaf.NotAfter
	if !g.now().Before(until) {
		fmt.Fprintf(messages, "Your own certificate for %s ended on %s. Choose another on the Installation page, at https://%s.\n", own.name, until.UTC().Format("2006-01-02"), localHost)
		return
	}
	fmt.Fprintf(messages, "Browsers get your own certificate at %s, until %s.\n", own.name, until.UTC().Format("2006-01-02"))
}

// begin makes the gate ready before the server listens: it opens the operator's
// certificate and says which addresses, besides loopback, to listen on.
func (g *gate) begin(listen []string, serving servingstore.Serving, said, trouble io.Writer) ([]string, error) {
	g.renewOwn(said)
	extra, idle, err := listenAddresses(listen, serving, g.own.Load() != nil)
	if err != nil {
		return nil, err
	}
	for _, address := range idle {
		fmt.Fprintln(trouble, "Rootwell does not listen on "+address+": none of its names leads there. Choose a certificate of your own on the Installation page, or add the address with rootwelld serving-names; then start Rootwell again.")
	}
	g.listening = extra
	return extra, nil
}

// renewServing is the look at both certificates every six hours. Rootwell's own
// lasts 90 days and is replaced a month early.
func (g *gate) renewServing(current *atomic.Pointer[tls.Certificate], said, trouble io.Writer) {
	g.renewOwn(said)
	next, changed, err := servingstore.Renew(g.vault, g.now())
	if err != nil {
		fmt.Fprintln(trouble, "the serving certificate could not be renewed; Rootwell tries again in six hours")
		return
	}
	if changed {
		current.Store(next.Certificate)
		fmt.Fprintln(said, "Renewed the serving certificate until "+next.Certificate.Leaf.NotAfter.UTC().Format("2006-01-02")+".")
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
	// Alone says that it was saved without its issuers' certificates.
	Alone bool `json:"alone,omitempty"`
	// Newer says why the certificate that took its place in Certificates is not
	// shown: "key", "name", "kind", "dates", "issuers" or "unreadable".
	Newer string `json:"newer,omitempty"`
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
	out := &ownOutput{Name: own.name, State: "gone", Alone: own.alone, Newer: own.newer}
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
	// Its own certificate stays at every name that serving-names gave it: browsers
	// know Rootwell by that one there, whatever becomes of the chosen one.
	if g.hosts[name+":"+servePort] {
		refusal(w, "own-covered", "Rootwell opens at that name with its own certificate already.")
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
