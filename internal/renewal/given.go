package renewal

import (
	"cmp"
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/azuredns"
	"github.com/denyfirst/rootwell/internal/certstore"
	"github.com/denyfirst/rootwell/internal/desec"
	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/dnsplace"
	"github.com/denyfirst/rootwell/internal/dnsupdate"
	"github.com/denyfirst/rootwell/internal/letsencrypt"
	"github.com/denyfirst/rootwell/internal/narrowkey"
	"github.com/denyfirst/rootwell/internal/route53"
	"github.com/denyfirst/rootwell/internal/vault"
)

// Given is a DNS key as a person gives it: the line the shell at Amazon or Azure
// ended with, a token of deSEC, or the key of a DNS server of their own.
type Given struct {
	Line string `json:"line"`
	// Token is the address of the token's page at deSEC, or its ID.
	Token  string `json:"token"`
	Secret string `json:"secret"` // of the token, or of the server's key

	Server    string `json:"server"`
	Zone      string `json:"zone"`
	Key       string `json:"key"`
	Algorithm string `json:"algorithm"`
}

var (
	// ErrLine says that a line is not what the shell at Amazon or Azure ended with.
	ErrLine = errors.New("not the line with the key")
	// ErrToken says that a token's page is not named.
	ErrToken = errors.New("no token is named")

	tokenIn = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
)

// nameIn is the DNS name a person wrote.
func nameIn(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// read says where the key is for, and what it is.
func (g Given) read() (At, string, error) {
	switch {
	case strings.TrimSpace(g.Line) != "":
		f := strings.Fields(g.Line)
		switch {
		case len(f) == 4 && f[0] == "route53":
			return At{Route53: &route53.Zone{ID: f[1], AccessKey: f[2]}}, f[3], nil
		case len(f) == 5 && f[0] == "azure":
			return At{Azure: &azuredns.Zone{ID: f[1], Tenant: f[2], App: f[3]}}, f[4], nil
		}
		return At{}, "", ErrLine
	case strings.TrimSpace(g.Server) != "":
		server := strings.TrimSpace(g.Server)
		if strings.ContainsFunc(server, func(r rune) bool { return r > ' ' && r != ':' && r != '.' && (r < '0' || r > '9') }) {
			server = nameIn(server)
		}
		return At{Own: &dnsupdate.Zone{Server: server, Name: nameIn(g.Zone), Key: nameIn(cmp.Or(g.Key, narrowkey.KeyName)), Algorithm: cmp.Or(g.Algorithm, "hmac-sha256")}},
			strings.TrimSpace(g.Secret), nil
	}
	id := tokenIn.FindString(strings.ToLower(g.Token))
	if id == "" {
		return At{}, "", ErrToken
	}
	return At{DeSEC: &DeSEC{TokenID: id}}, strings.TrimSpace(g.Secret), nil
}

// Give keeps the DNS key a person gives, as SetPlace does.
func (e *Engine) Give(ctx context.Context, id string, g Given) (Place, error) {
	at, secret, err := g.read()
	if err != nil {
		return Place{}, err
	}
	return e.SetPlace(ctx, id, at, secret)
}

// Need is a zone with records that no DNS key may write yet.
type Need struct {
	Zone    string
	Host    Host
	Records []string
	// Place is the ID of the place whose key is for this zone already, or "". Widen says
	// that this key only has to be let write these records too; without it the key is
	// not taken any more, and a new one takes its place.
	Place string
	Widen bool
	// Lines make a key for them, or let that one write them, by where the zone is:
	// route53, azure, bind or knot.
	Lines map[string]string
}

// Needs gathers what paths lack, by zone. The keys there are are at places.
func Needs(paths []Path, places []Place) []Need {
	var out []Need
	fresh := map[string]bool{}
	for _, p := range paths {
		if p.Place != "" || p.Zone == "" {
			continue
		}
		record := cmp.Or(p.Leads, p.Record)
		at := slices.IndexFunc(out, func(n Need) bool { return n.Zone == p.Zone })
		if at < 0 {
			at = len(out)
			out = append(out, Need{Zone: p.Zone, Host: p.Host})
		}
		if p.Reason == KeyRefused || p.Reason == KeyTooWide {
			fresh[p.Zone] = true
		}
		if !slices.Contains(out[at].Records, record) {
			out[at].Records = append(out[at].Records, record)
		}
	}
	for i := range out {
		n := &out[i]
		access, app := "", ""
		for _, p := range places {
			if !slices.ContainsFunc(p.Grants, func(g Grant) bool { return g.Zone == n.Zone }) {
				continue
			}
			n.Place, n.Widen, access, app = p.ID, !fresh[n.Zone], "", ""
			switch {
			case n.Widen && p.Route53 != nil:
				access = p.Route53.AccessKey
			case n.Widen && p.Azure != nil:
				app = p.Azure.App
			}
		}
		n.Lines = map[string]string{}
		for host, write := range map[string]func() (string, error){
			"route53": func() (string, error) { return narrowkey.Route53(n.Zone, n.Records, access) },
			"azure":   func() (string, error) { return narrowkey.Azure(n.Zone, n.Records, app) },
			"bind":    func() (string, error) { return narrowkey.BIND(n.Zone, n.Records) },
			"knot":    func() (string, error) { return narrowkey.Knot(n.Zone, n.Records) },
		} {
			if lines, err := write(); err == nil {
				n.Lines[host] = lines
			}
		}
	}
	return out
}

// ForProofs is the domain at deSEC which is for proofs alone, and in which a saved
// token may write every one: a CNAME into it is all another name needs. It is "" when
// there is none.
func ForProofs(places []Place) string {
	for _, p := range places {
		if p.DeSEC == nil {
			continue
		}
		for _, g := range p.Grants {
			if g.Record == "" {
				return g.Zone
			}
		}
	}
	return ""
}

// Works reports whether Rootwell is at r now, or about to be: something of it will
// have changed in a moment.
func (r Renewal) Works(now time.Time) bool {
	return !later(r.Next, now) && (r.Order != nil || r.Prove || r.Certificate == "" || r.Soon || !r.At.IsZero() && !now.Before(r.At))
}

// AfterRestore holds everything that goes out, when there is any: beside a server that
// still runs, two Rootwells would work at the same names. It says whether it did.
func AfterRestore(v *vault.Store) (bool, error) {
	holds := false
	err := v.Update(func(t *vault.Tx) error {
		for _, kind := range []string{kindRenewal, kindProof, kindRevoke, "delivery"} {
			ids, err := t.IDs(kind)
			if err != nil {
				return err
			}
			holds = holds || len(ids) > 0
		}
		if !holds {
			return nil
		}
		return put(t, kindHold, v.Index(kindHold, kindHold), hold{Since: time.Now()})
	})
	if err != nil {
		return false, ErrUnavailable
	}
	return holds, nil
}

// says are what a person is told when what they asked for was not done. The first that
// fits counts.
var says = []struct {
	err  error
	text string
}{
	{ErrNames, "Let's Encrypt gives certificates for names in the public DNS, up to 25 in one, and for no address."},
	{ErrNoAccount, "Agree to the terms of Let's Encrypt first."},
	{ErrNoPlace, "Give Rootwell a DNS key first."},
	{ErrPlaces, "Rootwell keeps 10 DNS keys. Remove one that nobody needs first."},
	{ErrOtherPlace, "This key is for another domain than the one it would replace."},
	{ErrAlready, "It renews by itself already."},
	{ErrNotFound, "It is not there any more."},
	{ErrReplaced, "A newer certificate has taken this one's place. Choose that one."},
	{ErrRunning, "Rootwell is at it already."},
	{ErrSoon, "The last try was less than 15 minutes ago. Wait a little: Let's Encrypt counts the tries."},
	{ErrLine, "This is not the line with the key. It is the last one the shell printed, and begins with “route53” or “azure”."},
	{ErrToken, "This is not the address of a token's page. It begins with https://desec.io/tokens/ and has a long number in it."},

	{desec.ErrTokenID, "This is the page of another token. Open the one whose secret you pasted, and copy the address of its page."},
	{desec.ErrManages, "This token can also manage your other tokens, so Rootwell does not take it. Make one with “Can manage tokens” off."},
	{desec.ErrOpen, "This token may still write every record. On its page at deSEC, the first policy has to stay empty, with “Can write” off."},
	{desec.ErrUsed, "This token may write everywhere in a domain that holds more than proofs. Name the record in its policy, under Subname."},
	{dnsplace.ErrWide, "This key may change more than the proofs, so Rootwell does not take it. Make one as shown here."},
	{dnsplace.ErrClock, "The key was refused because a clock is wrong. Look at the clock of Rootwell's server, and at that of your DNS server."},
	{dnsplace.ErrElsewhere, "This key may write no proof yet. Look at its policy: the type is TXT, and “Can write” is on."},
	{dnsplace.ErrNoZone, "The domain this key is for is not there."},
	{dnsplace.ErrPrivate, "This domain is private: nobody on the internet sees it, and Let's Encrypt does not either."},
	{dnsplace.ErrKey, "The key was refused. Look whether all of it was pasted. One that was just made may need a minute."},
	{dnsplace.ErrInput, "This is no key Rootwell can use. Look whether all of it was pasted."},
	{dnsplace.ErrBusy, "The DNS service asks to wait. Try again in a few minutes."},
	{dnsplace.ErrDown, "The DNS service did not answer. Try again in a moment."},
	{dnsplace.ErrAnswer, "The DNS service answered with something Rootwell cannot use."},

	{letsencrypt.ErrTerms, "The terms changed a moment ago. Read them again."},
	{letsencrypt.ErrLimit, "Let's Encrypt asks to wait. Try again in an hour."},
	{letsencrypt.ErrDown, "Let's Encrypt did not answer. Try again in a moment."},
	{letsencrypt.ErrAnswer, "Let's Encrypt answered with something Rootwell cannot use. Try again later."},

	{certstore.ErrFull, "Rootwell keeps 500 certificates, and has no room for another. Delete some that nobody needs."},
	{context.DeadlineExceeded, "It took too long. Try again in a moment."},
}

// Say tells a person why what they asked for was not done. It holds nothing Let's
// Encrypt or a DNS service sent.
func Say(err error) string {
	for _, s := range says {
		if errors.Is(err, s.err) {
			return s.text
		}
	}
	return "Rootwell could not do that. Try again."
}

// normal returns names as a certificate for them has them, and whether Let's Encrypt
// could give one.
func normal(names []string) ([]string, bool) {
	own := make([]string, len(names))
	for i, name := range names {
		own[i] = nameIn(name)
	}
	own = dnsname.Sorted(own)
	return own, dnsname.Certificates(own)
}
