package letsencrypt

import (
	"context"
	"errors"
	"slices"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/denyfirst/rootwell/internal/certinspect"
	"github.com/denyfirst/rootwell/internal/dnsname"
)

// State is where an order stands.
type State int

const (
	// Pending is an order whose proofs are not all found yet.
	Pending State = iota + 1
	// Ready is one whose proofs were found: it can be finished.
	Ready
	// Issued is one whose certificate was made.
	Issued
	// Over is one that gives no certificate any more.
	Over
)

// Proof is what shows that a name is the person's: Value, in a TXT record at
// Record.
type Proof struct {
	Name   string // as in the certificate, "*." included
	Record string
	Value  string
	Done   bool // found before, and still believed

	at        string
	challenge *acme.Challenge
}

// Order is one certificate that was asked for.
type Order struct {
	Address string
	Names   []string
	State   State
	Expires time.Time
	Proofs  []Proof

	finish, certificate string
}

// Place asks for a certificate for names and returns the order's address, which is
// all that has to be kept to go on after a crash.
func (c *Client) Place(ctx context.Context, names []string) (string, error) {
	if !dnsname.Certificates(names) {
		return "", fail(ErrInput)
	}
	var at string
	err := step(ctx, ErrAccount, func(ctx context.Context) error {
		if err := c.account(ctx); err != nil {
			return err
		}
		o, err := c.acme.AuthorizeOrder(ctx, acme.DomainIDs(names...))
		if err != nil {
			return err
		}
		if !c.address(o.URI) || !sameNames(o.Identifiers, names) {
			return fail(ErrAnswer)
		}
		at = o.URI
		return nil
	})
	return at, err
}

// Look reads the order at address, which was placed for names, and its proofs.
func (c *Client) Look(ctx context.Context, address string, names []string) (Order, error) {
	if !c.address(address) || !dnsname.Certificates(names) {
		return Order{}, fail(ErrInput)
	}
	order := Order{Address: address, Names: slices.Clone(names)}
	err := step(ctx, ErrOrder, func(ctx context.Context) error {
		if err := c.account(ctx); err != nil {
			return err
		}
		o, err := c.acme.GetOrder(ctx, address)
		if err != nil {
			return err
		}
		if !sameNames(o.Identifiers, names) || o.Expires.IsZero() {
			return fail(ErrAnswer)
		}
		order.Expires, order.finish, order.certificate = o.Expires.UTC(), o.FinalizeURL, o.CertURL
		switch o.Status {
		case acme.StatusPending:
			order.State = Pending
			return c.proofs(ctx, &order, o.AuthzURLs)
		case acme.StatusReady, acme.StatusProcessing:
			order.State = Ready
		case acme.StatusValid:
			order.State = Issued
		case acme.StatusInvalid:
			order.State = Over
		default:
			return fail(ErrAnswer)
		}
		return nil
	})
	if err != nil {
		return Order{}, err
	}
	return order, nil
}

// proofs reads what each name of a pending order is proven by.
func (c *Client) proofs(ctx context.Context, order *Order, addresses []string) error {
	if len(addresses) != len(order.Names) {
		return fail(ErrAnswer)
	}
	for _, at := range addresses {
		if !c.address(at) {
			return fail(ErrAnswer)
		}
		a, err := c.acme.GetAuthorization(ctx, at)
		if err != nil {
			return err
		}
		name := a.Identifier.Value
		if a.Wildcard {
			name = "*." + name
		}
		if a.Identifier.Type != "dns" || !slices.Contains(order.Names, name) ||
			slices.ContainsFunc(order.Proofs, func(p Proof) bool { return p.Name == name }) {
			return fail(ErrAnswer)
		}
		p := Proof{Name: name, Record: dnsname.Challenge(name), at: at}
		switch a.Status {
		case acme.StatusValid:
			p.Done = true
		case acme.StatusPending:
			for _, ch := range a.Challenges {
				if ch.Type == "dns-01" && p.challenge == nil {
					p.challenge = ch
				}
			}
			if p.challenge == nil || !c.address(p.challenge.URI) || !token(p.challenge.Token) {
				return fail(ErrAnswer)
			}
			if p.Value, err = c.acme.DNS01ChallengeRecord(p.challenge.Token); err != nil || !dnsname.Proof(p.Value) {
				return fail(ErrAnswer)
			}
		default:
			// A proof that failed, ended or was taken back takes the order with it.
			order.State, order.Proofs = Over, nil
			return nil
		}
		order.Proofs = append(order.Proofs, p)
	}
	return nil
}

// token reports whether t is one RFC 8555 allows: base64url with room for 128 bits
// at least.
func token(t string) bool {
	if len(t) < 22 || len(t) > 256 {
		return false
	}
	for i := range len(t) {
		c := t[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func sameNames(ids []acme.AuthzID, names []string) bool {
	got := make([]string, 0, len(ids))
	for _, id := range ids {
		if id.Type != "dns" {
			return false
		}
		got = append(got, id.Value)
	}
	slices.Sort(got)
	return slices.Equal(got, names)
}

// Check asks Let's Encrypt to look for the proofs of order, as Look returned it,
// and waits for what it finds. Each has to be shown by every name server first: one
// that is not found ends the order.
func (c *Client) Check(ctx context.Context, order Order) error {
	if order.State != Pending || len(order.Proofs) != len(order.Names) {
		return fail(ErrInput)
	}
	return step(ctx, ErrOrder, func(ctx context.Context) error {
		if err := c.account(ctx); err != nil {
			return err
		}
		for _, p := range order.Proofs {
			if p.Done || p.challenge.Status != acme.StatusPending {
				continue
			}
			if _, err := c.acme.Accept(ctx, p.challenge); err != nil {
				return err
			}
		}
		// Every answer is waited for, so the names that failed are told together.
		var first *Failure
		for _, p := range order.Proofs {
			if p.Done {
				continue
			}
			_, err := c.acme.WaitAuthorization(ctx, p.at)
			if err == nil {
				continue
			}
			var refused *acme.AuthorizationError
			if !errors.As(err, &refused) {
				return err
			}
			var f *Failure
			if !errors.As(failure(err, ErrOrder), &f) {
				return err
			}
			if first == nil {
				first = &Failure{Reason: f.Reason, Wait: f.Wait}
			}
			if errors.Is(f.Reason, first.Reason) {
				first.Names = append(first.Names, p.Name)
			}
		}
		if first != nil {
			return first
		}
		return nil
	})
}

// Finish sends the certificate request of order and returns the certificate with
// those that lead to its root, each in DER. An order whose certificate was made
// before gives the same one again, so a crash between the two loses nothing.
//
// Nothing is returned but the certificate that was asked for: certificate says what
// that takes.
func (c *Client) Finish(ctx context.Context, order Order, request []byte) ([][]byte, error) {
	if order.State != Ready && order.State != Issued || !c.address(order.Address) {
		return nil, fail(ErrInput)
	}
	csr, err := certinspect.ParseRequestDER(request)
	if err != nil || csr.CheckSignature() != nil || !slices.Equal(dnsname.Sorted(csr.DNSNames), order.Names) ||
		len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) != 0 {
		return nil, fail(ErrInput)
	}
	var chain [][]byte
	err = step(ctx, ErrOrder, func(ctx context.Context) error {
		if err := c.account(ctx); err != nil {
			return err
		}
		o, err := c.acme.WaitOrder(ctx, order.Address)
		if err != nil {
			return err
		}
		if o.Status == acme.StatusValid {
			if !c.address(o.CertURL) {
				return fail(ErrAnswer)
			}
			chain, err = c.acme.FetchCert(ctx, o.CertURL, true)
			return err
		}
		o.URI = order.Address
		if !c.address(o.FinalizeURL) {
			return fail(ErrAnswer)
		}
		chain, _, err = c.acme.CreateCertFromOrder(ctx, o, request, true)
		return err
	})
	if err != nil {
		return nil, err
	}
	roots, err := c.roots()
	if err != nil {
		return nil, fail(ErrCertificate)
	}
	if err := certificate(chain, csr.RawSubjectPublicKeyInfo, order.Names, roots, c.now()); err != nil {
		return nil, err
	}
	return chain, nil
}
