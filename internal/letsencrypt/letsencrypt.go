// Package letsencrypt asks Let's Encrypt for certificates over ACME (RFC 8555),
// with the Go team's own client (ADR 0135).
//
// It knows one address and speaks to that one alone: every address the authority
// names for an order, a proof or a certificate must be on the same host. It goes
// through no proxy, follows no redirect and reads bounded answers.
//
// Each step stands alone and can be taken again, so a renewal that was cut off
// goes on where it stood: an order is placed, looked at by its address, checked
// and finished. What comes back is not believed until it is the certificate that
// was asked for and leads to a public root.
//
// Failures are a few reasons of Rootwell's own. What the authority wrote is never
// passed on.
package letsencrypt

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/denyfirst/rootwell/internal/dnsname"
)

// Directory is Let's Encrypt's address.
const Directory = "https://acme-v02.api.letsencrypt.org/directory"

const (
	// maxAnswer bounds every answer read.
	maxAnswer = 1 << 20
	// maxAddress bounds an address the authority names.
	maxAddress = 512
	// oneRequest bounds one request, and oneStep one step with all of its own: the
	// authority may look at a proof from several places before it answers.
	oneRequest = 30 * time.Second
	oneStep    = 3 * time.Minute
	// tries is how often a request is sent when the authority fails on its side.
	tries = 3
	// maxWait is the longest wait after a limit that is passed on. The longest
	// limit Let's Encrypt has counts a week.
	maxWait = 8 * 24 * time.Hour
)

// The reasons of a failure.
var (
	// ErrInput is something that is not sent.
	ErrInput = errors.New("letsencrypt: invalid input")
	// ErrDown is the authority out of reach, failing on its side, or not done in
	// time. The same step can be taken again.
	ErrDown = errors.New("letsencrypt: Let's Encrypt could not be reached")
	// ErrAnswer is an answer that is not one, or not to what was asked.
	ErrAnswer = errors.New("letsencrypt: the answer could not be used")
	// ErrLimit is a limit on how much one may ask for. Wait says how long.
	ErrLimit = errors.New("letsencrypt: a limit of Let's Encrypt was reached")
	// ErrAccount is a key that has no account, or one that was closed.
	ErrAccount = errors.New("letsencrypt: the key has no account")
	// ErrTerms is an agreement that is not the one agreed to.
	ErrTerms = errors.New("letsencrypt: the agreement changed")
	// ErrName is a name Let's Encrypt gives no certificate for.
	ErrName = errors.New("letsencrypt: no certificate is given for the name")
	// ErrCAA is a name whose CAA record leaves Let's Encrypt out.
	ErrCAA = errors.New("letsencrypt: a CAA record forbids it")
	// ErrProof is a proof the authority did not find, or found wrong.
	ErrProof = errors.New("letsencrypt: the proof was not found")
	// ErrRequest is a certificate request or a key that was refused.
	ErrRequest = errors.New("letsencrypt: the key or the request was refused")
	// ErrOrder is an order that is over: another has to be placed.
	ErrOrder = errors.New("letsencrypt: the order is over")
	// ErrCertificate is a certificate that is not the one asked for.
	ErrCertificate = errors.New("letsencrypt: the certificate is not the one asked for")
	// ErrClock is a certificate that begins later than now: this server's clock is behind.
	// Let's Encrypt dates each back by an hour. The same order gives it later.
	ErrClock = errors.New("letsencrypt: the certificate is not valid yet")
)

// Failure is a reason with what is known besides. It is what every step returns
// when it fails, but for a context that was stopped.
type Failure struct {
	Reason error
	// Wait is how long the authority asked to wait, when it said so.
	Wait time.Duration
	// Names are the certificate's names the failure is about, when it says.
	Names []string
}

func (f *Failure) Error() string { return f.Reason.Error() }
func (f *Failure) Unwrap() error { return f.Reason }

func fail(reason error) error { return &Failure{Reason: reason} }

// Client is one account's way to Let's Encrypt.
type Client struct {
	acme  *acme.Client
	http  *http.Client
	host  string
	roots func() (*x509.CertPool, error)
	now   func() time.Time
}

// New returns a client of Let's Encrypt for the account whose key is key.
func New(key *ecdsa.PrivateKey) (*Client, error) {
	return NewAt(Directory, key, &http.Client{Transport: &http.Transport{
		Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second,
		IdleConnTimeout: 30 * time.Second, MaxIdleConns: 2, MaxConnsPerHost: 2,
		MaxResponseHeaderBytes: 64 << 10, ForceAttemptHTTP2: true,
	}}, x509.SystemCertPool)
}

// NewAt returns a client of the authority at directory, whose certificates lead
// to roots. Tests alone use it, for an authority of their own; internal/
// architecture holds the program to New.
func NewAt(directory string, key *ecdsa.PrivateKey, hc *http.Client, roots func() (*x509.CertPool, error)) (*Client, error) {
	u, err := url.Parse(directory)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		hc == nil || roots == nil || !accountKey(key) {
		return nil, fail(ErrInput)
	}
	base := hc.Transport
	if base == nil {
		return nil, fail(ErrInput)
	}
	own := &http.Client{
		Timeout: oneRequest, Transport: &oneHost{host: u.Host, base: base},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Client{
		acme: &acme.Client{Key: key, DirectoryURL: directory, HTTPClient: own, UserAgent: "Rootwell", RetryBackoff: again},
		http: own, host: u.Host, roots: roots, now: time.Now,
	}, nil
}

// accountKey reports whether key is of the one kind an account has here.
func accountKey(key *ecdsa.PrivateKey) bool {
	return key != nil && key.Curve == elliptic.P256()
}

// again says how long to wait before a request is sent again, or 0 for not again.
// A limit is not waited for here: it may last days.
func again(n int, _ *http.Request, res *http.Response) time.Duration {
	if n >= tries || res.StatusCode == http.StatusTooManyRequests {
		return 0
	}
	return time.Duration(n) * time.Second
}

var errElsewhere = errors.New("letsencrypt: an address on another host")

// oneHost sends requests to one host alone, and bounds what comes back.
type oneHost struct {
	host string
	base http.RoundTripper
}

func (o *oneHost) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != o.host || r.URL.User != nil {
		return nil, errElsewhere
	}
	res, err := o.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	res.Body = &bounded{body: res.Body, left: maxAnswer}
	return res, nil
}

// bounded ends an answer that is too long with an error, so no part of it is taken
// for the whole.
type bounded struct {
	body io.ReadCloser
	left int64
}

func (b *bounded) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errors.New("letsencrypt: too long an answer")
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.body.Read(p)
	b.left -= int64(n)
	return n, err
}

func (b *bounded) Close() error { return b.body.Close() }

// address reports whether u is an address on the authority's own host that can be
// kept and asked for later.
func (c *Client) address(u string) bool {
	if len(u) > maxAddress {
		return false
	}
	for i := range len(u) {
		if u[i] <= ' ' || u[i] > '~' {
			return false
		}
	}
	p, err := url.Parse(u)
	return err == nil && p.Scheme == "https" && p.Host == c.host && p.User == nil && p.Fragment == "" && strings.HasPrefix(p.Path, "/")
}

// step bounds one step, and turns what stopped it into a Failure. asked is what an
// "unauthorized" means there.
func step(ctx context.Context, asked error, do func(context.Context) error) error {
	inner, cancel := context.WithTimeout(ctx, oneStep)
	defer cancel()
	err := do(inner)
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return ctx.Err()
	}
	return failure(err, asked)
}

// failure names what err means.
func failure(err, asked error) error {
	var own *Failure
	var problem *acme.Error
	var order *acme.OrderError
	var proof *acme.AuthorizationError
	var request *url.Error
	switch {
	case errors.As(err, &own):
		return own
	case errors.As(err, &proof):
		for _, e := range proof.Errors {
			if errors.As(e, &problem) {
				return problemFailure(problem, ErrProof)
			}
		}
		return fail(ErrProof)
	case errors.As(err, &order):
		if order.Problem == nil {
			return fail(ErrOrder)
		}
		f := problemFailure(order.Problem, ErrOrder)
		if errors.Is(f, ErrAnswer) || errors.Is(f, ErrDown) {
			f.Reason = ErrOrder // the order is over, whatever stopped it
		}
		return f
	case errors.As(err, &problem):
		return problemFailure(problem, asked)
	case errors.Is(err, acme.ErrNoAccount):
		return fail(ErrAccount)
	case errors.Is(err, errElsewhere):
		return fail(ErrAnswer)
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &request):
		return fail(ErrDown)
	}
	return fail(ErrAnswer)
}

// problemFailure names what a problem document means. Its words stay unread.
func problemFailure(p *acme.Error, asked error) *Failure {
	f := &Failure{Reason: reasonOf(p.ProblemType, p.StatusCode, asked)}
	for _, s := range p.Subproblems {
		if s.Identifier == nil || s.Identifier.Type != "dns" || len(f.Names) == dnsname.MaxNames {
			continue
		}
		if dnsname.Certificate(s.Identifier.Value) && !slices.Contains(f.Names, s.Identifier.Value) {
			f.Names = append(f.Names, s.Identifier.Value)
		}
		// Several names can fail in different ways. The first says which, when the
		// whole only says that some did.
		if errors.Is(f.Reason, ErrAnswer) {
			f.Reason = reasonOf(s.Type, 0, asked)
		}
	}
	if errors.Is(f.Reason, ErrLimit) {
		if wait, ok := acme.RateLimit(&acme.Error{ProblemType: "urn:ietf:params:acme:error:rateLimited", Header: p.Header}); ok && wait > 0 {
			f.Wait = min(wait, maxWait)
		}
	}
	return f
}

func reasonOf(kind string, status int, asked error) error {
	kind, _ = strings.CutPrefix(kind, "urn:ietf:params:acme:error:")
	switch kind {
	case "rateLimited":
		return ErrLimit
	case "accountDoesNotExist":
		return ErrAccount
	case "userActionRequired":
		return ErrTerms
	case "rejectedIdentifier", "unsupportedIdentifier":
		return ErrName
	case "caa":
		return ErrCAA
	case "dns", "incorrectResponse", "connection", "tls":
		return ErrProof
	case "badCSR", "badPublicKey", "badSignatureAlgorithm":
		return ErrRequest
	case "orderNotReady":
		return ErrOrder
	case "unauthorized":
		return asked
	}
	switch {
	case status == http.StatusTooManyRequests:
		return ErrLimit
	case status >= 500:
		return ErrDown
	case status == http.StatusNotFound && errors.Is(asked, ErrOrder):
		return ErrOrder
	}
	return ErrAnswer
}
