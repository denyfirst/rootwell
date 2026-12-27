// Package websiteprobe is an explicit, authenticated-caller-only TLS
// diagnostic capability. It never sends HTTP or fetches certificate URLs.
package websiteprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/denyfirst/rootwell/internal/websitechain"
)

var (
	ErrUnavailable = errors.New("website connections require Linux or Linux Docker; native preview stays offline")
	ErrBlocked     = errors.New("destination refused: Rootwell does not connect to its own machine, link-local, reserved or metadata addresses")
	ErrNotFound    = errors.New("the name was not found in DNS")
	ErrDNS         = errors.New("DNS did not answer")
	ErrRefused     = errors.New("nothing answers on this port")
	ErrTimeout     = errors.New("no answer in time")
	ErrNotTLS      = errors.New("the server answered, but not with TLS")
	ErrHandshake   = errors.New("the server did not finish a secure connection")
	ErrOldKeys     = errors.New("the server refused a current greeting and took RSA key exchange")
	ErrTooMany     = errors.New("the server sends more certificates than Rootwell reads")
	ErrUnreadable  = errors.New("the server sends a certificate that cannot be read")
	ErrConnection  = errors.New("TLS observation could not complete; no certificate trust result is available")
	ErrTrustStore  = errors.New("server trust store is unavailable; no trust result is available")
)

// Failure carries the address a failed check reached, when it reached one.
type Failure struct {
	Err     error
	Address string
}

func (f *Failure) Error() string { return f.Err.Error() }
func (f *Failure) Unwrap() error { return f.Err }

// Timeout bounds one whole check: lookup, up to three connections and their
// handshakes.
const Timeout = 15 * time.Second

const (
	dialTimeout      = 3 * time.Second
	handshakeTimeout = 5 * time.Second
	maxAddresses     = 16
	maxConnections   = 3
)

type dependencies struct {
	lookup func(context.Context, string, string) ([]netip.Addr, error)
	dial   func(context.Context, string, string) (net.Conn, error)
	roots  func() (*x509.CertPool, error)
	now    func() time.Time
}

// Available excludes native verifiers with ambient AIA/root network access.
func Available() bool { return runtime.GOOS == "linux" }

// Probe looks the name up once and connects only to the checked numeric
// addresses, three times at most: to one IPv4 and one IPv6 address, once more
// with classic key exchange, and once to ask whether the server takes RSA key
// exchange. The caller owns authorization, concurrency and rate limits.
// saved are roots the person saved in Certificates.
func Probe(ctx context.Context, target Target, saved []*x509.Certificate, permit func() bool) (websitechain.Report, error) {
	if !Available() {
		return websitechain.Report{}, ErrUnavailable
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: -1}
	return probe(ctx, target, saved, permit, dependencies{net.DefaultResolver.LookupNetIP, dialer.DialContext, x509.SystemCertPool, time.Now})
}

func probe(ctx context.Context, target Target, saved []*x509.Certificate, permit func() bool, deps dependencies) (websitechain.Report, error) {
	if canonical, err := ParseTarget(target.String()); err != nil || canonical != target {
		return websitechain.Report{}, ErrTarget
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	allowed := func() bool { return ctx.Err() == nil && permit != nil && permit() }
	if !allowed() {
		return websitechain.Report{}, ErrConnection
	}
	roots, err := deps.roots()
	if err != nil || roots == nil || roots.Equal(x509.NewCertPool()) {
		return websitechain.Report{}, ErrTrustStore
	}
	if !allowed() {
		return websitechain.Report{}, ErrConnection
	}
	var addresses []netip.Addr
	if target.IsAddress() {
		addresses = []netip.Addr{netip.MustParseAddr(target.Host)}
	} else {
		addresses, err = deps.lookup(ctx, "ip", target.Host)
		var dnsErr *net.DNSError
		switch {
		case err != nil && errors.As(err, &dnsErr) && dnsErr.IsNotFound:
			return websitechain.Report{}, ErrNotFound
		case err != nil:
			return websitechain.Report{}, ErrDNS
		case len(addresses) == 0:
			return websitechain.Report{}, ErrNotFound
		case len(addresses) > maxAddresses:
			return websitechain.Report{}, ErrBlocked
		}
	}
	// Every answer must be allowed: a name that also points at a refused
	// address is refused as a whole.
	for _, ip := range addresses {
		if !allowedAddress(ip) {
			return websitechain.Report{}, ErrBlocked
		}
	}
	// IPv4 first: container networks often have no IPv6 route.
	var candidates []netip.Addr
	for _, want4 := range []bool{true, false} {
		for _, ip := range addresses {
			if ip = ip.Unmap(); ip.Is4() == want4 {
				candidates = append(candidates, ip)
				break
			}
		}
	}
	var last error = ErrConnection
	lastAddress := ""
	connections := 0
	retried := false // one classic attempt per check
	for _, ip := range candidates {
		if !allowed() {
			break
		}
		address := ip.String()
		connections++
		r, err := observe(ctx, deps, target, address, roots, saved, allowed, current)
		if err == nil {
			return r, nil
		}
		if (errors.Is(err, errSilent) || errors.Is(err, errClosed)) && !retried {
			retried = true
			connections++
			r, retryErr := observe(ctx, deps, target, address, roots, saved, allowed, classic)
			if retryErr == nil {
				r.Findings = append(r.Findings, websitechain.Finding{Code: "classic-key-exchange", Level: "note",
					Title:        "The first connection failed; a second one without post-quantum key exchange worked",
					Detail:       "Current browsers greet a server with a larger message for post-quantum key exchange. This server, a firewall or load balancer in front of it, or the network between Rootwell and the server dropped that message.",
					Action:       "If visitors with current browsers cannot connect, update the firewall or load balancer in front of this server.",
					Certificates: []string{}})
				return r, nil
			}
			// A second connection that ran out of the check's time says nothing
			// about the server; the first one's answer stands.
			if !errors.Is(retryErr, errUnauthorized) {
				err = retryErr
			}
		}
		if (errors.Is(err, errClosed) || errors.Is(err, errNothingCommon)) && connections < maxConnections && allowed() {
			connections++
			if _, answer := observe(ctx, deps, target, address, roots, saved, allowed, askOldKeys); errors.Is(answer, ErrOldKeys) {
				err = answer
			}
		}
		if errors.Is(err, errUnauthorized) {
			break
		}
		last, lastAddress = err, address
		if !errors.Is(err, ErrRefused) && !errors.Is(err, ErrTimeout) {
			break // the server answered; another address would not say more
		}
	}
	// A check whose session is over says nothing. One that ran out of time says
	// what it learned before that, at the first address too (ADR 0125).
	if lastAddress == "" || !permit() {
		return websitechain.Report{}, ErrConnection
	}
	if errors.Is(last, errSilent) || errors.Is(last, errClosed) || errors.Is(last, errNothingCommon) {
		last = ErrHandshake
	}
	return websitechain.Report{}, &Failure{Err: last, Address: lastAddress}
}

// How a greeting can end without a certificate: no answer to it, a closed
// connection, or the server's word that it shares no encryption with it.
var (
	errSilent        = errors.New("no answer to the greeting")
	errClosed        = errors.New("connection closed during the greeting")
	errNothingCommon = errors.New("no encryption in common")
	errUnauthorized  = errors.New("check no longer authorized")
)

// greeting is what a connection offers the server.
type greeting int

const (
	current    greeting = iota // what Go offers: TLS 1.3 and 1.2, post-quantum key exchange first
	classic                    // the same without post-quantum key exchange
	askOldKeys                 // only RSA key exchange, to learn whether the server takes it
)

// oldKeySuites exchange keys by RSA alone. TLS no longer allows them (RFC
// 10015) and Go does not offer them. Rootwell asks a server that refused a
// current greeting whether it takes one, and hangs up at its answer, before
// any key is exchanged (ADR 0121).
var oldKeySuites = []uint16{
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384, // #nosec G402 -- a question the server answers, never a key exchange
	tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA256,
}

// observe makes one connection and one handshake to a numeric address, with
// the target name as SNI when it is a name.
func observe(ctx context.Context, deps dependencies, target Target, address string, roots *x509.CertPool, saved []*x509.Certificate, allowed func() bool, offer greeting) (websitechain.Report, error) {
	conn, err := deps.dial(ctx, "tcp", net.JoinHostPort(address, strconv.Itoa(target.Port)))
	if err != nil || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		if !allowed() {
			return websitechain.Report{}, errUnauthorized
		}
		return websitechain.Report{}, dialFailure(err)
	}
	defer conn.Close()
	if !allowed() {
		return websitechain.Report{}, errUnauthorized
	}
	deadline, _ := ctx.Deadline()
	if limit := time.Now().Add(handshakeTimeout); limit.Before(deadline) {
		deadline = limit
	}
	if conn.SetDeadline(deadline) != nil {
		return websitechain.Report{}, ErrConnection
	}
	// Interrupt blocked reads promptly on request cancellation. HandshakeContext
	// also cancels; this covers socket operations below and never outlives conn.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	bounded := &boundedConn{Conn: conn, remainingRead: 256 << 10, remainingWrite: 64 << 10}
	var observed []*x509.Certificate
	config := &tls.Config{
		MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true,
		// Diagnostic capture only. No application data or secrets are sent.
		// Trust/hostname/usage/signatures are checked separately by Analyze;
		// an untrusted peer must remain observable, never implicitly trusted.
		InsecureSkipVerify: true, // #nosec G402 -- deliberately observe invalid chains, independently verified below
		VerifyConnection: func(state tls.ConnectionState) error {
			if !allowed() || len(state.PeerCertificates) == 0 {
				return ErrConnection
			}
			if offer == askOldKeys {
				return ErrOldKeys // the server took one; no key was exchanged yet
			}
			if len(state.PeerCertificates) > websitechain.MaxCertificates {
				return ErrTooMany
			}
			size := 0
			for _, c := range state.PeerCertificates {
				if c == nil {
					return ErrConnection
				}
				if len(c.Raw) > websitechain.MaxCertificateBytes-size {
					return ErrTooMany
				}
				size += len(c.Raw)
			}
			observed = state.PeerCertificates
			return nil
		},
	}
	if !target.IsAddress() {
		config.ServerName = target.Host
	}
	switch offer {
	case classic:
		config.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	case askOldKeys:
		// TLS 1.3 has no RSA key exchange. This connection ends in
		// VerifyConnection, before any key is exchanged.
		config.MaxVersion = tls.VersionTLS12 // #nosec G402 -- a question about TLS 1.2, never a connection that is used
		config.CipherSuites = oldKeySuites
	}
	secure := tls.Client(bounded, config)
	handshakeErr := secure.HandshakeContext(ctx)
	if !allowed() {
		return websitechain.Report{}, errUnauthorized
	}
	if handshakeErr != nil && observed == nil {
		return websitechain.Report{}, handshakeFailure(handshakeErr)
	}
	state := secure.ConnectionState()
	// Close the raw socket: no application request, session reuse or TLS
	// shutdown exchange. The certificates are the entire observation.
	_ = conn.Close()
	// A certificate sent twice is analyzed once and named.
	var unique, repeated []*x509.Certificate
	for _, c := range observed {
		if containsCertificate(unique, c) {
			repeated = append(repeated, c)
		} else {
			unique = append(unique, c)
		}
	}
	r, err := websitechain.AnalyzeWithSaved(unique, roots, saved, target.Host, deps.now().UTC())
	if err != nil || !allowed() {
		return websitechain.Report{}, errUnauthorized
	}
	r.Address, r.Port = address, target.Port
	if len(repeated) > 0 {
		r.Findings = append(r.Findings, websitechain.Finding{Code: "repeated", Level: "attention",
			Title:        "The server sends the same certificate more than once",
			Detail:       "Each certificate is needed once. Some apps refuse a chain with repeats.",
			Action:       "Remove the repeated certificate from the server's certificate file.",
			Certificates: []string{}})
		if r.State == "verified" {
			r.State = "attention"
		}
	}
	switch {
	case handshakeErr != nil:
		// The certificates arrive before the server proves it holds the
		// website certificate's key, and anyone can send a copy of a public
		// certificate. A handshake that did not finish proves nothing, so it
		// is never verified (ADR 0100). A server that requires a client
		// certificate over TLS 1.2 has proved its key by then, but only a
		// finished handshake tells Rootwell so.
		r.TLS = ""
		r.Findings = append(r.Findings, websitechain.Finding{Code: "handshake-incomplete", Level: "attention",
			Title:        "Rootwell could not confirm that the server holds the certificate's key",
			Detail:       "The certificates below were received, but the connection ended before it was complete. Anyone can send a copy of a public certificate; only a complete connection shows that the server has its key. A server that asks visitors for a client certificate can also end it here.",
			Action:       "If this website asks visitors for a client certificate, this is expected. If not, check that the server's key and certificate files belong together.",
			Certificates: []string{}})
		if r.State == "verified" {
			r.State = "attention"
		}
	case state.Version == tls.VersionTLS13:
		r.TLS = "TLS 1.3"
	default:
		r.TLS = "TLS 1.2"
	}
	return r, nil
}

func containsCertificate(list []*x509.Certificate, c *x509.Certificate) bool {
	for _, l := range list {
		if l.Equal(c) {
			return true
		}
	}
	return false
}

func dialFailure(err error) error {
	var netErr net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return ErrRefused
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return ErrTimeout
	case errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH):
		return ErrTimeout
	}
	return ErrConnection
}

func handshakeFailure(err error) error {
	var header tls.RecordHeaderError
	var op *net.OpError
	switch {
	case errors.Is(err, ErrOldKeys) || errors.Is(err, ErrTooMany):
		return err
	case strings.HasSuffix(err.Error(), tooLongForGo):
		return ErrTooMany
	case strings.HasPrefix(err.Error(), unreadableToGo) || strings.HasPrefix(err.Error(), keyTooLargeForGo):
		return ErrUnreadable
	case errors.As(err, &header):
		return ErrNotTLS
	case errors.As(err, &op) && op.Op == "remote error":
		// The server sent a TLS alert. crypto/tls keeps the alert's type to
		// itself; its text is the same as that of an AlertError.
		if said := op.Err.Error(); said == handshakeFailureAlert.Error() || said == insufficientSecurityAlert.Error() {
			return errNothingCommon
		}
		return ErrHandshake
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE):
		return errClosed
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded):
		return errSilent
	}
	return ErrHandshake
}

// What crypto/tls says of certificates it does not take, before Rootwell is
// asked about them. It has no error values for these; the tests hold the words.
const (
	tooLongForGo     = "exceeds maximum of 262144 bytes" // the certificates together
	unreadableToGo   = "tls: failed to parse certificate from server: "
	keyTooLargeForGo = "tls: server sent certificate containing RSA key larger than "
)

// The alerts of a server that shares no encryption with the client (RFC 9846,
// section 6.2).
const (
	handshakeFailureAlert     = tls.AlertError(40)
	insufficientSecurityAlert = tls.AlertError(71)
)

// boundedConn bounds what one connection may send and be sent. Before a
// handshake is over, only certificates are as large as what it reads.
type boundedConn struct {
	net.Conn
	remainingRead, remainingWrite int
}

func (c *boundedConn) Read(p []byte) (int, error) {
	if c.remainingRead <= 0 {
		return 0, ErrTooMany
	}
	if len(p) > c.remainingRead {
		p = p[:c.remainingRead]
	}
	n, err := c.Conn.Read(p)
	c.remainingRead -= n
	return n, err
}

func (c *boundedConn) Write(p []byte) (int, error) {
	if len(p) > c.remainingWrite {
		return 0, io.ErrShortWrite
	}
	n, err := c.Conn.Write(p)
	c.remainingWrite -= n
	return n, err
}
