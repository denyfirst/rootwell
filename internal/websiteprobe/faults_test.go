package websiteprobe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/denyfirst/rootwell/internal/websitechain"
)

// rsaFixture is a website certificate with an RSA key, which RSA key exchange
// needs, and the pool that holds its root.
func rsaFixture(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	now := time.Now()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "website.example.org"}, DNSNames: []string{"website.example.org"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if c, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

// probeAt probes website.example.org at the given addresses.
func probeAt(t *testing.T, roots *x509.CertPool, dial func(context.Context, string, string) (net.Conn, error), ips ...string) (websitechain.Report, error) {
	t.Helper()
	return probe(context.Background(), Target{"website.example.org", 443}, nil, func() bool { return true }, dependencies{
		lookup: lookupOnly(t, "website.example.org", ips...), dial: dial,
		roots: func() (*x509.CertPool, error) { return roots, nil }, now: time.Now,
	})
}

// alertAlways answers every greeting with one fatal TLS alert.
func alertAlways(code byte) func(int, net.Conn) error {
	return func(_ int, conn net.Conn) error {
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, make([]byte, int(header[3])<<8|int(header[4]))); err != nil {
			return err
		}
		_, err := conn.Write([]byte{21, 3, 3, 0, 2, 2, code})
		return err
	}
}

// A server that takes RSA key exchange and nothing current refuses a current
// greeting, with an alert or by hanging up. Either way it is named, and no
// server is that merely refuses.
func TestAServerThatTakesOnlyRSAKeyExchangeIsNamed(t *testing.T) {
	certificate, roots := rsaFixture(t)
	only := func(suites ...uint16) func(int, net.Conn) error {
		return func(_ int, conn net.Conn) error {
			_ = tls.Server(conn, &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: suites, Certificates: []tls.Certificate{certificate}}).Handshake()
			return nil
		}
	}
	// As Windows does: no alert, the connection just ends.
	hangsUp := func(n int, conn net.Conn) error {
		if n < 2 {
			_, _ = io.ReadFull(conn, make([]byte, 5))
			return conn.Close()
		}
		return only(tls.TLS_RSA_WITH_AES_256_CBC_SHA)(n, conn)
	}
	insufficient := func(n int, conn net.Conn) error {
		if n == 0 {
			return alertAlways(71)(n, conn)
		}
		return only(tls.TLS_RSA_WITH_AES_128_GCM_SHA256)(n, conn)
	}
	for _, tc := range []struct {
		name   string
		behave func(int, net.Conn) error
		want   error
		dials  int
	}{
		{"AES-128-GCM", only(tls.TLS_RSA_WITH_AES_128_GCM_SHA256), ErrOldKeys, 2},
		{"AES-256-GCM", only(tls.TLS_RSA_WITH_AES_256_GCM_SHA384), ErrOldKeys, 2},
		{"AES-128-CBC", only(tls.TLS_RSA_WITH_AES_128_CBC_SHA), ErrOldKeys, 2},
		{"AES-128-CBC-SHA256", only(tls.TLS_RSA_WITH_AES_128_CBC_SHA256), ErrOldKeys, 2},
		{"AES-256-CBC", only(tls.TLS_RSA_WITH_AES_256_CBC_SHA), ErrOldKeys, 2},
		{"says that the offer is too weak", insufficient, ErrOldKeys, 2},
		{"hangs up instead of an alert", hangsUp, ErrOldKeys, 3},
		{"refuses this one too", alertAlways(40), ErrHandshake, 2},
		// protocol_version and internal_error have nothing to do with the
		// encryption offered: they are not asked.
		{"speaks no TLS 1.2", alertAlways(70), ErrHandshake, 1},
		{"has a fault of its own", alertAlways(80), ErrHandshake, 1},
		{"takes current encryption", only(tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256), nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newServer(t, tc.behave)
			r, err := probeAt(t, roots, srv.dial, "fd00::5", "10.0.0.5")
			if tc.want == nil {
				if err != nil || r.State != "verified" || len(srv.dialed) != tc.dials {
					t.Fatalf("%+v %v, dialed %v", r, err, srv.dialed)
				}
				return
			}
			var failure *Failure
			if !errors.Is(err, tc.want) || !errors.As(err, &failure) || failure.Address != "10.0.0.5" || len(r.Presented) != 0 || len(srv.dialed) != tc.dials {
				t.Fatalf("got %+v %v, dialed %v", r, err, srv.dialed)
			}
			for _, address := range srv.dialed {
				if address != "10.0.0.5:443" {
					t.Fatal("another address was asked:", srv.dialed)
				}
			}
		})
	}
}

// heard keeps the bytes a server read.
type heard struct {
	net.Conn
	mu  sync.Mutex
	raw bytes.Buffer
}

func (h *heard) Read(p []byte) (int, error) {
	n, err := h.Conn.Read(p)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.raw.Write(p[:n])
	return n, err
}

// RSA key exchange is asked about, never used: a current greeting does not
// offer it, the question offers nothing else, and Rootwell hangs up at the
// answer, before it would send the server a key.
func TestRSAKeyExchangeIsAskedAboutAndNeverUsed(t *testing.T) {
	certificate, roots := rsaFixture(t)
	var offered [][]uint16
	var versions [][]uint16
	var conns []*heard
	srv := newServer(t, func(_ int, conn net.Conn) error {
		h := &heard{Conn: conn}
		conns = append(conns, h)
		err := tls.Server(h, &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: oldKeySuites, Certificates: []tls.Certificate{certificate},
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				offered, versions = append(offered, hello.CipherSuites), append(versions, hello.SupportedVersions)
				return nil, nil
			}}).Handshake()
		if err == nil {
			return errors.New("the handshake was finished")
		}
		return nil
	})
	if _, err := probeAt(t, roots, srv.dial, "10.0.0.5"); !errors.Is(err, ErrOldKeys) {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-srv.done; err != nil {
			t.Fatal(err)
		}
	}
	if len(offered) != 2 || !slices.Equal(offered[1], oldKeySuites) || !slices.Equal(versions[1], []uint16{tls.VersionTLS12}) {
		t.Fatalf("offered %x with %x", offered, versions)
	}
	for _, suite := range offered[0] {
		for _, old := range tls.InsecureCipherSuites() {
			if suite == old.ID {
				t.Fatalf("a current greeting offers %s", old.Name)
			}
		}
	}
	// The records the server got: one greeting, then an alert. A key would
	// come in a second handshake record.
	raw, kinds := conns[1].raw.Bytes(), []byte{}
	for len(raw) >= 5 {
		kinds = append(kinds, raw[0])
		raw = raw[min(len(raw), 5+int(raw[3])<<8+int(raw[4])):]
	}
	if !bytes.Equal(kinds, []byte{22, 21}) {
		t.Fatalf("the server got records of the kinds %v", kinds)
	}
}

// The question is a third connection at most, and is not asked where nothing
// said that the server refuses the encryption offered.
func TestTheQuestionStaysWithinThreeConnections(t *testing.T) {
	_, roots := rsaFixture(t)
	// IPv4 is silent; IPv6 hangs up twice. The limit is reached.
	closer := newServer(t, func(_ int, conn net.Conn) error { _, _ = io.ReadFull(conn, make([]byte, 5)); return conn.Close() })
	var dialed []string
	_, err := probeAt(t, roots, func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		if len(dialed) == 1 {
			return nil, context.DeadlineExceeded
		}
		return closer.dial(ctx, network, address)
	}, "fd00::5", "10.0.0.5")
	if !errors.Is(err, ErrHandshake) || !slices.Equal(dialed, []string{"10.0.0.5:443", "[fd00::5]:443", "[fd00::5]:443"}) {
		t.Fatalf("%v, dialed %v", err, dialed)
	}
	// A server that takes the connection and says nothing gets the classic
	// greeting, and no question: silence says nothing about encryption.
	synctest.Test(t, func(t *testing.T) {
		silent := newServer(t, func(_ int, conn net.Conn) error { _, err := io.Copy(io.Discard, conn); return err })
		if _, err := probeAt(t, roots, silent.dial, "10.0.0.5"); !errors.Is(err, ErrHandshake) || len(silent.dialed) != 2 {
			t.Fatalf("%v, dialed %v", err, silent.dialed)
		}
	})
}

// A person who loses the right to the check while the server is asked gets no
// answer about it.
func TestAQuestionAskedForAnEndedSessionSaysNothing(t *testing.T) {
	_, roots := rsaFixture(t)
	may := true
	srv := newServer(t, func(n int, conn net.Conn) error { return alertAlways(40)(n, conn) })
	_, err := probe(context.Background(), Target{"website.example.org", 443}, nil, func() bool { return may }, dependencies{
		lookup: lookupOnly(t, "website.example.org", "10.0.0.5"),
		dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			may = len(srv.dialed) == 0
			return srv.dial(ctx, network, address)
		},
		roots: func() (*x509.CertPool, error) { return roots, nil }, now: time.Now,
	})
	var failure *Failure
	if !errors.Is(err, ErrConnection) || errors.As(err, &failure) || len(srv.dialed) != 2 {
		t.Fatalf("%v, dialed %v", err, srv.dialed)
	}
}

// largeKey is a certificate for an RSA key of 9,000 bits. Nobody holds the key,
// and nothing here asks for it.
func largeKey(t *testing.T) []byte {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n := new(big.Int).SetBit(big.NewInt(1), 8999, 1)
	c := &x509.Certificate{SerialNumber: big.NewInt(98), Subject: pkix.Name{CommonName: "Large"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &rsa.PublicKey{N: n, E: 65537}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// unknownCurve is a certificate whose key says that it is on a curve Go does
// not read, as brainpoolP256r1 and secp256k1 are.
func unknownCurve(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(97), Subject: pkix.Name{CommonName: "Another curve"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	p256, prime192 := []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}, []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x01}
	if bytes.Count(der, p256) != 1 {
		t.Fatal("the certificate names its curve another number of times")
	}
	return bytes.Replace(der, p256, prime192, 1)
}

// More certificates than Rootwell reads, by number or by size, have a name of
// their own, and so has one that cannot be read. None of them is shown. As many
// as it reads are read.
func TestMoreCertificatesThanRootwellReadsAreNamed(t *testing.T) {
	certificate, roots := tlsFixture(t)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	extra := func(serial int64, size int) []byte {
		c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Extra"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true}
		if size > 0 {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Value: make([]byte, size)}}
		}
		der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	chain := func(count, size int) [][]byte {
		sent := [][]byte{certificate.Certificate[0]}
		for i := range count {
			sent = append(sent, extra(int64(100+i), size))
		}
		return sent
	}
	// With its own bytes and the message's around it, 44 short of 262,144.
	largest := 262100 - len(certificate.Certificate[0]) - (len(extra(99, 200<<10)) - 200<<10) - 16
	for _, tc := range []struct {
		name string
		sent [][]byte
		want error
	}{
		{"ten", chain(9, 0), nil},
		{"eleven", chain(10, 0), ErrTooMany},
		{"a hundred", chain(99, 0), ErrTooMany},
		{"two that fit", chain(2, 60<<10), nil},
		{"two too large together", chain(2, 65<<10), ErrTooMany},
		// Past 256 KiB crypto/tls refuses them by itself, and just below it
		// Rootwell has read all it reads from one connection.
		{"a hair under what Go takes", [][]byte{certificate.Certificate[0], extra(99, largest)}, ErrTooMany},
		{"more than Go takes", chain(5, 60<<10), ErrTooMany},
		{"one that cannot be read", [][]byte{certificate.Certificate[0], []byte("no certificate")}, ErrUnreadable},
		{"one with a larger key than Go takes", [][]byte{certificate.Certificate[0], largeKey(t)}, ErrUnreadable},
		{"one with a key of a kind Go does not know", [][]byte{certificate.Certificate[0], unknownCurve(t)}, ErrUnreadable},
	} {
		for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			t.Run(tc.name+" over "+tls.VersionName(version), func(t *testing.T) {
				// In a bubble, since this pipe holds nothing: an alert to a server
				// that still writes waits for its deadline.
				synctest.Test(t, func(t *testing.T) {
					srv := newServer(t, func(_ int, conn net.Conn) error {
						_ = tls.Server(conn, &tls.Config{MinVersion: version, MaxVersion: version, Certificates: []tls.Certificate{{Certificate: tc.sent, PrivateKey: certificate.PrivateKey}}}).Handshake()
						return nil
					})
					r, err := probeAt(t, roots, srv.dial, "fd00::5", "10.0.0.5")
					if tc.want == nil {
						if err != nil || len(r.Presented) != len(tc.sent) || len(srv.dialed) != 1 {
							t.Fatalf("%d shown, %v, dialed %v", len(r.Presented), err, srv.dialed)
						}
						return
					}
					var failure *Failure
					if !errors.Is(err, tc.want) || !errors.As(err, &failure) || failure.Address != "10.0.0.5" || len(r.Presented) != 0 || len(srv.dialed) != 1 {
						t.Fatalf("got %+v %v, dialed %v", r, err, srv.dialed)
					}
				})
			})
		}
	}
}

// The check has 15 seconds in all. What the server said to the first greeting
// is not lost when a later connection runs out of them.
func TestWhatIsKnownOutlastsTheTimeOfTheCheck(t *testing.T) {
	_, roots := rsaFixture(t)
	for _, tc := range []struct {
		name    string
		ways    []time.Duration // how long each connection takes to be there
		closing time.Duration   // and how long the server then waits to hang up
		dials   int
	}{
		{"the question's answer runs out of time", []time.Duration{250 * time.Millisecond, 250 * time.Millisecond, 250 * time.Millisecond}, 4800 * time.Millisecond, 3},
		{"the question runs out of time", []time.Duration{time.Second, time.Second, time.Minute}, time.Second, 3},
		{"the second greeting runs out of time, after silence", []time.Duration{time.Second, time.Minute}, time.Hour, 2},
		{"the second greeting runs out of time, after a hang-up", []time.Duration{time.Second, time.Minute}, time.Second, 2},
	} {
		synctest.Test(t, func(t *testing.T) {
			dials, began := 0, time.Now()
			_, err := probeAt(t, roots, func(ctx context.Context, _, _ string) (net.Conn, error) {
				dials++
				select {
				case <-time.After(tc.ways[dials-1]):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				ours, theirs := net.Pipe()
				go func() { _, _ = io.Copy(io.Discard, theirs) }()
				go func() { time.Sleep(tc.closing); _ = theirs.Close() }()
				return ours, nil
			}, "10.0.0.5")
			var failure *Failure
			if !errors.Is(err, ErrHandshake) || !errors.As(err, &failure) || failure.Address != "10.0.0.5" || dials != tc.dials || time.Since(began) != Timeout {
				t.Errorf("%s: %v with %d connections after %v", tc.name, err, dials, time.Since(began))
			}
			time.Sleep(2 * time.Hour) // the pipes close
		})
	}
	// Nor is what is known of the first address when the second one takes the
	// rest of the time. A session that ends there hears nothing.
	for _, tc := range []struct {
		name           string
		first          error
		lookup, second time.Duration
		ends           bool
		want           error
	}{
		{"the second address is dialed too late", os.ErrDeadlineExceeded, 5 * time.Second, time.Minute, false, ErrTimeout},
		{"the first address refused", syscall.ECONNREFUSED, 5 * time.Second, time.Minute, false, ErrRefused},
		{"the session ended", os.ErrDeadlineExceeded, 5 * time.Second, time.Minute, true, ErrConnection},
	} {
		synctest.Test(t, func(t *testing.T) {
			may, began := true, time.Now()
			_, err := probe(context.Background(), Target{"website.example.org", 443}, nil, func() bool { return may }, dependencies{
				lookup: func(context.Context, string, string) ([]netip.Addr, error) {
					time.Sleep(tc.lookup)
					return []netip.Addr{netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("fd00::5")}, nil
				},
				dial: func(ctx context.Context, _, address string) (net.Conn, error) {
					if address == "10.0.0.5:443" {
						time.Sleep(3 * time.Second)
						return nil, tc.first
					}
					may = !tc.ends
					select {
					case <-time.After(tc.second):
					case <-ctx.Done():
					}
					return nil, ctx.Err()
				},
				roots: func() (*x509.CertPool, error) { return roots, nil }, now: time.Now,
			})
			var failure *Failure
			if !errors.Is(err, tc.want) || errors.As(err, &failure) == tc.ends || (!tc.ends && failure.Address != "10.0.0.5") || time.Since(began) < Timeout {
				t.Errorf("%s: %v after %v", tc.name, err, time.Since(began))
			}
		})
	}
	// Nor is it lost when the question gets no connection, and no other address
	// is asked for that.
	var dialed []string
	refuses := newServer(t, alertAlways(40))
	_, err := probeAt(t, roots, func(ctx context.Context, network, address string) (net.Conn, error) {
		if dialed = append(dialed, address); len(dialed) == 2 {
			return nil, syscall.ECONNREFUSED
		}
		return refuses.dial(ctx, network, address)
	}, "10.0.0.5", "fd00::5")
	if !errors.Is(err, ErrHandshake) || !slices.Equal(dialed, []string{"10.0.0.5:443", "10.0.0.5:443"}) {
		t.Errorf("a question that was refused: %v, dialed %v", err, dialed)
	}
	// Where nothing answers at all, the check ends with its time.
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		_, err := probeAt(t, roots, func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}, "10.0.0.5", "fd00::5")
		if err == nil || time.Since(began) != Timeout {
			t.Errorf("a check that nothing ends: %v after %v", err, time.Since(began))
		}
	})
}

// No server is greeted for a session that ended while it was dialed, at the
// first connection or at the question.
func TestNoServerIsGreetedForAnEndedSession(t *testing.T) {
	_, roots := tlsFixture(t)
	for _, question := range []bool{false, true} {
		may, dials := true, 0
		got := make(chan int, 1)
		_, err := probe(context.Background(), Target{"website.example.org", 443}, nil, func() bool { return may }, dependencies{
			lookup: lookupOnly(t, "website.example.org", "10.0.0.5"),
			dial: func(context.Context, string, string) (net.Conn, error) {
				dials++
				ours, theirs := net.Pipe()
				if question && dials == 1 {
					go func() { _ = alertAlways(40)(0, theirs); _ = theirs.Close() }()
					return ours, nil
				}
				may = false
				go func() {
					n, _ := io.ReadFull(theirs, make([]byte, 100))
					got <- n
				}()
				return ours, nil
			},
			roots: func() (*x509.CertPool, error) { return roots, nil }, now: time.Now,
		})
		if n := <-got; n != 0 || err == nil {
			t.Errorf("question %v: the server got %d bytes after the session ended, %v", question, n, err)
		}
	}
}
