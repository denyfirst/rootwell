package onserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/handover"
)

// listen has s answer on a socket, as systemd does: one request on each connection.
func listen(t *testing.T, s *Server) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "s") // the path of a socket has to be short
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	at := filepath.Join(dir, "socket")
	l, err := net.Listen("unix", at)
	must(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			in, err := conn.(*net.UnixConn).File()
			_ = conn.Close()
			if err == nil {
				_ = s.Serve(context.Background(), in)
				_ = in.Close()
			}
		}
	}()
	return at
}

func TestRootwellHandsACertificateOver(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	p := kinds()["two files"]
	s, _ := newServer(t, p, old)
	at := listen(t, s)
	listed, err := handover.Call(t.Context(), at, handover.Request{Do: handover.List})
	if err != nil || listed.Result != handover.Listed || len(listed.Places) != 1 || listed.Places[0].Certificate != old.fingerprint() {
		t.Fatalf("%v, %v", listed, err)
	}
	q := request(next)
	got, err := handover.Call(t.Context(), at, q)
	if err != nil || got.Result != handover.Shown {
		t.Fatalf("%v, %v", got, err)
	}
	same(t, s, holds(p, next), hidden(p, "previous", old))
	if q.Place = "mail"; true {
		if got, err = handover.Call(t.Context(), at, q); err != nil || got.Result != handover.NoPlace {
			t.Fatalf("%v, %v", got, err)
		}
	}
}

func TestWhatIsNoRequestChangesNothing(t *testing.T) {
	a := newAuthorities(t)
	old := a.issue(t, since(30), "shop.example.com")
	p := kinds()["two files"]
	s, w := newServer(t, p, old)
	s.waits.read = 50 * time.Millisecond
	at := listen(t, s)
	for name, said := range map[string]string{
		"nothing":        "",
		"no JSON":        "put shop",
		"no version":     `{"do":"list"}`,
		"a later one":    `{"version":2,"do":"list"}`,
		"another wish":   `{"version":1,"do":"remove","place":"shop.example.com"}`,
		"a path as well": `{"version":1,"do":"list","path":"/etc/shadow"}`,
		"two requests":   `{"version":1,"do":"list"}{"version":1,"do":"list"}`,
		"too much":       strings.Repeat(" ", handover.MaxRequest+1) + `{"version":1,"do":"list"}`,
		"no certificate": `{"version":1,"do":"put","place":"shop.example.com","key":"AAAA"}`,
		"no key":         `{"version":1,"do":"put","place":"shop.example.com","chain":["AAAA"]}`,
		"half a request": `{"version":1,"do":"li`,
	} {
		conn, err := net.Dial("unix", at)
		must(t, err)
		_, _ = io.WriteString(conn, said)
		if name != "half a request" { // that one keeps the line open, and says no more
			_ = conn.(*net.UnixConn).CloseWrite()
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		answer, err := io.ReadAll(conn)
		// One who is still speaking when nobody listens any more may lose the answer.
		if want := `{"version":1,"result":"request"}`; string(answer) != want && name != "too much" {
			t.Errorf("%s: %q, %v", name, answer, err)
		}
		_ = conn.Close()
	}
	if same(t, s, holds(p, old)); w.told != nil {
		t.Errorf("the program was told %q", w.told)
	}
}

func TestOnlySystemdStartsIt(t *testing.T) {
	s, _ := newServer(t, kinds()["two files"], newAuthorities(t).issue(t, nil, "shop.example.com"))
	file, err := os.Create(filepath.Join(t.TempDir(), "in"))
	must(t, err)
	defer file.Close()
	if err := s.Serve(t.Context(), file); !errors.Is(err, ErrNoSocket) {
		t.Errorf("a file: %v", err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer l.Close()
	conn, err := net.Dial("tcp", l.Addr().String())
	must(t, err)
	defer conn.Close()
	in, err := conn.(*net.TCPConn).File()
	must(t, err)
	defer in.Close()
	if err := s.Serve(t.Context(), in); !errors.Is(err, ErrNoSocket) {
		t.Errorf("the network: %v", err)
	}
}

func TestWhatAWebsiteShows(t *testing.T) {
	a := newAuthorities(t)
	pair := func(names ...string) (issued, tls.Certificate) {
		is := a.issue(t, nil, names...)
		key, err := x509.ParsePKCS8PrivateKey(is.key)
		must(t, err)
		return is, tls.Certificate{Certificate: is.chain, PrivateKey: key}
	}
	shop, shopPair := pair("shop.example.com")
	_, otherPair := pair("www.example.com")
	serve := func(change func(*tls.Config)) string {
		config := &tls.Config{Certificates: []tls.Certificate{otherPair}, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h.ServerName == "shop.example.com" {
				return &shopPair, nil
			}
			return &otherPair, nil
		}}
		change(config)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		must(t, err)
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					_ = tls.Server(conn, config).Handshake()
					_ = conn.Close()
				}()
			}
		}()
		return l.Addr().String()
	}
	for name, change := range map[string]func(*tls.Config){
		"a website": func(*tls.Config) {},
		"one that asks visitors for a certificate": func(c *tls.Config) { c.ClientAuth, c.MaxVersion = tls.RequireAnyClientCert, tls.VersionTLS12 },
	} {
		at := serve(change)
		if is, err := look(t.Context(), at, "shop.example.com"); err != nil || !slices.Equal(is, append(shown{shop.fingerprint()}, shop.below()...)) {
			t.Errorf("%s shows %q, %v", name, is, err)
		}
		if is, err := look(t.Context(), at, "www.example.com"); err != nil || is.leaf() == shop.fingerprint() || is.leaf() == "" {
			t.Errorf("%s shows %q under another name, %v", name, is, err)
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	at := l.Addr().String()
	go func() {
		if conn, err := l.Accept(); err == nil {
			_, _ = io.WriteString(conn, "220 mail.example.com ESMTP\r\n")
			_ = conn.Close()
		}
	}()
	if is, err := look(t.Context(), at, "shop.example.com"); err == nil || is != nil {
		t.Errorf("one without TLS shows %q", is)
	}
	_ = l.Close()
	if is, err := look(t.Context(), at, "shop.example.com"); err == nil || is != nil {
		t.Errorf("nobody shows %q", is)
	}
}

func TestProgramsAreStartedWithNothingOfOurs(t *testing.T) {
	t.Setenv("LD_PRELOAD", "")
	t.Setenv("DOCKER_HOST", "tcp://elsewhere.example.com")
	said, err := run(t.Context(), "/usr/bin/env")
	if err != nil || strings.Contains(said, "DOCKER_HOST") || !strings.Contains(said, "LC_ALL=C\n") {
		t.Errorf("it is told %q, %v", said, err)
	}
	if said, err = run(t.Context(), "/bin/sh", "-c", "echo said; exit 3"); err == nil || said != "said\n" {
		t.Errorf("%q, %v", said, err)
	}
	if said, err = run(t.Context(), "/bin/sh", "-c", "head -c 9000000 /dev/zero"); err != nil || len(said) != maxOutput {
		t.Errorf("%d bytes, %v", len(said), err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, err := run(ctx, "/bin/sh", "-c", "sleep 60 & sleep 60"); err == nil || time.Since(began) > 10*time.Second {
		t.Errorf("one that does not end: %v after %v", err, time.Since(began))
	}
}

// A program that hangs is not waited for, and the files before come back.
func TestAProgramThatHangs(t *testing.T) {
	a := newAuthorities(t)
	old, next := a.issue(t, since(30), "shop.example.com"), a.issue(t, nil, "shop.example.com")
	p := kinds()["two files"]
	s, w := newServer(t, p, old)
	s.waits.tell = 20 * time.Millisecond
	s.run = func(ctx context.Context, program string, args ...string) (string, error) {
		if args[0] == "reload" {
			<-ctx.Done()
			return "", ctx.Err()
		}
		return w.run(ctx, program, args...)
	}
	if got := s.put(t.Context(), request(next)); got != handover.Refused {
		t.Error(got)
	}
	same(t, s, holds(p, old))
	// Rootwell's own time may be over by then: the way back does not depend on it.
	ctx, cancel := context.WithCancel(t.Context())
	s.run = func(c context.Context, program string, args ...string) (string, error) {
		if args[0] == "reload" && ctx.Err() == nil {
			cancel()
			return "", c.Err()
		}
		if c.Err() != nil {
			return "", c.Err()
		}
		return w.run(c, program, args...)
	}
	s.look = func(c context.Context, at, as string) (shown, error) {
		if c.Err() != nil {
			return nil, c.Err()
		}
		return w.look(c, at, as)
	}
	w.told, w.refuses = nil, func(is leafOf) bool { return is.Fingerprint == next.fingerprint() }
	if got := s.put(ctx, request(next)); got != handover.Silent && got != handover.Refused {
		t.Error(got)
	}
	if same(t, s, holds(p, old)); len(w.told) != 1 || w.shows != old.fingerprint() {
		t.Errorf("told %q, and it shows %q", w.told, w.shows)
	}
}
