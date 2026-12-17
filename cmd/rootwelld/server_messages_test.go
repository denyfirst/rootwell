package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/loglimit"
)

// lockedBuffer is the server's message output, read while the server writes.
type lockedBuffer struct {
	mu  sync.Mutex
	out bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.out.Write(p)
}

func (b *lockedBuffer) lines() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Split(strings.TrimSuffix(b.out.String(), "\n"), "\n")
}

// Anybody who reaches the port can make the server write a message: one for
// every connection that fails its handshake, and a client chooses how long
// it is. The server serve runs writes a few a minute, each one bounded line,
// and counts the rest.
func TestStrangersWriteOnlyAFewBoundedLinesToTheServersMessages(t *testing.T) {
	key := testKey(7)
	template := &x509.Certificate{SerialNumber: big.NewInt(7), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	leaf, _ := testIssue(t, template, template, key, key)
	var current atomic.Pointer[tls.Certificate]
	current.Store(&tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf})
	var clock atomic.Int64
	clock.Store(time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC).UnixNano())
	now := func() time.Time { return time.Unix(0, clock.Load()) }
	messages := &lockedBuffer{}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := newServer(http.NotFoundHandler(), &current, messages, now)
	go func() { _ = server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() { _ = server.Close() })
	address := listener.Addr().String()

	// Each connection is read to its end: the server writes its message
	// before it closes, so every message is in when the loop ends.
	stranger := func(send func(net.Conn)) {
		conn, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		send(conn)
		if _, err := io.Copy(io.Discard, conn); err != nil {
			t.Fatalf("the server did not close a broken connection: %v", err)
		}
	}
	for range 200 {
		stranger(func(conn net.Conn) { _, _ = conn.Write([]byte("SSH-2.0-scanner\r\n")) })
	}
	lines := messages.lines()
	if len(lines) != serverMessagesPerMinute {
		t.Fatalf("200 broken handshakes in a minute wrote %d lines, want %d:\n%s", len(lines), serverMessagesPerMinute, strings.Join(lines, "\n"))
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "http: TLS handshake error from 127.0.0.1:") {
			t.Fatalf("an unexpected message: %q", line)
		}
	}

	// A minute on, the count comes first. A client that offers 200 long
	// protocol names makes crypto/tls name each in its error: some 50 KB on
	// one line, cut where every line is cut.
	clock.Add(int64(time.Minute))
	protocols := make([]string, 200)
	for i := range protocols {
		protocols[i] = strings.Repeat(string(rune('a'+i%26)), 250)
	}
	stranger(func(conn net.Conn) {
		hello := tls.Client(conn, &tls.Config{ServerName: "localhost", NextProtos: protocols, InsecureSkipVerify: true}) // #nosec G402 -- the handshake is meant to fail at the protocols
		if hello.Handshake() == nil {
			t.Fatal("a handshake with no protocol in common succeeded")
		}
	})
	lines = messages.lines()
	if len(lines) != serverMessagesPerMinute+2 {
		t.Fatalf("%d lines after the long one, want %d:\n%s", len(lines), serverMessagesPerMinute+2, strings.Join(lines, "\n"))
	}
	if count := lines[serverMessagesPerMinute]; count != "rootwelld: left out 190 more messages; it writes at most 10 a minute" {
		t.Fatalf("the count reads %q", count)
	}
	long := lines[serverMessagesPerMinute+1]
	if !strings.Contains(long, "unsupported application protocols") || len(long) > loglimit.MaxLine || !strings.HasSuffix(long, " [cut]") {
		t.Fatalf("the long message was written as %d bytes: %.120q", len(long), long)
	}
}
