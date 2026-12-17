package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// docker stop and systemctl stop send SIGTERM. serve then takes no new
// connection, lets the request under way finish, and returns nil, so its
// deferred Close rewrites the vault file (ADR 0103).
func TestAStopSignalLetsRequestsFinishAndEndsServe(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	server := &http.Server{
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(started)
			time.Sleep(500 * time.Millisecond)
			_, _ = io.WriteString(w, "finished")
		}),
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	stop := make(chan os.Signal, 1)
	var messages bytes.Buffer
	ended := make(chan error, 1)
	go func() { ended <- serveUntil(server, []net.Listener{listener}, stop, &messages) }()

	pool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(leaf)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"}}}
	answered := make(chan string, 1)
	go func() {
		resp, err := client.Get("https://" + address + "/")
		if err != nil {
			answered <- "error: " + err.Error()
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		answered <- string(body)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never reached the server")
	}
	stop <- syscall.SIGTERM

	select {
	case err := <-ended:
		if err != nil {
			t.Fatalf("serve ended with %v after a stop signal", err)
		}
	case <-time.After(stopGrace + 5*time.Second):
		t.Fatal("serve did not end after a stop signal")
	}
	if got := <-answered; got != "finished" {
		t.Fatalf("the request under way got %q", got)
	}
	if !strings.Contains(messages.String(), "Stopping Rootwell.") {
		t.Fatalf("serve said %q", messages.String())
	}
	if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
		_ = conn.Close()
		t.Fatal("the stopped server still takes connections")
	}
}
