// Command rootwelld serves Rootwell's pages on this host's loopback addresses
// and keeps its accounts and certificates in the vault.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/denyfirst/rootwell/internal/accountstore"
	"github.com/denyfirst/rootwell/internal/alerts"
	"github.com/denyfirst/rootwell/internal/loglimit"
	"github.com/denyfirst/rootwell/internal/servingstore"
	"github.com/denyfirst/rootwell/internal/vault"
	"github.com/denyfirst/rootwell/internal/version"
	"golang.org/x/term"
)

const localHost = "localhost:4180"

const usage = "usage: rootwelld init <private-data-dir> <instance-key-file> [--no-setup-code] | rootwelld serve <private-data-dir> <instance-key-file> <workbench-assets-dir> [--listen <address>]... | rootwelld serving-names <private-data-dir> <instance-key-file> [name]... | rootwelld authority <private-data-dir> <instance-key-file> | rootwelld setup-code <private-data-dir> <instance-key-file> [account-name] | rootwelld key-restore <private-data-dir> <instance-key-file> | rootwelld key-export <private-data-dir> <instance-key-file> | rootwelld key-rotate <private-data-dir> <instance-key-file> | rootwelld restore <backup-file> <empty-private-data-dir> <instance-key-file> | rootwelld --version"

var errLinuxOnly = errors.New("rootwelld keeps keys only on Linux; run it there, or in its container")

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if err := hardenProcess(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if line, ok := versionLine(args); ok {
		fmt.Print(line)
		return 0
	}
	if isOfflineCommand(args) {
		return offline(args, terminal(os.Stdin) && terminal(os.Stdout), readTerminalSecret, os.Stdout, os.Stderr)
	}
	if (len(args) == 3 || len(args) == 4 && args[3] == "--no-setup-code") && args[0] == "init" {
		if !terminal(os.Stdin) || !terminal(os.Stdout) {
			fmt.Fprintln(os.Stderr, "init needs an interactive local terminal; nothing was created")
			return 2
		}
		if err := initializeWith(args[1], args[2], os.Stdin, os.Stdout, len(args) == 3); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if len(args) >= 4 && args[0] == "serve" {
		listen, ok := listenFlags(args[4:])
		if !ok {
			fmt.Fprintln(os.Stderr, usage)
			return 2
		}
		if err := serve(args[1], args[2], args[3], listen); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	fmt.Fprintln(os.Stderr, usage)
	return 2
}

// versionLine answers `rootwelld --version` and `rootwelld version` with the
// release scripts/build.sh linked in, or "development" for any other build.
// It is covered by the hash in SHA256SUMS, so a renamed file still says what
// it is (docs/verify.md).
func versionLine(args []string) (string, bool) {
	if len(args) == 1 && (args[0] == "--version" || args[0] == "version") {
		return "rootwelld " + version.Value() + "\n", true
	}
	return "", false
}

func terminal(f *os.File) bool {
	return term.IsTerminal(int(f.Fd()))
}

// inks are the colours that mark, on a terminal, what a person has to keep and
// what they have to open among everything an install prints (ADR 0131). They only
// help: the words around say the same without them.
type inks struct{ keep, open, code, plain string }

// inksFor gives the colours for out: none where it is not a terminal, so that no
// file or pipe gets them, none on a terminal without colours, and none for a
// person who asks for none (NO_COLOR). What is to be kept stands on a ground of
// its own, which can be read on a dark terminal and on a light one.
func inksFor(out io.Writer) inks {
	f, ok := out.(*os.File)
	return inksOn(ok && terminal(f), os.Getenv)
}

func inksOn(atTerminal bool, getenv func(string) string) inks {
	if kind := getenv("TERM"); !atTerminal || kind == "" || kind == "dumb" || getenv("NO_COLOR") != "" {
		return inks{}
	}
	return inks{keep: "\x1b[30;43m", open: "\x1b[32m", code: "\x1b[1m", plain: "\x1b[0m"}
}

// keyOutsideData refuses an instance key file inside the data directory: a
// copy of the data must never carry the key that opens it. It goes by the
// paths as given, then by what is in the data directory, so a link, a hard
// link or a container's bind mount cannot bring the key in unseen.
//
// Every command opens the paths as given, so what is judged here must be what
// the system opens. A ".." after a link is not: cleaning the path drops both,
// and the system goes up from where the link leads. So one is refused, also in
// the name of the working directory, which the shell gives in PWD and a path
// that is not whole starts from.
func keyOutsideData(dir, keyFile string) error {
	paths := []string{dir, keyFile}
	if !filepath.IsAbs(dir) || !filepath.IsAbs(keyFile) {
		here, err := os.Getwd()
		if err != nil {
			return errors.New("the working directory could not be found: give whole paths")
		}
		paths = append(paths, here)
	}
	for _, path := range paths {
		if slices.Contains(strings.Split(filepath.ToSlash(path), "/"), "..") {
			return errUpwardPath
		}
	}
	data, dataErr := filepath.Abs(dir)
	key, keyErr := filepath.Abs(keyFile)
	if dataErr != nil || keyErr != nil {
		return errors.New("the data directory and the key file need clear paths")
	}
	rel, err := filepath.Rel(data, key)
	if err != nil || rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
		return errKeyInData
	}
	return keyNotIn(data, key)
}

var (
	errUpwardPath  = errors.New("write the paths of the data directory and the key file without \"..\"")
	errKeyInData   = errors.New("keep the instance key file outside the data directory, so a copy of the data never carries its key")
	errDataCrowded = errors.New("the data directory holds more than Rootwell's own files: give Rootwell a directory of its own")
)

// maxDataEntries bounds the look through the data directory, which holds
// Rootwell's own few files.
const maxDataEntries = 1000

// keyNotIn looks through the data directory, where it really is, for the key
// file or its directory by what they are, not by name: the same file or
// directory reached another way, or a link to either. What is not there yet
// cannot be carried; what cannot be read is passed over.
func keyNotIn(data, key string) error {
	// #nosec G703 -- data and key are local operator CLI paths, never an HTTP input; they are only looked at, never written.
	keyDir, err := os.Stat(filepath.Dir(key))
	if err != nil {
		return nil
	}
	// #nosec G703 -- data and key are local operator CLI paths, never an HTTP input; they are only looked at, never written.
	keyFile, keyErr := os.Stat(key)
	root, err := filepath.EvalSymlinks(data)
	if err != nil {
		return nil
	}
	seen := 0
	// #nosec G703 -- data and key are local operator CLI paths, never an HTTP input; they are only looked at, never written.
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if seen++; seen > maxDataEntries {
			return errDataCrowded
		}
		info, err := os.Stat(path)
		if err != nil {
			return nil
		}
		if os.SameFile(info, keyDir) || (keyErr == nil && os.SameFile(info, keyFile)) {
			return errKeyInData
		}
		return nil
	})
	return err
}

// openRefused is what to say when the vault did not open: that its file is
// damaged, which no key mends, that it needs room to be mended, or else
// otherwise.
func openRefused(err error, otherwise string) error {
	if errors.Is(err, vault.ErrNotRewritten) {
		return errors.New("the vault file rootwell.db has a flaw that writing it anew mends, and there was no room for that, or it failed: make room on the disk of the data directory, then try again. The file was not changed; if this stays, restore a backup into a new data directory")
	}
	if errors.Is(err, vault.ErrDamaged) {
		return errors.New("the vault file rootwell.db is damaged, so no key opens it: restore a backup into a new data directory, and keep this one until that works")
	}
	return errors.New(otherwise)
}

// custody says whether this host can keep keys. Only Linux has the
// private-file checks the vault relies on.
func custody() bool { return runtime.GOOS == "linux" }

func privateDirectory(dir string) error {
	// #nosec G703 -- dir is a local operator CLI path, never an HTTP input.
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("the data directory must be private to its owner (0700)")
	}
	return nil
}

// initialize makes the instance key and the vault, and prints a setup code
// for the first account. The key's recovery code is shown once and must be
// confirmed as saved before anything is written.
func initialize(dir, keyFile string, input io.Reader, output io.Writer) error {
	return initializeWith(dir, keyFile, input, output, true)
}

// recoveryCodeText shows the instance key's recovery code, between lines that
// set it apart from what a terminal holds before it. It says that this is not
// the setup code before it shows the code: an install shows both.
const recoveryCodeText = `
────────────────────────────────────────────────────────────────────────
  RECOVERY CODE: write it down now, and keep it
────────────────────────────────────────────────────────────────────────

  It is shown only here, once. It is not the setup code and never goes in
  a browser.

      %s

  If the key file %s is ever lost, only this code
  rebuilds it. Without both, every saved certificate and key is lost. Keep
  the code apart from this server and from the backups.

────────────────────────────────────────────────────────────────────────

`

// initializeWith is initialize; without withCode it makes no setup code, for
// an installer that makes one itself with setup-code and shows it last.
func initializeWith(dir, keyFile string, input io.Reader, output io.Writer, withCode bool) error {
	if !custody() {
		return errLinuxOnly
	}
	if dir == "" || keyFile == "" {
		return errors.New("a private data directory and an instance key file are required")
	}
	if err := keyOutsideData(dir, keyFile); err != nil {
		return err
	}
	// #nosec G703 -- dir is a local operator CLI path, never an HTTP input.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("the data directory could not be created")
	}
	if err := privateDirectory(dir); err != nil {
		return err
	}
	// #nosec G703 -- keyFile is a local operator CLI path, never an HTTP input.
	if _, err := os.Lstat(keyFile); !os.IsNotExist(err) {
		return errors.New("an instance key file already exists there; Rootwell never replaces one")
	}
	// Checked before the recovery code is shown: a code is never shown for a
	// key that then cannot be kept.
	if vault.KeyDirectoryReady(keyFile) != nil {
		return errors.New("the key file's directory must be a private (0700) directory of this user; nothing was created")
	}
	// #nosec G703 -- the path is derived from the local operator CLI path.
	if _, err := os.Lstat(filepath.Join(dir, "rootwell.db")); !os.IsNotExist(err) {
		return errors.New("this data directory holds an installation already; for a new setup code, use rootwelld setup-code")
	}
	key, err := vault.NewInstanceKey()
	if err != nil {
		return errors.New("an instance key could not be made")
	}
	defer clear(key)
	recovery, err := vault.RecoveryCode(key)
	if err != nil {
		return errors.New("an instance key could not be made")
	}
	ink := inksFor(output)
	if _, err := fmt.Fprintf(output, recoveryCodeText, ink.keep+recovery+ink.plain, keyFile); err != nil {
		return errors.New("the recovery code could not be shown; nothing was created")
	}
	answers := bufio.NewReader(input)
	if !confirmSaved(func(prompt string) (string, error) {
		if _, err := io.WriteString(output, prompt); err != nil {
			return "", err
		}
		return answers.ReadString('\n')
	}) {
		return errors.New("nothing was created, because saving the recovery code was not confirmed: the code shown above opens nothing")
	}
	if err := vault.WriteKeyFile(keyFile, key); err != nil {
		return errors.New("the instance key file could not be written; its directory must be private (0700) and owned by this user")
	}
	v, err := vault.Create(dir, key)
	if err != nil {
		return errors.New("the vault could not be created in the data directory; remove the new key file before trying again")
	}
	if !withCode {
		if err := v.Close(); err != nil {
			return errors.New("the vault could not be closed; make sure it is complete before using it")
		}
		if _, err := io.WriteString(output, "\nInstallation created. Its setup link comes once Rootwell runs.\n"); err != nil {
			return errors.New("the installation was created; make its setup link with rootwelld setup-code")
		}
		return nil
	}
	code, until, err := accountstore.New(v, time.Now).NewSetupCode("")
	if closeErr := v.Close(); err == nil && closeErr != nil {
		err = closeErr
	}
	if err != nil {
		return errors.New("the installation was created, but its setup code was not saved; make one with rootwelld setup-code")
	}
	if _, err := io.WriteString(output, "\nInstallation created.\n\n"); err != nil {
		return errors.New("the installation was created, but its setup code could not be shown; make one with rootwelld setup-code")
	}
	return showSetupCode(output, code, until, "")
}

// showSetupCode prints a setup code as a link that fills it in, and what to do
// with it. The code rides in the link's fragment, which browsers never send,
// so it reaches no request line or log. The link is the last line, and the only
// place the code is in: a code on its own was taken for the recovery code, and
// at another address the same link works with that address in it (ADR 0126).
func showSetupCode(out io.Writer, code string, until time.Time, name string) error {
	if _, err := io.WriteString(out, setupCodeText(inksFor(out), code, until, name)); err != nil {
		return errors.New("the setup code could not be shown; make a new one with rootwelld setup-code")
	}
	return nil
}

// setupCodeText marks the link, and in it the code once more: a person who
// opens Rootwell without the link is asked for the code, and sees it there.
func setupCodeText(ink inks, code string, until time.Time, name string) string {
	with, fragment := "a name and a password", "code="+ink.code+code+ink.plain
	if name != "" {
		with, fragment = "a new password for "+name+", and add your phone again", fragment+ink.open+"&name="+name+ink.plain
	}
	return fmt.Sprintf("The link below holds the setup code: there is nothing to type. It works once,\nuntil %s UTC. If that passes, the setup page shows how to make a\nnew one, under “No link, or it ran out?”. If you open Rootwell at another\naddress, put that in place of %s.\n\nOpen it in your browser once Rootwell runs, and choose %s:\n\n  %shttps://%s/setup#%s\n",
		until.UTC().Format("2006-01-02 15:04"), localHost, with, ink.open, localHost, fragment)
}

// listenFlags reads "--listen <address>" pairs.
func listenFlags(rest []string) ([]string, bool) {
	var listen []string
	for len(rest) > 0 {
		if len(rest) < 2 || rest[0] != "--listen" {
			return nil, false
		}
		listen = append(listen, rest[1])
		rest = rest[2:]
	}
	return listen, true
}

// tlsConfig serves the current certificate with TLS 1.3 only, and the
// operator's at the name it was chosen for. Go's defaults choose the key
// exchange, hybrid post-quantum first.
func tlsConfig(current *atomic.Pointer[tls.Certificate], own func(*tls.ClientHelloInfo) *tls.Certificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if own != nil {
				if c := own(hello); c != nil {
					return c, nil
				}
			}
			return current.Load(), nil
		}}
}

// serverMessagesPerMinute bounds the HTTPS server's own messages. It writes
// one for every connection that fails its handshake, so anybody who reaches
// the port can make it write; the rest are counted, not written (ADR 0099).
const serverMessagesPerMinute = 10

// maxHeaderBytes bounds a request's headers. Browsers send Rootwell the
// cookies of every other program at localhost too, so it has room for fifteen
// of the largest: with 8 KB, two of them shut Rootwell out of the browser
// (ADR 0124).
const maxHeaderBytes = 64 << 10

// maxStreams bounds the requests one HTTP/2 connection may have open at once.
// Each may hold maxHeaderBytes, and HTTP/2 packs headers so well that little has
// to be sent for it: with Go's 250 requests, forty connections of a stranger held
// 800 MB, with thirty 130. No page asks for thirty things at once (ADR 0125).
const maxStreams = 30

// newServer is the HTTPS server serve runs: bounded reads, writes and
// headers, and its own messages bounded on their way to messages.
func newServer(handler http.Handler, current *atomic.Pointer[tls.Certificate], messages io.Writer, now func() time.Time) *http.Server {
	server := &http.Server{
		Handler: handler, TLSConfig: tlsConfig(current, nil),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: maxHeaderBytes, HTTP2: &http.HTTP2Config{MaxConcurrentStreams: maxStreams},
		ErrorLog: log.New(loglimit.New(messages, serverMessagesPerMinute, now), "", 0),
	}
	if g, ok := handler.(*gate); ok {
		server.TLSConfig = tlsConfig(current, g.certificateFor)
		server.RegisterOnShutdown(g.stop)
	}
	return server
}

func serve(dir, keyFile, assetsDir string, listen []string) error {
	if !custody() {
		return errLinuxOnly
	}
	if err := privateDirectory(dir); err != nil {
		return err
	}
	if err := keyOutsideData(dir, keyFile); err != nil {
		return err
	}
	key, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		return errors.New("the instance key file could not be read; it must be a private 0600 file of this user")
	}
	// docker stop and systemctl stop send SIGTERM, Ctrl+C sends an interrupt.
	// Both end serve normally, so the vault closes and its file is rewritten
	// without what routine writes freed (ADR 0103).
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(stop)
	v, err := vault.Open(dir, key)
	clear(key)
	if err != nil {
		return openRefused(err, "the vault did not open with this instance key, or another rootwelld holds it")
	}
	defer func() {
		if v.Close() != nil {
			fmt.Fprintln(os.Stderr, "the vault file could not be rewritten on the way out; Rootwell rewrites it when it starts again")
		}
	}()
	serving, made, err := servingstore.Ensure(v, time.Now())
	if err != nil {
		return errors.New("the serving certificate could not be read or made")
	}
	gate, err := newGate(v, assetsDir, serving)
	if err != nil {
		return err
	}
	defer gate.Close()
	gate.renewOwn(os.Stdout)
	extra, idle, err := listenAddresses(listen, serving, gate.own.Load() != nil)
	if err != nil {
		return err
	}
	for _, address := range idle {
		fmt.Fprintln(os.Stderr, "Rootwell does not listen on "+address+": none of its names leads there. Choose a certificate of your own on the Installation page, or add the address with rootwelld serving-names; then start Rootwell again.")
	}
	gate.listening = extra
	var current atomic.Pointer[tls.Certificate]
	current.Store(serving.Certificate)
	server := newServer(gate, &current, os.Stderr, time.Now)
	listeners, err := listenLoopback(4180)
	if err != nil {
		return err
	}
	for _, address := range extra {
		l, err := net.Listen("tcp", net.JoinHostPort(address, servePort))
		if err != nil {
			for _, open := range listeners {
				_ = open.Close()
			}
			return errors.New("Rootwell could not listen on " + address + "; is it an address of this host, and is the port free?")
		}
		listeners = append(listeners, l)
	}
	where := "https://localhost:4180 (this host only)"
	if len(extra) > 0 {
		where = "https://localhost:4180 and on " + strings.Join(extra, ", ")
	}
	if made {
		fmt.Fprintln(os.Stdout, "Made Rootwell's own certificate authority for this host.")
	}
	fmt.Fprintf(os.Stdout, "Rootwell is available at %s.\nBrowsers trust it once they trust Rootwell's certificate authority: download /rootwell-ca.pem and check that its SHA-256 fingerprint is\n  %s\n", where, serving.Fingerprint())
	if exists, err := gate.accounts.Exists(); err == nil && !exists {
		fmt.Fprintln(os.Stdout, "No account yet: open the setup link that rootwelld init or rootwelld setup-code printed.")
	}
	go func() {
		// The server certificate lasts 90 days and is replaced a month early.
		for range time.Tick(6 * time.Hour) {
			gate.renewOwn(os.Stdout)
			next, changed, err := servingstore.Renew(v, time.Now())
			if err != nil {
				fmt.Fprintln(os.Stderr, "the serving certificate could not be renewed; Rootwell tries again in six hours")
				continue
			}
			if changed {
				current.Store(next.Certificate)
				fmt.Fprintln(os.Stdout, "Renewed the serving certificate until "+next.Certificate.Leaf.NotAfter.UTC().Format("2006-01-02")+".")
			}
		}
	}()
	go func() {
		// Alerts: a minute after the start, then every hour. A run sends only
		// what is due, so restarts and missed hours send nothing twice.
		time.Sleep(time.Minute)
		for hourly(gate.checkWatched, gate.alerts.Run, gate.over, os.Stderr) {
			time.Sleep(time.Hour)
		}
	}()
	return serveUntil(server, listeners, stop, os.Stdout)
}

// hourly checks the watched websites, then sends the alerts that are due, and
// says whether there is a next hour. None of it begins once Rootwell stops: an
// alert that goes out while the vault closes could not be written down, and
// would go out again after the start (ADR 0125).
func hourly(watched, alert func(context.Context) error, over func() bool, messages io.Writer) bool {
	if over() {
		return false
	}
	// Watched websites first, so their news goes out this hour.
	watch, stop := context.WithTimeout(context.Background(), 30*time.Minute)
	if err := watched(watch); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		fmt.Fprintln(messages, alertTrouble(err, "a watched website could not be checked, or an alert about it not sent"))
	}
	stop()
	if over() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := alert(ctx); err != nil {
		fmt.Fprintln(messages, alertTrouble(err, "the alerts could not be prepared"))
	}
	return true
}

// alertTrouble says on the daemon's log what kept a run of watched checks or
// alerts from ending well; otherwise is for what it does not know.
func alertTrouble(err error, otherwise string) string {
	switch {
	case errors.Is(err, alerts.ErrNotRecorded):
		return "an alert was sent, but the vault could not record it; check that its disk is not full"
	case errors.Is(err, alerts.ErrUnavailable):
		return "the alert settings could not be read; Rootwell tries again in an hour"
	}
	return otherwise + "; Rootwell tries again in an hour"
}

// stopGrace is how long requests under way may finish once a stop signal
// comes. The vault is closed after, within the 30 seconds the compose files
// give a stop before Docker kills.
const stopGrace = 5 * time.Second

// serveUntil serves on every listener until one fails or a stop signal
// comes. On a signal it takes no new connection, lets requests under way
// finish for up to stopGrace, and returns nil.
func serveUntil(server *http.Server, listeners []net.Listener, stop <-chan os.Signal, messages io.Writer) error {
	served := make(chan error, len(listeners))
	for _, listener := range listeners {
		go func() { served <- server.ServeTLS(listener, "", "") }()
	}
	select {
	case err := <-served:
		_ = server.Close()
		return err
	case <-stop:
		fmt.Fprintln(messages, "Stopping Rootwell.")
		ctx, cancel := context.WithTimeout(context.Background(), stopGrace)
		defer cancel()
		if server.Shutdown(ctx) != nil {
			_ = server.Close()
		}
		return nil
	}
}

// listenAddresses checks each --listen address: a LAN or VPN address that is
// already among the names the serving certificate covers, or, once the operator
// shows a certificate of their own, one their name may lead to. An address no
// name leads to is idle: Rootwell does not listen there, and starts without it.
func listenAddresses(listen []string, serving servingstore.Serving, own bool) (out, idle []string, err error) {
	covered := map[string]bool{}
	for _, ip := range serving.Names.IPs {
		covered[ip.String()] = true
	}
	for _, value := range listen {
		ip := net.ParseIP(value)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			return nil, nil, errors.New("--listen takes one address of this host, such as 192.168.1.5; Rootwell always listens on loopback, and never on every address")
		}
		if covered[ip.String()] || own {
			out = append(out, ip.String())
		} else {
			idle = append(idle, ip.String())
		}
	}
	return out, idle, nil
}

// listenLoopback opens the port on both loopback addresses. Browsers often try
// [::1] first for localhost, so leaving it free would let another local account
// serve this origin and collect the password (audit RW-03). A host without IPv6
// keeps IPv4 alone; a taken IPv6 port refuses the start.
func listenLoopback(port int) ([]net.Listener, error) {
	v4, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, errors.New("loopback listener could not be opened")
	}
	v6, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(port)))
	if err == nil {
		return []net.Listener{v4, v6}, nil
	}
	if errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT) {
		return []net.Listener{v4}, nil
	}
	_ = v4.Close()
	return nil, errors.New("the IPv6 loopback port could not be opened; if another program holds it, stop that program, because Rootwell will not share its address")
}
