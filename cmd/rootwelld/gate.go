package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/denyfirst/rootwell/internal/accountstore"
	"github.com/denyfirst/rootwell/internal/alerts"
	"github.com/denyfirst/rootwell/internal/certstore"
	"github.com/denyfirst/rootwell/internal/delivery"
	"github.com/denyfirst/rootwell/internal/renewal"
	"github.com/denyfirst/rootwell/internal/servingstore"
	"github.com/denyfirst/rootwell/internal/vault"
	"github.com/denyfirst/rootwell/internal/watchstore"
)

//go:embed auth/*
var authAssets embed.FS

// servePort is the one port Rootwell serves on, on every name.
const servePort = "4180"

type gate struct {
	assets    *os.Root
	hosts     map[string]bool
	loopback  map[string]bool
	authority []byte
	now       func() time.Time
	// derive is held by the one password check that runs, strangers by the one
	// browser that has shown nothing yet and may wait for it (slot).
	derive       chan struct{}
	strangers    chan struct{}
	mu           sync.Mutex
	sessions     map[[32]byte]*session
	limits       [limitKinds]limitTable
	accounts     *accountstore.Store
	certificates *certstore.Store
	vault        *vault.Store
	backups      chan struct{}
	closed       bool
	stopping     bool // a stop signal came; requests under way may finish
	websiteCheck websiteCheck
	websiteBusy  bool
	websiteLast  time.Time
	// One check of a person's and one watched check may wait for the slot;
	// websitePersonLast says a person's took the last turn. Together they
	// make the two take turns (ADR 0101, ADR 0120).
	websitePersonWaits, websiteWatchWaits bool
	websitePersonLast                     bool

	alertStore *alerts.Store
	alerts     *alerts.Service
	alertBusy  bool
	alertLast  time.Time
	// alertTestDay is the UTC day alertTests counts the test messages of.
	alertTestDay string
	alertTests   int
	watches      *watchstore.Store
	alertSite    func(string) string
	// notify tells a watched change through the alert channels: the alert
	// service's Notify, which tests replace.
	notify func(ctx context.Context, subject, text string) (told bool, err error)
	static staticFiles
	// own is the operator's certificate, nil without one; ownMu orders its
	// changes. listening are the addresses besides loopback.
	own       atomic.Pointer[ownServing]
	ownMu     sync.Mutex
	listening []string

	// renewals gets new certificates, and deliveries puts them in their place on this
	// server. outside is held by the one question of a person's that leaves Rootwell.
	renewals   renewer
	deliveries deliverer
	outside    chan struct{}
}

// newGate serves the pages for the accounts and certificates in v, over HTTPS
// to the names s was made for.
func newGate(v *vault.Store, assetsDir string, s servingstore.Serving) (*gate, error) {
	root, err := os.OpenRoot(assetsDir)
	if err != nil {
		return nil, errors.New("workbench assets directory could not be opened")
	}
	for _, name := range []string{"certificates.html", "certificates.js", "inspect.html", "inspect.js", "convert.html", "convert.js", "request.html", "request.js", "request-keep.js", "alerts.html", "alerts.js", "ui.js", "rootwell.css", "theme.js", "session.js", "fresh.js", "favicon.svg", "private-worker-client.js", "private-key-worker.js", "pfx-worker-client.js", "pfx-worker.js", "csr-worker-client.js", "csr-worker.js", "file-worker-client.js", "file-worker.js", "wasm-loader.js", "wasm_exec.js", "rootwell.wasm"} {
		info, err := root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			_ = root.Close()
			return nil, errors.New("workbench assets are incomplete; build the browser engine first")
		}
	}
	g := &gate{assets: root, hosts: map[string]bool{}, loopback: map[string]bool{}, now: time.Now, derive: make(chan struct{}, 1), strangers: make(chan struct{}, 1),
		sessions: make(map[[32]byte]*session)}
	for kind := range g.limits {
		g.limits[kind].counts = make(map[string]*failures)
	}
	for host, loopback := range s.Names.Hosts(servePort) {
		g.hosts[host], g.loopback[host] = true, loopback
	}
	if s.Authority != nil {
		g.authority = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Authority.Raw})
	}
	clock := func() time.Time { return g.now() }
	g.accounts = accountstore.New(v, clock)
	g.certificates = certstore.New(v)
	g.vault = v
	g.backups = make(chan struct{}, 1)
	g.alertStore = alerts.NewStore(v)
	g.outside = make(chan struct{}, 1)
	g.deliveries = delivery.New(v, g.certificates, func(t *vault.Tx) (bool, error) { return renewal.Held(v, t) })
	g.renewals = renewal.New(v, g.certificates, g.showsOwn, func() {
		g.renewOwn(os.Stdout)
		g.deliveries.Rouse()
	})
	g.alerts = alerts.NewService(g.alertStore, func() ([]alerts.Certificate, error) { return g.renewals.Alerts() }, g.alertRoots, func(fingerprint string) string { return alertLink(g.linkHost())(fingerprint) })
	g.watches = watchstore.New(v)
	g.alertSite = func(target string) string { return siteLink(g.linkHost())(target) }
	g.notify = g.alerts.Notify
	return g, nil
}

// stop ends the line at Website check, so a stop begins no new check.
func (g *gate) stop() {
	g.mu.Lock()
	g.stopping = true
	g.mu.Unlock()
}

// over says whether Rootwell is stopping, or has stopped.
func (g *gate) over() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stopping || g.closed
}

func (g *gate) Close() error {
	g.mu.Lock()
	g.closed = true
	clear(g.sessions)
	g.mu.Unlock()
	return g.assets.Close()
}

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Permissions-Policy", "camera=(), display-capture=(), geolocation=(), microphone=(), payment=(), usb=()")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self' 'wasm-unsafe-eval'; img-src 'self'; connect-src 'self'; font-src 'self'; object-src 'none'; frame-src 'none'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	if r.URL.Path == "/private-key-worker.js" || r.URL.Path == "/pfx-worker.js" || r.URL.Path == "/csr-worker.js" || r.URL.Path == "/file-worker.js" || r.URL.Path == "/certificate-pfx-worker.js" {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none'; worker-src 'none'; object-src 'none'; base-uri 'none'")
	}
	// HTTPS only, and only for the names this installation answers to: a
	// rebound DNS name or another port reaches nothing (audit RW-02).
	if r.TLS == nil || !g.answersTo(r.Host) || (r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost && r.Method != http.MethodDelete) {
		http.Error(w, "request refused", http.StatusBadRequest)
		return
	}
	if !g.loopback[r.Host] {
		// Not on loopback names: HSTS there would force HTTPS on every other
		// local port of this machine.
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "query strings are not accepted", http.StatusBadRequest)
		return
	}
	switch r.URL.Path {
	// The account's own pieces: each finds and checks its session itself.
	case "/api/session":
		g.sessionEndpoint(w, r)
		return
	case "/api/session/use":
		g.useEndpoint(w, r)
		return
	case "/api/session/code":
		g.codeEndpoint(w, r)
		return
	case "/api/setup":
		g.setupEndpoint(w, r)
		return
	case "/api/setup/confirm":
		g.setupConfirmEndpoint(w, r)
		return
	case "/api/fresh":
		g.freshEndpoint(w, r)
		return
	case "/api/password":
		g.passwordEndpoint(w, r)
		return
	case "/api/phone":
		g.phoneEndpoint(w, r)
		return
	case "/api/phone/confirm":
		g.phoneConfirmEndpoint(w, r)
		return
	case "/api/recovery-codes":
		g.recoveryCodesEndpoint(w, r)
		return
	case "/api/passkey/options":
		g.passkeyOptionsEndpoint(w, r)
		return
	case "/api/passkey":
		g.passkeyAnswerEndpoint(w, r)
		return
	case "/api/passkeys":
		g.passkeysEndpoint(w, r)
		return
	case "/api/passkeys/options":
		g.passkeyCreateOptionsEndpoint(w, r)
		return
	case "/api/passkeys/remove":
		g.passkeyRemoveEndpoint(w, r)
		return
	case "/api/installation":
		g.installationEndpoint(w, r)
		return
	case "/api/installation/certificate":
		g.ownCertificateEndpoint(w, r)
		return
	case "/api/installation/certificate/remove":
		g.ownCertificateRemoveEndpoint(w, r)
		return
	case "/api/backup":
		g.backupEndpoint(w, r)
		return
	// Public: the look every page shares, so sign-in and setup wear it too.
	case "/schibsted-grotesk.woff2":
		g.authAsset(w, r, "auth/schibsted-grotesk.woff2", "font/woff2")
		return
	case "/rootwell.css", "/theme.js", "/favicon.svg":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w)
			return
		}
		g.workbenchAsset(w, r)
		return
	case "/page-key.js":
		g.authAsset(w, r, "auth/page-key.js", "text/javascript; charset=utf-8")
		return
	case "/auth.js":
		g.authAsset(w, r, "auth/auth.js", "text/javascript; charset=utf-8")
		return
	case "/qr.js":
		g.authAsset(w, r, "auth/qr.js", "text/javascript; charset=utf-8")
		return
	case "/codes.js":
		g.authAsset(w, r, "auth/codes.js", "text/javascript; charset=utf-8")
		return
	case "/passkey.js":
		g.authAsset(w, r, "auth/passkey.js", "text/javascript; charset=utf-8")
		return
	case "/rootwell-ca.pem":
		// The local authority's certificate, public: a browser trusts it once,
		// after comparing its fingerprint with the one rootwelld printed.
		g.authorityFile(w, r)
		return
	}
	// The API takes the session's cookie and its page key.
	// Renewals asks again by itself while something runs: that is nobody's use.
	_, s, ok := g.currentSession(r, r.URL.Path != "/api/renewals")
	signedIn := ok && s.stage == stageReady
	switch r.URL.Path {
	case "/login", "/setup":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w)
			return
		}
		// Someone signed in is sent on by the page itself: it can ask with
		// its page key. The cookie alone says too little, and a redirect on it
		// would go round in circles in a browser that lost the key.
		//
		// Where it cannot be read whether there is an account, one counts as
		// made: nobody is invited to begin anew over one that is there.
		exists, err := g.accounts.Exists()
		made := exists || err != nil
		if r.URL.Path == "/setup" {
			g.setupPage(w, r, made)
			return
		}
		if !made {
			// Before the first account there is no one to sign in: the
			// first visit goes where the account is made.
			http.Redirect(w, r, "/setup", http.StatusSeeOther)
			return
		}
		g.authAsset(w, r, "auth/login.html", "text/html; charset=utf-8")
		return
	case "/api/website-check":
		g.websiteCheckEndpoint(w, r, s, signedIn)
		return
	case "/api/inventory":
		g.inventoryEndpoint(w, r, s, signedIn)
		return
	case "/api/certificates/check", "/api/certificates/save", "/api/certificates/download", "/api/certificates/key/check", "/api/certificates/key/save":
		g.certificateEndpoint(w, r, s, signedIn)
		return
	case "/api/inventory/locations":
		g.inventoryLocationEndpoint(w, r, s, signedIn)
		return
	case "/api/inventory/locations/change":
		g.inventoryLocationChangeEndpoint(w, r, s, signedIn)
		return
	case "/api/inventory/owner":
		g.inventoryOwnerEndpoint(w, r, s, signedIn)
		return
	case "/api/inventory/delete":
		g.inventoryDeleteEndpoint(w, r, s, signedIn)
		return
	case "/api/requests/create", "/api/requests/delete":
		g.requestEndpoint(w, r, s, signedIn)
		return
	case "/api/alerts", "/api/alerts/email", "/api/alerts/telegram", "/api/alerts/remove", "/api/alerts/test":
		g.alertsEndpoint(w, r, s, signedIn)
		return
	case "/api/watch", "/api/watch/add", "/api/watch/remove":
		g.watchEndpoint(w, r, s, signedIn)
		return
	}
	if act, ok := strings.CutPrefix(r.URL.Path, "/api/renewals"); ok {
		g.renewalsEndpoint(w, r, s, signedIn, act)
		return
	}
	if act, ok := strings.CutPrefix(r.URL.Path, "/api/deliveries/"); ok {
		g.deliveriesEndpoint(w, r, s, signedIn, act)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w)
		return
	}
	// The pages and their scripts take the cookie alone: a browser sends no
	// page key when it follows a link.
	if !g.pagesOpen(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	switch r.URL.Path {
	case "/":
		// Certificates is the home page.
		http.Redirect(w, r, "/certificates", http.StatusSeeOther)
	case "/account":
		g.authAsset(w, r, "auth/account.html", "text/html; charset=utf-8")
	case "/installation":
		g.authAsset(w, r, "auth/installation.html", "text/html; charset=utf-8")
	case "/website-check":
		g.authAsset(w, r, "auth/website-check.html", "text/html; charset=utf-8")
	case "/website-check.js":
		g.authAsset(w, r, "auth/website-check.js", "text/javascript; charset=utf-8")
	case "/watched":
		g.authAsset(w, r, "auth/watched.html", "text/html; charset=utf-8")
	case "/watched.js":
		g.authAsset(w, r, "auth/watched.js", "text/javascript; charset=utf-8")
	case "/renewals":
		g.authAsset(w, r, "auth/renewals.html", "text/html; charset=utf-8")
	case "/renewals.js":
		g.authAsset(w, r, "auth/renewals.js", "text/javascript; charset=utf-8")
	case "/certificate-pfx.js":
		// The Certificates page opens a PFX with these, in a worker that has no
		// network access.
		g.authAsset(w, r, "auth/certificate-pfx.js", "text/javascript; charset=utf-8")
	case "/certificate-pfx-worker.js":
		g.authAsset(w, r, "auth/certificate-pfx-worker.js", "text/javascript; charset=utf-8")
	default:
		g.workbenchAsset(w, r)
	}
}

// linkHost is the host and port a link in an alert names: the first DNS name
// Rootwell answers to that is not loopback, else the first address; "" when
// it answers on loopback only.
func linkHost(hosts, loopback map[string]bool) string {
	var names, addresses []string
	for host := range hosts {
		if loopback[host] {
			continue
		}
		if c := host[0]; c == '[' || (c >= '0' && c <= '9') {
			addresses = append(addresses, host)
		} else {
			names = append(names, host)
		}
	}
	slices.Sort(names)
	slices.Sort(addresses)
	if len(names) > 0 {
		return names[0]
	}
	if len(addresses) > 0 {
		return addresses[0]
	}
	return ""
}

// stillReady says whether the request's session is still the signed-in one s
// was: the same account at the same revision.
func (g *gate) stillReady(r *http.Request, s session) bool {
	_, current, ok := g.currentSession(r, false)
	return ok && current.stage == stageReady && current.name == s.name && current.revision == s.revision
}

func (g *gate) sameOrigin(r *http.Request) bool {
	return r.Header.Get("Origin") == "https://"+r.Host && r.Header.Get("X-Rootwell-Request") == "1" &&
		r.Header.Get("Sec-Fetch-Site") != "cross-site"
}

func (g *gate) authorityFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w)
		return
	}
	if len(g.authority) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="rootwell-ca.pem"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(g.authority)))
	if r.Method == http.MethodGet {
		_, _ = w.Write(g.authority)
	}
}

func (g *gate) authAsset(w http.ResponseWriter, r *http.Request, name, contentType string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w)
		return
	}
	body, err := authAssets.ReadFile(name)
	if err != nil {
		http.Error(w, "asset unavailable", http.StatusServiceUnavailable)
		return
	}
	g.sendStatic(w, r, name, contentType, int64(len(body)), time.Time{}, bytes.NewReader(body))
}

// The body's tag of the setup page before the first account, and once there is
// one. The page's style sheet and auth.js show what fits.
const (
	setupBody     = `<body data-mode="setup">`
	setupBodyMade = `<body data-mode="setup" data-account="made">`
)

// setupPage serves the setup page, which says whether there is an account.
// Rootwell has one: a browser that opens this address again, from its history
// say, is led to signing in, not asked to make another (ADR 0130). A setup
// link's code stands in the fragment, which no server is sent, so the page
// itself finds out whether a link opened it.
func (g *gate) setupPage(w http.ResponseWriter, r *http.Request, made bool) {
	if !made {
		g.authAsset(w, r, "auth/setup.html", "text/html; charset=utf-8")
		return
	}
	body, err := authAssets.ReadFile("auth/setup.html")
	if err != nil || bytes.Count(body, []byte(setupBody)) != 1 {
		http.Error(w, "asset unavailable", http.StatusServiceUnavailable)
		return
	}
	body = bytes.Replace(body, []byte(setupBody), []byte(setupBodyMade), 1)
	// A name of its own: the server keeps each page packed under its name.
	g.sendStatic(w, r, "auth/setup-made.html", "text/html; charset=utf-8", int64(len(body)), time.Time{}, bytes.NewReader(body))
}

var workbenchFiles = map[string]string{
	"/certificates": "certificates.html", "/certificates.js": "certificates.js",
	"/inspect": "inspect.html", "/inspect.js": "inspect.js",
	"/convert": "convert.html", "/convert.js": "convert.js",
	"/request": "request.html", "/request.js": "request.js", "/request-keep.js": "request-keep.js",
	"/alerts": "alerts.html", "/alerts.js": "alerts.js",
	"/ui.js": "ui.js", "/rootwell.css": "rootwell.css", "/theme.js": "theme.js",
	"/session.js": "session.js", "/fresh.js": "fresh.js", "/favicon.svg": "favicon.svg",
	"/private-worker-client.js": "private-worker-client.js", "/private-key-worker.js": "private-key-worker.js",
	"/pfx-worker-client.js": "pfx-worker-client.js", "/pfx-worker.js": "pfx-worker.js",
	"/csr-worker-client.js": "csr-worker-client.js", "/csr-worker.js": "csr-worker.js",
	"/file-worker-client.js": "file-worker-client.js", "/file-worker.js": "file-worker.js",
	"/wasm-loader.js": "wasm-loader.js", "/wasm_exec.js": "wasm_exec.js", "/rootwell.wasm": "rootwell.wasm",
}

func (g *gate) workbenchAsset(w http.ResponseWriter, r *http.Request) {
	name, ok := workbenchFiles[r.URL.Path]
	if !ok || strings.Contains(r.URL.EscapedPath(), "%") {
		http.NotFound(w, r)
		return
	}
	f, err := g.assets.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	g.sendStatic(w, r, name, staticTypes[path.Ext(name)], info.Size(), info.ModTime(), f)
}

// staticTypes are the types of the files in the workbench folder.
var staticTypes = map[string]string{
	".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
	".svg": "image/svg+xml", ".wasm": "application/wasm",
}

func methodNotAllowed(w http.ResponseWriter) {
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}
