package renewal

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/certificatepair"
	"github.com/denyfirst/rootwell/internal/certstore"
	"github.com/denyfirst/rootwell/internal/desec"
	"github.com/denyfirst/rootwell/internal/dnslook"
	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/dnsplace"
	"github.com/denyfirst/rootwell/internal/letsencrypt"
	"github.com/denyfirst/rootwell/internal/publicinventory"
	"github.com/denyfirst/rootwell/internal/renewalpolicy"
	"github.com/denyfirst/rootwell/internal/vault"
)

const (
	agreement  = "https://ca.example/agreement"
	proofsZone = "proofs.example.net"
	tokenID    = "1ab70ce0-de5e-4c00-8000-00000000000b"
	token      = "tokenOfTheTestsAndOfNobodyElse"
	day        = 24 * time.Hour
)

// off is what a world throws when Rootwell is switched off in it.
type off struct{}

// world is everything outside the engine, and the vault: an authority, the DNS, a
// DNS service, and the clock. It can switch the engine off at any point, before and
// after each thing that goes out and after each write into the vault.
type world struct {
	t   testing.TB
	now time.Time

	dir      string
	vaultKey []byte
	v        *vault.Store
	list     *certstore.Store
	stays    func(string) bool
	came     func()

	points int           // passed so far
	cutAt  int           // the point at which it is switched off, or 0
	then   func()        // happens at cutAt instead
	nap    time.Duration // how far the clock goes on when nothing is to be done
	faults int           // how often the vault could not be used
	log    []string      // what went out, in order
	writes int
	full   func(write int) bool // the vault refuses this write

	// The authority.
	rootKey, middleKey *ecdsa.PrivateKey
	root, middle       *x509.Certificate
	accounts           map[string]string // by key
	terms              string
	orders             map[string]*caOrder
	order              []string
	reuse              bool // a waiting order for the same names is given again
	issued             int
	revoked            []string // by fingerprint, as often as it was asked
	life               time.Duration
	window             func(c *x509.Certificate) (renewalpolicy.Window, bool)
	refuse             func(what string) error // before anything happens
	lose               func(what string) error // after it happened: the answer is lost
	caSees             time.Duration           // how long after it was written the authority sees a proof

	// The DNS.
	cname  map[string]string
	wild   map[string]string        // where a wildcard below a name leads, for every name nobody made
	zones  map[string][]string      // the servers of each zone a person is told of
	shown  []time.Duration          // how long after it was written each name server shows a proof; negative for one that does not answer
	silent bool                     // the resolvers do not answer
	late   map[string]time.Duration // a record that every server shows only later

	// The DNS service.
	records map[string]time.Time // "record value" and since when
	wide    error
	granted []Grant            // what its token may write, when it is not all proofs
	asked   int                // how often it was asked for that
	keys    map[string]*dnsKey // of other places, by the secret
}

// dnsKey is a key at a place that does not say what it may write.
type dnsKey struct {
	zone string
	may  []string // the TXT records
	err  error
	down string // the record it says nothing of
	asks int
}

// keyed is such a place, opened with the key.
type keyed struct {
	w *world
	k *dnsKey
}

func (s keyed) Name(context.Context) (string, error) { return s.k.zone, s.k.err }
func (s keyed) May(_ context.Context, name, kind string) (bool, error) {
	s.k.asks++
	if name == s.k.down {
		return false, dnsplace.ErrDown
	}
	return kind == "TXT" && slices.Contains(s.k.may, name), s.k.err
}
func (s keyed) Change(ctx context.Context, sets []dnsplace.Set, add bool) error {
	var all []value
	for _, set := range sets {
		for _, v := range set.Values {
			if !slices.Contains(s.k.may, set.Record) {
				return dnsplace.ErrElsewhere
			}
			all = append(all, value{Record: set.Record, Value: v})
		}
	}
	if add {
		return service{s.w}.Add(ctx, s.k.zone, all)
	}
	return service{s.w}.Remove(ctx, s.k.zone, all)
}

type caOrder struct {
	names   []string
	state   letsencrypt.State
	account string
	proven  map[string]bool
	chain   [][]byte
	expires time.Time
}

func newWorld(t testing.TB) *world {
	t.Helper()
	return newWorldAt(t, time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC))
}

func newWorldAt(t testing.TB, now time.Time) *world {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the vault opens only in a private Linux directory")
	}
	w := &world{t: t, now: now, terms: agreement, reuse: true, life: 90 * day,
		accounts: map[string]string{}, orders: map[string]*caOrder{}, cname: map[string]string{}, records: map[string]time.Time{},
		shown: []time.Duration{20 * time.Second, 70 * time.Second}, caSees: 4 * time.Minute, stays: func(string) bool { return false }, came: func() {}}
	w.dir = t.TempDir()
	if err := os.Chmod(w.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var err error
	if w.vaultKey, err = vault.NewInstanceKey(); err != nil {
		t.Fatal(err)
	}
	if w.v, err = vault.Create(w.dir, w.vaultKey); err != nil {
		t.Fatal(err)
	}
	w.list = certstore.New(w.v)
	t.Cleanup(func() { _ = w.v.Close() })
	w.rootKey, w.root = w.certificate("Test Root", nil, nil, nil, 3650*day)
	w.middleKey, w.middle = w.certificate("Test Middle", nil, w.root, w.rootKey, 1000*day)
	return w
}

// certificate makes an authority's certificate, or, with names, one for a server.
func (w *world) certificate(name string, names []string, by *x509.Certificate, byKey *ecdsa.PrivateKey, life time.Duration) (*ecdsa.PrivateKey, *x509.Certificate) {
	w.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		w.t.Fatal(err)
	}
	return key, w.sign(name, names, &key.PublicKey, by, byKey, key, life)
}

func (w *world) sign(name string, names []string, public any, by *x509.Certificate, byKey, own *ecdsa.PrivateKey, life time.Duration) *x509.Certificate {
	w.t.Helper()
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	template := &x509.Certificate{SerialNumber: serial.Add(serial, big.NewInt(1)), Subject: pkix.Name{CommonName: name}, DNSNames: names,
		NotBefore: w.now.Add(-time.Hour), NotAfter: w.now.Add(life), BasicConstraintsValid: true}
	if names == nil {
		template.IsCA, template.KeyUsage = true, x509.KeyUsageCertSign
	} else {
		template.KeyUsage, template.ExtKeyUsage = x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if by == nil {
		by, byKey = template, own
	}
	der, err := x509.CreateCertificate(rand.Reader, template, by, public, byKey)
	if err != nil {
		w.t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

// save puts a certificate a person has into the list, with its key, in the place of
// replaces when that is set, and returns its fingerprint.
func (w *world) save(life time.Duration, public crypto.Signer, replaces string, names ...string) string {
	w.t.Helper()
	key := public
	if key == nil {
		var err error
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			w.t.Fatal(err)
		}
	}
	return w.keep(w.sign(names[0], names, key.Public(), w.middle, w.middleKey, nil, life), key, replaces)
}

func (w *world) keep(c *x509.Certificate, key crypto.Signer, replaces string) string {
	w.t.Helper()
	_, generation, err := w.list.List()
	if err != nil {
		w.t.Fatal(err)
	}
	fingerprint, _ := w.keepAt(generation, c, key, replaces)
	return fingerprint
}

// keepAt saves c in the list as it is at generation, and returns the one after it.
func (w *world) keepAt(generation uint64, c *x509.Certificate, key crypto.Signer, replaces string) (string, uint64) {
	w.t.Helper()
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		w.t.Fatal(err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	found, err := certificatepair.Analyze(block, nil, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	r, generation, err := w.list.Save(generation, block, private, nil, "Ada", "web-1", found[0].Fingerprint, false, replaces)
	if err != nil {
		w.t.Fatal(err)
	}
	return r.Fingerprint, generation
}

func (w *world) saved(fingerprint string) (publicinventory.Record, bool) {
	w.t.Helper()
	all, _, err := w.list.List()
	if err != nil {
		w.t.Fatal(err)
	}
	at := slices.IndexFunc(all, func(r publicinventory.Record) bool { return r.Fingerprint == fingerprint })
	if at < 0 {
		return publicinventory.Record{}, false
	}
	return all[at], true
}

// engine is one that lives in w, as after a start.
func (w *world) engine() *Engine {
	e := New(w.v, w.list, func(f string) bool { return w.stays(f) }, func() { w.came() })
	e.now = func() time.Time { return w.now }
	e.authority = func(key *ecdsa.PrivateKey) (authority, error) { return &ca{w, key}, nil }
	e.resolver = func() (resolver, error) { return w.dns(), nil }
	e.place = func(p Place, k placeKey) (place, error) {
		if key := w.keys[k.Secret]; key != nil && p.DeSEC == nil {
			return dnsplace.Hold(keyed{w, key}), nil
		}
		if p.DeSEC == nil || p.DeSEC.TokenID != tokenID || k.Secret != token {
			return nil, desec.ErrToken
		}
		return service{w}, nil
	}
	e.update = func(fn func(*vault.Tx) error) error {
		w.writes++
		if w.full != nil && w.full(w.writes) {
			return vault.ErrRefused
		}
		err := w.v.Update(fn)
		w.point("written")
		return err
	}
	return e
}

// point is a place where Rootwell can be switched off.
func (w *world) point(what string) {
	w.points++
	if w.points == w.cutAt && w.then != nil {
		w.log = append(w.log, "a person came after: "+what)
		w.then()
	} else if w.points == w.cutAt {
		w.log = append(w.log, "off after: "+what)
		panic(off{})
	}
}

// out is something that leaves Rootwell: do happens at the other side.
func (w *world) out(what string, do func() error) error {
	w.point("before " + what)
	if w.refuse != nil {
		if err := w.refuse(what); err != nil {
			w.log = append(w.log, what+" refused")
			return err
		}
	}
	w.log = append(w.log, what)
	err := do()
	w.point(what)
	if err == nil && w.lose != nil {
		err = w.lose(what)
	}
	return err
}

// count is how often something went out.
func (w *world) count(what string) int {
	n := 0
	for _, l := range w.log {
		if l == what || strings.HasPrefix(l, what+" ") && !strings.HasSuffix(l, "refused") {
			n++
		}
	}
	return n
}

// ready opens the account and gives the DNS key, as a person does first.
func (w *world) ready(e *Engine) {
	w.t.Helper()
	if err := e.Agree(context.Background(), agreement); err != nil {
		w.t.Fatal(err)
	}
	if _, err := e.SetPlace(context.Background(), "", atToken(tokenID), token); err != nil {
		w.t.Fatal(err)
	}
}

// lead makes the CNAME for each name's proof.
func (w *world) lead(names ...string) {
	for _, n := range names {
		w.cname[dnsname.Challenge(n)] = strings.TrimPrefix(n, "*.") + "." + proofsZone
	}
}

// run lets e work until done, the clock going on by what it says it waits.
func (w *world) run(e *Engine, done func() bool) {
	w.t.Helper()
	for range 6000 {
		if done() {
			return
		}
		pause, err := e.once(context.Background())
		switch {
		case err != nil && w.full == nil:
			w.t.Fatalf("the vault: %v", err)
		case err != nil:
			w.faults++
			pause = afterFault
		case pause == idle:
			pause = max(idle, w.nap)
		}
		w.now = w.now.Add(max(pause, soon))
	}
	w.t.Fatalf("it never came to that:\n%s\n%+v", strings.Join(w.log, "\n"), w.state(e))
}

func (w *world) state(e *Engine) State {
	w.t.Helper()
	s, err := e.State()
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// only is the one renewal there is.
func (w *world) only(e *Engine) Renewal {
	w.t.Helper()
	s := w.state(e)
	if len(s.Renewals) != 1 {
		w.t.Fatalf("%d renewals", len(s.Renewals))
	}
	return s.Renewals[0]
}

// left counts what is left of orders: proofs in the DNS or on the list, and keys.
func (w *world) left() int {
	w.t.Helper()
	left := len(w.records)
	if err := w.v.View(func(t *vault.Tx) error {
		for _, kind := range []string{kindProof, kindNewKey} {
			ids, err := t.IDs(kind)
			if err != nil {
				return err
			}
			left += len(ids)
		}
		return nil
	}); err != nil {
		w.t.Error(err)
	}
	return left
}

// newKeys counts the keys that wait for their certificate.
func (w *world) newKeys() int {
	w.t.Helper()
	n := 0
	if err := w.v.View(func(t *vault.Tx) error {
		ids, err := t.IDs(kindNewKey)
		n = len(ids)
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// clean fails unless nothing is left of any order: no proof in the DNS or on the
// list, and no key.
func (w *world) clean() {
	w.t.Helper()
	if len(w.records) > 0 {
		w.t.Errorf("left in the DNS: %v", w.records)
	}
	if err := w.v.View(func(t *vault.Tx) error {
		for _, kind := range []string{kindProof, kindNewKey} {
			if ids, err := t.IDs(kind); err != nil || len(ids) > 0 {
				w.t.Errorf("%d of %s left: %v", len(ids), kind, err)
			}
		}
		return nil
	}); err != nil {
		w.t.Error(err)
	}
}

// ca is the authority for one key.
type ca struct {
	w   *world
	key *ecdsa.PrivateKey
}

func thumb(key *ecdsa.PrivateKey) string {
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	return fmt.Sprintf("%x", sha256.Sum256(der))
}

func fails(reason error, names ...string) error {
	return &letsencrypt.Failure{Reason: reason, Names: names}
}

func (c *ca) account() (string, error) {
	if a, ok := c.w.accounts[thumb(c.key)]; ok && a != "" {
		return a, nil
	}
	return "", fails(letsencrypt.ErrAccount)
}

func (c *ca) Terms(context.Context) (terms string, err error) {
	return c.w.terms, c.w.out("terms", func() error { return nil })
}

func (c *ca) Register(_ context.Context, terms string) error {
	return c.w.out("register", func() error {
		if terms != c.w.terms {
			return fails(letsencrypt.ErrTerms)
		}
		if a, had := c.w.accounts[thumb(c.key)]; had && a == "" {
			return fails(letsencrypt.ErrAccount) // it was closed
		} else if !had {
			c.w.accounts[thumb(c.key)] = fmt.Sprintf("https://ca.example/account/%d", len(c.w.accounts)+1)
		}
		return nil
	})
}

func (c *ca) Account(context.Context) (address string, err error) {
	err = c.w.out("account", func() (err error) { address, err = c.account(); return err })
	return address, err
}

func (c *ca) ChangeKey(_ context.Context, next *ecdsa.PrivateKey) error {
	return c.w.out("change key", func() error {
		a, err := c.account()
		if err != nil {
			return err
		}
		delete(c.w.accounts, thumb(c.key))
		c.w.accounts[thumb(next)], c.key = a, next
		return nil
	})
}

func (c *ca) Place(_ context.Context, names []string) (address string, err error) {
	err = c.w.out("place "+strings.Join(names, " "), func() error {
		a, err := c.account()
		if err != nil {
			return err
		}
		for _, at := range c.w.order {
			o := c.w.orders[at]
			if c.w.reuse && slices.Equal(o.names, names) && o.account == a && c.w.now.Before(o.expires) &&
				(o.state == letsencrypt.Pending || o.state == letsencrypt.Ready) {
				address = at
				return nil
			}
		}
		address = fmt.Sprintf("https://ca.example/order/%d", len(c.w.order)+1)
		c.w.order = append(c.w.order, address)
		c.w.orders[address] = &caOrder{names: slices.Clone(names), state: letsencrypt.Pending, account: a, proven: map[string]bool{}, expires: c.w.now.Add(week)}
		return nil
	})
	return address, err
}

// proofOf is the value that proves name in one order.
func proofOf(address, name string) string {
	sum := sha256.Sum256([]byte(address + " " + name))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (c *ca) Look(_ context.Context, address string, names []string) (out letsencrypt.Order, err error) {
	err = c.w.out("look", func() error {
		if _, err := c.account(); err != nil {
			return err
		}
		o := c.w.orders[address]
		if o == nil || !slices.Equal(o.names, names) || !c.w.now.Before(o.expires) {
			return fails(letsencrypt.ErrOrder)
		}
		out = letsencrypt.Order{Address: address, Names: slices.Clone(names), State: o.state, Expires: o.expires}
		if o.state == letsencrypt.Pending {
			for _, n := range names {
				out.Proofs = append(out.Proofs, letsencrypt.Proof{Name: n, Record: dnsname.Challenge(n), Value: proofOf(address, n), Done: o.proven[n]})
			}
		}
		return nil
	})
	return out, err
}

// sees reports whether the authority finds value where the record of name leads.
func (w *world) sees(name, value string) bool {
	at := dnsname.Challenge(name)
	if to := w.cname[at]; to != "" {
		at = to
	}
	since, ok := w.records[at+" "+value]
	return ok && w.now.Sub(since) >= w.caSees
}

func (c *ca) Check(_ context.Context, order letsencrypt.Order) error {
	return c.w.out("check", func() error {
		o := c.w.orders[order.Address]
		if o.state != letsencrypt.Pending {
			return fails(letsencrypt.ErrInput)
		}
		var missing []string
		for _, p := range order.Proofs {
			if !p.Done && !c.w.sees(p.Name, p.Value) {
				missing = append(missing, p.Name)
			}
		}
		if missing != nil {
			o.state = letsencrypt.Over
			return fails(letsencrypt.ErrProof, missing...)
		}
		o.state = letsencrypt.Ready
		return nil
	})
}

func (c *ca) Finish(_ context.Context, order letsencrypt.Order, request []byte) (chain [][]byte, err error) {
	err = c.w.out("finish", func() error {
		o := c.w.orders[order.Address]
		csr, err := x509.ParseCertificateRequest(request)
		if err != nil || !slices.Equal(csr.DNSNames, o.names) || csr.Subject.String() != "" {
			return fails(letsencrypt.ErrInput)
		}
		if o.state == letsencrypt.Ready {
			leaf := c.w.sign(o.names[0], o.names, csr.PublicKey, c.w.middle, c.w.middleKey, nil, c.w.life)
			o.state, o.chain = letsencrypt.Issued, [][]byte{leaf.Raw, c.w.middle.Raw}
			c.w.issued++
		}
		if o.state != letsencrypt.Issued {
			return fails(letsencrypt.ErrOrder)
		}
		leaf, _ := x509.ParseCertificate(o.chain[0])
		if string(leaf.RawSubjectPublicKeyInfo) != string(csr.RawSubjectPublicKeyInfo) {
			return fails(letsencrypt.ErrCertificate)
		}
		chain = o.chain
		return nil
	})
	return chain, err
}

func (c *ca) RenewalInfo(_ context.Context, der []byte) (info renewalpolicy.Information, err error) {
	err = c.w.out("when", func() error {
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			return fails(letsencrypt.ErrInput)
		}
		third := leaf.NotAfter.Sub(leaf.NotBefore) / 3
		window := renewalpolicy.Window{Start: leaf.NotAfter.Add(-third - day), End: leaf.NotAfter.Add(-third + day)}
		if c.w.window != nil {
			var knows bool
			if window, knows = c.w.window(leaf); !knows {
				return fails(letsencrypt.ErrAnswer)
			}
		}
		info = renewalpolicy.Information{Window: window, CheckedAt: c.w.now, CheckAfter: c.w.now.Add(6 * time.Hour)}
		return nil
	})
	return info, err
}

func (c *ca) Revoke(_ context.Context, der []byte) error {
	return c.w.out("revoke", func() error {
		if _, err := c.account(); err != nil {
			return err
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil || !c.w.now.Before(leaf.NotAfter) {
			return fails(letsencrypt.ErrAnswer)
		}
		c.w.revoked = append(c.w.revoked, fingerprintOf(der))
		return nil
	})
}

// names is the DNS as Rootwell sees it. It is asked for many records at the same time.
type names struct {
	w   *world
	one *sync.Mutex
}

func (w *world) dns() names { return names{w, new(sync.Mutex)} }

// stands reports whether a proof is at record.
func (w *world) stands(record string) bool {
	for r := range w.records {
		if strings.HasPrefix(r, record+" ") {
			return true
		}
	}
	return false
}

func (n names) Follow(_ context.Context, name string) (to string, err error) {
	n.one.Lock()
	defer n.one.Unlock()
	err = n.w.out("follow "+name, func() error {
		if n.w.silent {
			return dnslook.ErrNoAnswer
		}
		if to = n.w.cname[name]; to == "" {
			to = name
			for around := name; to == name && around != "" && !n.w.stands(name); {
				_, around, _ = strings.Cut(around, ".")
				to = cmp.Or(n.w.wild[around], name)
			}
		}
		if to == "circle" {
			return dnslook.ErrLinks
		}
		return nil
	})
	return to, err
}

func (n names) Zone(_ context.Context, name string) (string, []string, error) {
	if n.w.silent {
		return "", nil, dnslook.ErrNoAnswer
	}
	best := ""
	for zone := range n.w.zones {
		if _, ok := dnsname.Under(name, zone); ok && len(zone) > len(best) {
			best = zone
		}
	}
	if best == "" {
		return "", nil, dnslook.ErrNoZone
	}
	return best, n.w.zones[best], nil
}

func (n names) Servers(_ context.Context, zone string) ([][]netip.AddrPort, error) {
	if n.w.silent {
		return nil, dnslook.ErrNoAnswer
	}
	if zone != proofsZone && n.w.keys == nil {
		n.w.t.Errorf("the servers of %q were asked for", zone)
	}
	out := make([][]netip.AddrPort, len(n.w.shown))
	for i := range out {
		out[i] = []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), 53)}
	}
	return out, nil
}

func (n names) Look(_ context.Context, servers [][]netip.AddrPort, record, value string) (dnslook.Shown, error) {
	out := dnslook.Shown{Servers: len(servers)}
	if len(servers) == 0 {
		return out, nil
	}
	since, there := n.w.records[record+" "+value]
	for _, after := range n.w.shown {
		if after < 0 {
			continue
		}
		out.Answered++
		if there && n.w.now.Sub(since) >= after+n.w.late[record] {
			out.Shows++
		}
	}
	return out, nil
}

func atToken(id string) At { return At{DeSEC: &DeSEC{TokenID: id}} }

// service is the DNS service with the one good token.
type service struct{ w *world }

func (s service) Grants(context.Context) ([]Grant, error) {
	s.w.asked++
	if s.w.granted != nil {
		return s.w.granted, s.w.wide
	}
	return []Grant{{Zone: proofsZone}}, s.w.wide
}

func (s service) Zone(_ context.Context, record string) (string, error) {
	if s.w.wide != nil {
		return "", s.w.wide
	}
	if at := slices.IndexFunc(s.w.granted, func(g Grant) bool { return g.Holds(record) }); at >= 0 {
		return s.w.granted[at].Zone, nil
	}
	if sub, ok := dnsname.Under(record, proofsZone); !ok || sub == "" || s.w.granted != nil {
		return "", desec.ErrElsewhere
	}
	return proofsZone, nil
}

func (s service) Add(_ context.Context, zone string, values []value) error {
	return s.w.out("add "+zone, func() error {
		for _, v := range values {
			if _, there := s.w.records[v.Record+" "+v.Value]; !there {
				s.w.records[v.Record+" "+v.Value] = s.w.now
			}
		}
		return nil
	})
}

func (s service) Remove(_ context.Context, zone string, values []value) error {
	return s.w.out("remove "+zone, func() error {
		for _, v := range values {
			delete(s.w.records, v.Record+" "+v.Value)
		}
		return nil
	})
}

func (w *world) open() {
	w.t.Helper()
	v, err := vault.Open(w.dir, w.vaultKey)
	if err != nil {
		w.t.Fatal(err)
	}
	w.v, w.list = v, certstore.New(v)
}
