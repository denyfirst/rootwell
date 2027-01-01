package delivery

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/certificatepair"
	"github.com/denyfirst/rootwell/internal/certstore"
	"github.com/denyfirst/rootwell/internal/handover"
	"github.com/denyfirst/rootwell/internal/publicinventory"
	"github.com/denyfirst/rootwell/internal/vault"
)

// world is a vault, a clock, and a server that takes certificates.
type world struct {
	t    *testing.T
	now  time.Time
	v    *vault.Store
	list *certstore.Store
	e    *Engine
	held bool
	full atomic.Bool // the vault takes nothing

	root, below    *x509.Certificate
	rootKey, inter *ecdsa.PrivateKey

	places []handover.Place
	there  map[string]string // the fingerprint at each place
	keys   map[string][]byte // and its key
	result handover.Result   // what every request comes to, or "" when it works
	err    error             // nobody answers
	lent   []byte            // the key of the last request, as Rootwell had it in memory
	was    []string          // what it said may be there
	during func()            // happens while the server is at work
	puts   int
	saved  int
	looks  int
}

func newWorld(t *testing.T) *world {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the vault opens only in a private Linux directory")
	}
	dir := t.TempDir()
	key, err := vault.NewInstanceKey()
	if err := errors.Join(err, os.Chmod(dir, 0o700)); err != nil {
		t.Fatal(err)
	}
	v, err := vault.Create(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	w := &world{t: t, now: time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC), v: v, list: certstore.New(v), there: map[string]string{}, keys: map[string][]byte{}}
	w.rootKey, w.root = w.sign("Root", nil, nil, nil, 0, 3650*day)
	w.inter, w.below = w.sign("Below", nil, w.root, w.rootKey, 0, 1000*day)
	w.places = []handover.Place{{Name: "shop", Names: []string{"shop.example.com"}, Files: []string{"/etc/ssl/a", "/etc/ssl/b"}, Program: "nginx", Looks: true}}
	w.e = New(v, w.list, func(*vault.Tx) (bool, error) { return w.held, nil })
	w.e.now, w.e.call = func() time.Time { return w.now }, w.answer
	w.e.update = func(fn func(*vault.Tx) error) error {
		if w.full.Load() {
			return vault.ErrRefused
		}
		return v.Update(fn)
	}
	return w
}

// answer is the program on the server.
func (w *world) answer(ctx context.Context, q handover.Request) (handover.Answer, error) {
	if w.during != nil {
		w.during()
	}
	if ctx.Err() != nil {
		return handover.Answer{}, ctx.Err()
	}
	if q.Do == handover.List {
		w.looks++
		out := handover.Answer{Result: handover.Listed}
		for _, p := range w.places {
			p.Certificate = w.there[p.Name]
			out.Places = append(out.Places, p)
		}
		return out, w.err
	}
	w.puts++
	w.lent, w.was = q.Key, q.Was
	stays := slices.Contains([]handover.Result{"", handover.Placed, handover.Unseen, handover.Stopped, handover.Partly}, w.result)
	if w.err != nil && !errors.Is(w.err, handover.ErrNoAnswer) {
		return handover.Answer{}, w.err
	}
	if next := fingerprintOf(q.Chain[0]); w.err == nil && len(q.Was) > 0 && w.there[q.Place] != next && !slices.Contains(q.Was, w.there[q.Place]) {
		return handover.Answer{Result: handover.Changed}, nil
	}
	if stays { // one that ends without an answer may have put it there
		w.there[q.Place], w.keys[q.Place] = fingerprintOf(q.Chain[0]), bytes.Clone(q.Key)
	}
	if w.err != nil {
		return handover.Answer{}, w.err
	}
	if w.result != "" && w.result != handover.Placed {
		return handover.Answer{Result: w.result}, nil
	}
	if len(q.Chain) != 2 || !bytes.Equal(q.Chain[1], w.below.Raw) {
		w.t.Errorf("%d certificates were handed over", len(q.Chain))
	}
	if w.result == "" {
		return handover.Answer{Result: handover.Shown}, nil
	}
	return handover.Answer{Result: w.result}, nil
}

func (w *world) sign(name string, names []string, by *x509.Certificate, byKey *ecdsa.PrivateKey, from, life time.Duration) (*ecdsa.PrivateKey, *x509.Certificate) {
	w.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		w.t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
	c := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: names, NotBefore: w.now.Add(from - time.Hour), NotAfter: w.now.Add(life), BasicConstraintsValid: true}
	if names == nil {
		c.IsCA, c.KeyUsage = true, x509.KeyUsageCertSign
	}
	if by == nil {
		by, byKey = c, key
	}
	der, err := x509.CreateCertificate(rand.Reader, c, by, &key.PublicKey, byKey)
	if err != nil {
		w.t.Fatal(err)
	}
	c, err = x509.ParseCertificate(der)
	if err != nil {
		w.t.Fatal(err)
	}
	return key, c
}

// save puts a certificate into the list, in the place of replaces when that is set.
func (w *world) save(replaces string, from, life time.Duration, keyed bool, names ...string) string {
	w.t.Helper()
	key, c := w.sign(names[0], names, w.below, w.inter, from, life)
	var private []byte
	if keyed {
		private, _ = x509.MarshalPKCS8PrivateKey(key)
	}
	var files []byte
	for _, c := range []*x509.Certificate{c, w.below, w.root} {
		files = append(files, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if _, err := certificatepair.Analyze(files, nil, nil); err != nil {
		w.t.Fatal(err)
	}
	_, generation, err := w.list.List()
	if err != nil {
		w.t.Fatal(err)
	}
	r, _, err := w.list.Save(generation, files, private, nil, "Ada", "web-1", fingerprintOf(c.Raw), false, replaces)
	if err != nil {
		w.t.Fatal(err)
	}
	return r.Fingerprint
}

func fingerprintOf(der []byte) string {
	return strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(der)), " ", ":")
}

func (w *world) shop(replaces string) string {
	w.saved++ // each lasts longer than the one before
	return w.save(replaces, 0, 45*day+time.Duration(w.saved)*time.Hour, true, "shop.example.com")
}

func (w *world) must(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) one() Delivery {
	w.t.Helper()
	all, err := w.e.List()
	if err != nil || len(all) != 1 {
		w.t.Fatalf("%d deliveries, %v", len(all), err)
	}
	return all[0]
}

// pass lets the engine work for a time. In a long one it looks every ten minutes when
// nothing is to be done.
func (w *world) pass(d time.Duration) {
	w.t.Helper()
	rest := min(max(d/100, idle), 10*time.Minute)
	for end := w.now.Add(d); !w.now.After(end); {
		pause, err := w.e.once(w.t.Context())
		if err != nil {
			w.t.Fatal(err)
		}
		if pause == idle {
			pause = rest
		}
		w.now = w.now.Add(max(pause, soon))
	}
}

func TestTheNewestCertificateGoesToTheServer(t *testing.T) {
	w := newWorld(t)
	first := w.shop("")
	w.must(w.e.Attach(t.Context(), "shop", first))
	began := w.now
	w.pass(time.Minute)
	if d := w.one(); w.there["shop"] != first || w.puts != 1 || d.Done != first || !d.Seen || d.Trouble != nil || d.Waits() || d.Program != "nginx" || d.At.Sub(began) > time.Minute {
		t.Fatalf("%d times put, and it is %+v", w.puts, d)
	}
	if err := w.list.WithCertificate(must(w.generation()), first, func(_ publicinventory.Record, key []byte) error {
		if !bytes.Equal(key, w.keys["shop"]) {
			t.Error("another key was handed over")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(w.lent) == 0 || slices.ContainsFunc(w.lent, func(b byte) bool { return b != 0 }) {
		t.Error("the key stays in memory")
	}
	// Every newer one follows, also when there are two of them at once.
	second := w.shop(first)
	w.pass(2 * time.Minute)
	if w.there["shop"] != second || w.puts != 2 {
		t.Fatalf("the second is not there after %d", w.puts)
	}
	w.now = w.now.Add(time.Hour)
	fourth := w.shop(w.shop(second))
	w.pass(2 * time.Minute)
	if d := w.one(); w.there["shop"] != fourth || w.puts != 3 || d.Done != fourth || d.Certificate != fourth {
		t.Fatalf("after %d it is %+v", w.puts, d)
	}
	// Then it rests, and looks once a day.
	w.looks = 0
	w.pass(3*day + time.Hour)
	if w.puts != 3 || w.looks != 3 {
		t.Errorf("%d times put, and looked %d times in three days", w.puts, w.looks)
	}
	// Where nobody can look, it is not said that it was seen.
	w.result = handover.Placed
	fifth := w.shop(fourth)
	w.pass(2 * time.Minute)
	if d := w.one(); d.Done != fifth || d.Seen || d.Trouble != nil || d.Waits() {
		t.Errorf("one that nobody saw: %+v", d)
	}
}

func (w *world) generation() (uint64, error) {
	_, g, err := w.list.List()
	return g, err
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestWhatCanBeTiedToAPlace(t *testing.T) {
	w := newWorld(t)
	w.places = append(w.places, handover.Place{Name: "wild", Names: []string{"*.example.com"}, Files: []string{"/etc/ssl/c"}})
	old := w.shop("")
	shop, bare := w.shop(old), w.save("", 0, 45*day, false, "shop.example.com")
	other, wild := w.save("", 0, 45*day, true, "www.example.org"), w.save("", 0, 45*day, true, "*.example.com")
	for name, c := range map[string]struct {
		place, certificate string
		want               error
	}{
		"no such place":        {"shop2", shop, ErrNotFound},
		"no such certificate":  {"shop", strings.Repeat("AB:", 31) + "AB", ErrNotFound},
		"none":                 {"shop", "", ErrNotFound},
		"one that is replaced": {"shop", old, ErrReplaced},
		"one without its key":  {"shop", bare, ErrNoKey},
		"another name":         {"shop", other, ErrNames},
		"no wildcard":          {"wild", shop, ErrNames},
	} {
		if err := w.e.Attach(t.Context(), c.place, c.certificate); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	w.err = handover.ErrNobody
	if err := w.e.Attach(t.Context(), "shop", shop); !errors.Is(err, handover.ErrNobody) {
		t.Errorf("nobody there: %v", err)
	}
	if all, err := w.e.List(); err != nil || len(all) != 0 {
		t.Fatalf("%v, %v", all, err)
	}
	w.err = nil
	w.must(w.e.Attach(t.Context(), "shop", wild)) // it covers the name
	w.must(w.e.Attach(t.Context(), "shop", wild))
	w.must(w.e.Attach(t.Context(), "wild", wild))
	if err := w.e.Attach(t.Context(), "shop", shop); !errors.Is(err, ErrTaken) {
		t.Errorf("a place that is taken: %v", err)
	}
	w.pass(time.Minute)
	if w.there["shop"] != wild || w.there["wild"] != wild || w.puts != 2 {
		t.Errorf("put %d times", w.puts)
	}
	w.must(w.e.Detach("shop"))
	if err := w.e.Detach("shop"); !errors.Is(err, ErrNotFound) {
		t.Errorf("detached twice: %v", err)
	}
	if err := w.e.Now("shop"); !errors.Is(err, ErrNotFound) {
		t.Errorf("put there again, though nothing is: %v", err)
	}
	if places, err := w.e.Places(t.Context()); err != nil || len(places) != 2 || w.one().Place != "wild" || places[0].Certificate != wild {
		t.Errorf("%v, %v", places, err)
	}
	w.must(w.e.Attach(t.Context(), "shop", shop))
}

func TestWhatFailsIsTriedAgainInItsTime(t *testing.T) {
	for name, c := range map[string]struct {
		result handover.Result
		err    error
		reason Reason
		tries  int // in the first day, and in the week after
		later  int
	}{
		"nobody answers":   {err: handover.ErrNobody, reason: Nobody, tries: 6, later: 7},
		"no words":         {err: handover.ErrMalformed, reason: Reason(handover.Misunderstood), tries: 6, later: 7},
		"no answer":        {err: handover.ErrNoAnswer, reason: NoAnswer, tries: 6, later: 7},
		"it hangs":         {err: context.DeadlineExceeded, reason: Nobody, tries: 6, later: 7},
		"another version":  {result: handover.Misunderstood, tries: 6, later: 7},
		"no place":         {result: handover.NoPlace, tries: 6, later: 7},
		"busy":             {result: handover.Busy, tries: 6, later: 7},
		"a full disk":      {result: handover.NotWritten, tries: 6, later: 7},
		"it does not run":  {result: handover.Stopped, tries: 6, later: 7},
		"it was not taken": {result: handover.Refused, tries: 1, later: 7},
		"it was silent":    {result: handover.Silent, tries: 1},
		"it was alone":     {result: handover.Alone, tries: 1},
		"not by every one": {result: handover.Partly, tries: 1},
		"it is down":       {result: handover.Down, tries: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			if c.reason == "" {
				c.reason = Reason(c.result)
			}
			w.result = c.result
			first := w.save("", 0, 60*day, true, "shop.example.com")
			w.must(w.e.Attach(t.Context(), "shop", first))
			w.err = c.err
			began := w.now
			w.pass(day - time.Hour)
			d := w.one()
			if w.puts != c.tries || d.Trouble == nil || d.Trouble.Reason != c.reason || d.Trouble.Tries != c.tries || d.Trouble.Since.Sub(began) > time.Minute || d.Trouble.Certificate != first || d.Done != "" || d.Text() == "" {
				t.Fatalf("%d tries: %+v, %+v", w.puts, d, d.Trouble)
			}
			w.puts = 0
			if w.pass(7 * day); w.puts != c.later {
				t.Errorf("%d tries in a week", w.puts)
			}
			// A person has it tried at once, and so does a newer certificate.
			w.puts = 0
			w.must(w.e.Now("shop"))
			if w.pass(time.Minute); w.puts != 1 {
				t.Errorf("%d tries when a person asks", w.puts)
			}
			second := w.save(first, 0, 90*day, true, "shop.example.com")
			if w.pass(time.Minute); w.puts != 2 || w.one().Trouble.Certificate != second || w.one().Trouble.Tries != 1 {
				t.Errorf("%d tries with a newer one: %+v", w.puts, w.one().Trouble)
			}
			w.err, w.result = nil, ""
			w.must(w.e.Now("shop"))
			if w.pass(time.Minute); w.there["shop"] != second || w.one().Trouble != nil || w.one().Again {
				t.Errorf("it is %+v once it is mended", w.one())
			}
		})
	}
}

// Another reason is another fault, and is looked at again as soon as the first was.
func TestAnotherReasonIsTriedSoon(t *testing.T) {
	w := newWorld(t)
	w.must(w.e.Attach(t.Context(), "shop", w.shop("")))
	w.result = handover.Busy
	began := w.now
	w.pass(5 * time.Hour)
	if tries := w.one().Trouble.Tries; tries != 4 {
		t.Fatalf("%d tries", tries)
	}
	w.result = handover.Stopped
	w.must(w.e.Now("shop"))
	w.pass(time.Minute)
	first := *w.one().Trouble
	w.must(w.e.change(w.one(), func(d *Delivery) {
		d.Trouble = &Trouble{Reason: Reason(handover.Busy), Certificate: d.Certificate, Since: began, Tries: 9}
	}))
	w.must(w.e.failed(w.one(), Reason(handover.Stopped), time.Time{}))
	if d := w.one(); first.Tries != 1 || d.Trouble.Tries != 1 || !d.Trouble.Since.Equal(began) || d.Next.Sub(w.now) != 5*time.Minute {
		t.Errorf("%+v, then %+v until %v", first, d.Trouble, d.Next.Sub(w.now))
	}
}

func TestWhatRootwellKnowsItself(t *testing.T) {
	w := newWorld(t)
	first := w.shop("")
	w.must(w.e.Attach(t.Context(), "shop", first))
	w.pass(time.Minute)
	early := w.save(first, 2*day, 90*day, true, "shop.example.com")
	w.pass(day)
	if d := w.one(); w.puts != 1 || d.Certificate != early || d.Done != first || d.Trouble.Reason != Early || d.Trouble.Tries != 1 {
		t.Fatalf("one that is not valid yet: %+v, %+v", d, d.Trouble)
	}
	if w.pass(day); w.puts != 2 || w.one().Done != early || w.one().Trouble != nil {
		t.Fatalf("once it is: %+v", w.one())
	}
	bare := w.save(early, 0, 100*day, false, "shop.example.com")
	w.pass(3 * day)
	if d := w.one(); w.puts != 2 || d.Trouble.Reason != NoKey || d.Trouble.Tries != 1 || d.Certificate != bare {
		t.Fatalf("one without its key: %+v", d.Trouble)
	}
	w.now = w.now.Add(100 * day)
	w.pass(day)
	if d := w.one(); w.puts != 2 || d.Trouble.Reason != Ended || !d.Waits() {
		t.Fatalf("one that ended: %+v", d.Trouble)
	}
	// The certificate is deleted, and the one before it is the newest again.
	_, err := w.list.Delete(must(w.generation()), bare, true)
	w.must(err)
	w.pass(time.Minute)
	if all, err := w.e.List(); err != nil || len(all) != 0 {
		t.Errorf("a delivery of nothing is left: %v, %v", all, err)
	}
}

func TestSomebodyWhoChangedItIsLeftAlone(t *testing.T) {
	w := newWorld(t)
	first := w.shop("")
	w.must(w.e.Attach(t.Context(), "shop", first))
	w.pass(time.Minute)
	theirs := strings.Repeat("AB:", 31) + "AB"
	for name, c := range map[string]struct {
		change func()
		reason Reason
	}{
		"another certificate":  {func() { w.there["shop"] = theirs }, Changed},
		"no files":             {func() { w.there["shop"] = "" }, Reason(handover.NoFiles)},
		"the place is removed": {func() { w.places[0].Name = "shop2" }, Reason(handover.NoPlace)},
		"nobody answers":       {func() { w.err = handover.ErrNobody }, Nobody},
		"it says nonsense":     {func() { w.err = handover.ErrMalformed }, Reason(handover.Misunderstood)},
		"it says nothing":      {func() { w.err = handover.ErrNoAnswer }, NoAnswer},
	} {
		w.puts = 0
		c.change()
		w.pass(2 * day)
		d := w.one()
		if w.puts != 0 || d.Trouble == nil || d.Trouble.Reason != c.reason || d.Done != first || d.Waits() || d.Trouble.Tries < 10 {
			t.Errorf("%s: %d puts, %+v", name, w.puts, d.Trouble)
		}
		w.there["shop"], w.places[0].Name, w.err = first, "shop", nil
		if w.pass(2 * time.Hour); w.one().Trouble != nil || w.puts != 0 {
			t.Errorf("%s: %+v once it is as before", name, w.one().Trouble)
		}
	}
	// A person has it put there anew.
	w.there["shop"] = theirs
	w.pass(day + time.Hour)
	w.must(w.e.Now("shop"))
	if w.pass(time.Minute); w.there["shop"] != first || w.one().Trouble != nil || w.puts != 1 {
		t.Errorf("put there anew: %+v", w.one())
	}
	// A newer certificate leaves it alone too, whether or not the change was seen before.
	w.there["shop"], w.puts = theirs, 0
	second := w.shop(first)
	w.pass(3 * day)
	if d := w.one(); w.there["shop"] != theirs || w.puts != 1 || d.Trouble == nil || d.Trouble.Reason != Changed || d.Trouble.Certificate != second || !d.Waits() {
		t.Errorf("%d puts of a newer one, and %+v", w.puts, d.Trouble)
	}
	w.must(w.e.Now("shop"))
	if w.pass(time.Minute); w.there["shop"] != second || w.one().Trouble != nil || w.was != nil {
		t.Errorf("put there anew: %+v", w.one())
	}
}

// Rootwell says what it may have put there, so that nothing else is replaced. It does
// not always know what became of one.
func TestWhatRootwellMayHavePutThere(t *testing.T) {
	w := newWorld(t)
	first := w.shop("")
	w.there["shop"] = strings.Repeat("CD:", 31) + "CD" // from before Rootwell
	w.must(w.e.Attach(t.Context(), "shop", first))
	w.result = handover.Refused
	w.pass(3 * day) // the one from before is there again after each try
	if w.puts < 3 || w.was != nil || w.one().Trouble.Reason != Reason(handover.Refused) {
		t.Fatalf("%d puts, of what may be there: %q", w.puts, w.was)
	}
	w.result = ""
	w.pass(2 * day)
	if d := w.one(); d.Done != first || d.Sent != nil {
		t.Fatalf("%+v", d)
	}
	// The second is in place and not in use, the third is not taken, and of the fourth
	// nothing is heard. Each of them may be there when the fifth comes.
	want, last := []string{first}, first
	for _, c := range []struct {
		result handover.Result
		err    error
	}{{handover.Unseen, nil}, {handover.Refused, nil}, {"", handover.ErrNoAnswer}} {
		w.result, w.err = c.result, c.err
		last = w.shop(last)
		want = append(want, last)
		w.pass(3 * time.Hour)
		if d := w.one(); d.Trouble == nil || d.Trouble.Reason == Changed || !slices.Equal(d.Sent, want[1:]) || !slices.Equal(w.was[:len(want)-1], want[:len(want)-1]) {
			t.Errorf("%s%v: %+v, and told %q", c.result, c.err, d.Trouble, w.was)
		}
	}
	// They are written down before the server is asked: Rootwell may be switched off then.
	fifth := w.shop(last)
	w.during = func() {
		if d := w.one(); d.Sent[len(d.Sent)-1] != fifth {
			t.Errorf("handed over before it is written down: %q", d.Sent)
		}
	}
	w.result, w.err = "", nil
	w.pass(time.Minute)
	if d := w.one(); w.there["shop"] != fifth || d.Done != fifth || d.Sent != nil || !slices.Equal(w.was, want) {
		t.Errorf("%+v, and told %q", d, w.was)
	}
	// Of many that failed, the last ones are remembered.
	w.during, w.result, last = nil, handover.Refused, fifth
	for range mostSent + 3 {
		last = w.shop(last)
		w.pass(time.Minute)
	}
	if d := w.one(); len(d.Sent) != mostSent || d.Sent[mostSent-1] != last || len(w.was) != handover.MaxWas || w.was[0] != fifth {
		t.Errorf("%d are remembered, and %d told", len(d.Sent), len(w.was))
	}
	// The same one is there once, however often it is tried.
	w.pass(5 * day)
	if d := w.one(); len(d.Sent) != mostSent || slices.Index(d.Sent, last) != mostSent-1 {
		t.Errorf("it is remembered as %q", d.Sent)
	}
}

func TestNothingGoesOutAfterARestore(t *testing.T) {
	w := newWorld(t)
	first := w.shop("")
	w.must(w.e.Attach(t.Context(), "shop", first))
	w.held, w.looks = true, 0
	if w.pass(2 * day); w.puts != 0 || w.looks != 0 || w.one().Trouble != nil {
		t.Errorf("%d puts and %d looks", w.puts, w.looks)
	}
	// What a person saves meanwhile is what goes there later.
	first = w.shop(first)
	if w.pass(time.Minute); w.puts != 0 || w.one().Certificate != first {
		t.Errorf("%d puts, and it goes by %s", w.puts, w.one().Certificate)
	}
	w.held = false
	if w.pass(time.Minute); w.there["shop"] != first {
		t.Error("it does not go on")
	}
	w.held, w.looks = true, 0
	if w.pass(3 * day); w.looks != 0 {
		t.Errorf("%d looks", w.looks)
	}
}

// What a person does while the server is at work counts, and not what comes back.
func TestAPersonWhoIsThereFirst(t *testing.T) {
	w := newWorld(t)
	first := w.shop("")
	second := ""
	for name, c := range map[string]struct {
		do    func()
		check func() bool
	}{
		"ends it":           {func() { w.must(w.e.Detach("shop")) }, func() bool { all, _ := w.e.List(); return len(all) == 0 }},
		"saves a newer one": {func() { second = w.shop(first) }, func() bool { return w.there["shop"] == second && w.one().Done == second }},
	} {
		if all, _ := w.e.List(); len(all) == 0 {
			w.must(w.e.Attach(t.Context(), "shop", first))
		}
		w.during = func() { w.during = nil; c.do() }
		if w.pass(time.Minute); !c.check() {
			t.Errorf("%s: %v", name, w.there)
		}
		if second != "" {
			break // the first can be tied no more
		}
	}
	// The place is given to another certificate while the first is on its way.
	w = newWorld(t)
	first = w.shop("")
	other := w.save("", 0, 45*day, true, "*.example.com", "shop.example.com")
	w.must(w.e.Attach(t.Context(), "shop", first))
	w.during = func() {
		w.during = nil
		w.must(w.e.Detach("shop"))
		w.must(w.e.Attach(t.Context(), "shop", other))
	}
	if w.pass(time.Minute); w.there["shop"] != other || w.puts != 2 || w.one().Done != other {
		t.Errorf("put %d times, and it is %+v", w.puts, w.one())
	}
	// Rootwell is switched off while the server is at work.
	w = newWorld(t)
	first = w.shop("")
	w.must(w.e.Attach(t.Context(), "shop", first))
	ctx, cancel := context.WithCancel(t.Context())
	w.during = cancel
	if _, err := w.e.once(ctx); !errors.Is(err, context.Canceled) || w.one().Trouble != nil {
		t.Errorf("switched off: %v, %+v", err, w.one().Trouble)
	}
	w.during = nil
	if w.pass(time.Minute); w.there["shop"] != first {
		t.Error("it does not go on")
	}
}

// heard is what Run wrote.
type heard struct {
	bytes.Buffer
	came chan struct{}
}

func (h *heard) Write(p []byte) (int, error) {
	defer func() { h.came <- struct{}{} }()
	return h.Buffer.Write(p)
}

func TestAVaultThatTakesNothing(t *testing.T) {
	w := newWorld(t)
	first := w.shop("")
	w.must(w.e.Attach(t.Context(), "shop", first))
	w.full.Store(true)
	if _, err := w.e.once(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a full disk: %v", err)
	}
	for name, err := range map[string]error{"attach": w.e.Attach(t.Context(), "shop", w.shop(first)), "detach": w.e.Detach("shop"), "now": w.e.Now("shop")} {
		if !errors.Is(err, ErrUnavailable) && name != "attach" {
			t.Errorf("%s: %v", name, err)
		}
	}
	w.full.Store(false)
	said := heard{came: make(chan struct{}, 9)}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var mended atomic.Bool
	asked := make(chan struct{}, 9)
	w.during = func() { w.full.Store(!mended.Load()); asked <- struct{}{} }
	done := make(chan struct{})
	wait := func(what string, c chan struct{}) {
		select {
		case <-c:
		case <-time.After(20 * time.Second):
			t.Error("nothing comes: " + what)
		}
	}
	go func() { w.e.Run(ctx, &said); close(done) }()
	wait("the first try", asked)
	wait("the message", said.came)
	w.e.Rouse()
	wait("the second try", asked) // of which nobody has to hear again
	mended.Store(true)
	w.e.Rouse()
	wait("the third try", asked)
	wait("the second message", said.came)
	cancel()
	<-done
	if lines := strings.Split(said.String(), "\n"); len(lines) != 3 || !strings.HasPrefix(lines[0], "what Rootwell keeps about its own server could not be read") || lines[1] != "Certificates are put in their place on this server again." {
		t.Errorf("it says %q", said.String())
	}
	w.during = nil
	if w.pass(time.Minute); w.one().Done == "" {
		t.Error("it does not go on")
	}
}

func TestRecordsAreReadStrictly(t *testing.T) {
	w := newWorld(t)
	first := w.shop("")
	w.must(w.e.Attach(t.Context(), "shop", first))
	id := w.e.id("shop")
	var good []byte
	w.must(w.v.View(func(tx *vault.Tx) (err error) {
		good, _, err = tx.Get(kind, id)
		return err
	}))
	for _, change := range [][2]string{
		{`{`, `{"run":"id",`}, {`"place":"shop"`, `"place":"shop2"`}, {`"place":"shop"`, `"place":"../shop"`}, {`}`, `}}`}, {`}`, `} {}`},
		{first, "AB"}, {`"added":"2027`, `"added":"x`}, {`{"place"`, `{"done":"AB","place"`}, {`{"place"`, `{"done":"` + first + `","place"`},
		{`{"place"`, `{"sent":["AB"],"place"`}, {`{"place"`, `{"sent":["` + strings.Repeat(first+`","`, mostSent) + first + `"],"place"`},
		{`{"place"`, `{"at":"2027-01-10T12:00:00Z","place"`}, {`{"place"`, `{"trouble":{"reason":"","certificate":"` + first + `","since":"2027-01-10T12:00:00Z","tries":1},"place"`},
		{`{"place"`, `{"trouble":{"reason":"busy","certificate":"` + first + `","since":"2027-01-10T12:00:00Z","tries":0},"place"`},
	} {
		bad := strings.Replace(string(good), change[0], change[1], 1)
		w.must(w.v.Update(func(tx *vault.Tx) error { return tx.Put(kind, id, []byte(bad)) }))
		if _, err := w.e.List(); !errors.Is(err, ErrUnavailable) || bad == string(good) {
			t.Errorf("read: %s", bad)
		}
		if _, err := w.e.once(t.Context()); !errors.Is(err, ErrUnavailable) || w.puts != 0 {
			t.Errorf("used: %s", bad)
		}
		if err := w.e.Detach("shop"); !errors.Is(err, ErrUnavailable) {
			t.Errorf("detached: %s", bad)
		}
	}
	w.must(w.v.Update(func(tx *vault.Tx) error { return tx.Put(kind, id, good) }))
	if w.pass(time.Minute); w.there["shop"] != first {
		t.Error("the good one is not used")
	}
}

func TestAClockThatWasWrong(t *testing.T) {
	w := newWorld(t)
	w.result = handover.Busy
	w.must(w.e.Attach(t.Context(), "shop", w.save("", 0, 900*day, true, "shop.example.com")))
	w.now = w.now.Add(700 * day)
	w.pass(time.Minute)
	w.now, w.result = w.now.Add(-690*day), ""
	if w.pass(2 * time.Minute); w.one().Done == "" {
		t.Errorf("it waits until %v", w.one().Next)
	}
	w.now = w.now.Add(500 * day)
	w.pass(25 * time.Hour)
	w.now, w.looks = w.now.Add(-400*day), 0
	if w.pass(time.Minute); w.looks != 1 {
		t.Errorf("looked %d times after the clock went back", w.looks)
	}
}

// Every reason has words of its own, and what is to be done.
func TestEveryReasonHasWords(t *testing.T) {
	reasons := []Reason{NoKey, Early, Ended, Nobody, NoAnswer, Changed}
	for _, r := range []handover.Result{handover.Unseen, handover.Partly, handover.Stopped, handover.NoPlace, handover.OtherNames, handover.NotNow, handover.Older, handover.Unfit,
		handover.NoFiles, handover.NotWritten, handover.Busy, handover.Refused, handover.Silent, handover.Alone, handover.Down, handover.Misunderstood} {
		reasons = append(reasons, Reason(r))
	}
	seen := map[string]Reason{}
	for _, r := range reasons {
		for _, program := range []string{"nginx", "container web", ""} {
			d := Delivery{Program: program, Trouble: &Trouble{Reason: r}}
			said := d.Text()
			if other, ok := seen[said]; said == "" || ok && other != r || len(said) > 400 || !strings.HasSuffix(said, ".") && !strings.Contains(said, "sudo ") {
				t.Errorf("%s and %s say %q", r, seen[said], said)
			}
			seen[said] = r
			if strings.Contains(said, "  ") || strings.Contains(said, " , ") {
				t.Errorf("%s says %q", r, said)
			}
		}
	}
	// Only one in a container can be in another network by now.
	for program, want := range map[string]bool{"nginx": false, "container web": true} {
		if said := (Delivery{Program: program, Trouble: &Trouble{Reason: Reason(handover.Unseen)}}).Text(); strings.Contains(said, "rootwell-deliver repair") != want {
			t.Errorf("%s: %q", program, said)
		}
	}
	if (Delivery{}).Text() != "" {
		t.Error("words without trouble")
	}
	var halts []Reason
	for _, r := range reasons {
		if r.Halts() {
			halts = append(halts, r)
		}
	}
	if want := []Reason{Changed, "partly", "silent", "alone", "down"}; !slices.Equal(halts, want) {
		t.Errorf("these wait for a person: %v", halts)
	}
	for tries, want := range map[int]time.Duration{1: 5 * time.Minute, 2: time.Hour, 3: 2 * time.Hour, 6: 16 * time.Hour, 7: day, 1000: day} {
		if got := Nobody.again(tries); got != want {
			t.Errorf("after %d tries: %v", tries, got)
		}
	}
	if fmt.Sprint(Reason(handover.Refused).again(1)) != "24h0m0s" {
		t.Error("one that was not taken is tried before a day is over")
	}
}

func TestThePlacesAreShownForACertificate(t *testing.T) {
	w := newWorld(t)
	w.places = []handover.Place{
		{Name: "mail", Names: []string{"mail.example.com"}, Files: []string{"/etc/ssl/m"}},
		{Name: "shop", Names: []string{"shop.example.com"}, Files: []string{"/etc/ssl/a"}, Program: "nginx"},
	}
	first := w.save("", 0, day*60, true, "shop.example.com")
	mail := w.save("", 0, day*60, true, "mail.example.com")
	if err := w.e.Attach(context.Background(), "mail", mail); err != nil {
		t.Fatal(err)
	}
	all, err := w.e.Choices(context.Background(), first)
	if err != nil || len(all) != 2 || all[0].Name != "mail" || all[0].Fits || all[0].Tied != mail || all[1].Name != "shop" || !all[1].Fits || all[1].Tied != "" {
		t.Errorf("%+v %v", all, err)
	}
	if _, err := w.e.Choices(context.Background(), "AA"); !errors.Is(err, ErrNotFound) {
		t.Errorf("for a certificate that is not there: %v", err)
	}
	w.err = handover.ErrNobody
	if _, err := w.e.Choices(context.Background(), first); !errors.Is(err, ErrNobody) {
		t.Errorf("on a server that was never set up: %v", err)
	}
}

func TestWhatIsSaidWhenItWasNotDone(t *testing.T) {
	seen := map[string]bool{}
	for _, err := range []error{ErrNotFound, ErrReplaced, ErrNoKey, ErrNames, ErrTaken, ErrNobody, handover.ErrMalformed, handover.ErrNoAnswer, errors.New("dial unix: something")} {
		text := Say(fmt.Errorf("wrapped: %w", err))
		if seen[text] || strings.Contains(text, "dial") || strings.Contains(text, "wrapped") {
			t.Errorf("%v: %q", err, text)
		}
		seen[text] = true
	}
}
