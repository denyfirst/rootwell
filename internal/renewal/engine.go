// Package renewal renews certificates with nobody signed in (ADR 0135).
//
// It holds what a person chose - the account at Let's Encrypt, the DNS keys, and
// which certificates renew by themselves - and takes each renewal from its order to
// the certificate in the vault.
//
// Every step is written into the vault before it is taken, and every step can be
// taken again. So the engine keeps nothing in memory that matters: at each turn it
// reads the vault and does the one thing that comes next. A Rootwell that was
// switched off in the middle goes on with the same order, and takes out of the DNS
// what it had put there.
//
// One order runs at a time. Nothing goes out before a person agreed to Let's
// Encrypt's terms, nor after a restore until a person says so.
package renewal

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/certinspect"
	"github.com/denyfirst/rootwell/internal/certstore"
	"github.com/denyfirst/rootwell/internal/delivery"
	"github.com/denyfirst/rootwell/internal/dnslook"
	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/letsencrypt"
	"github.com/denyfirst/rootwell/internal/publicinventory"
	"github.com/denyfirst/rootwell/internal/renewalpolicy"
	"github.com/denyfirst/rootwell/internal/vault"
	"github.com/denyfirst/rootwell/internal/watchstore"
)

const (
	week = 7 * 24 * time.Hour
	// month is how long before its end a certificate is renewed when its dates say
	// nothing of use.
	month = 30 * 24 * time.Hour
	// perWeek is how many certificates are asked for with the same names in a week.
	// Let's Encrypt gives five, and all of them may be needed once a key is known to
	// somebody else.
	perWeek     = 3
	perWeekMost = 5
	// longest is the longest wait that is kept: a week's limit, and an hour. A later
	// time was written by a clock that was wrong.
	longest = week + time.Hour
	// between is how long after a try a person may ask for the next.
	between = 15 * time.Minute
	// askAgain is when Let's Encrypt is asked again for the time of a renewal it did
	// not say (RFC 9773, section 4.3.2).
	askAgain = 6 * time.Hour
	// kept is how long a certificate Rootwell got itself stays after its end, once
	// another has its place.
	kept = 30 * 24 * time.Hour
	// sweepEvery is how often the vault is looked through for what may go.
	sweepEvery = time.Hour

	// idle is how long the engine rests when nothing is to be done, and soon between
	// two steps. A step that led nowhere is so never taken again and again at once.
	idle = time.Minute
	soon = time.Second
	// afterFault is the rest after the vault could not be read or written.
	afterFault = 10 * time.Minute
)

// authority is Let's Encrypt, for one account.
type authority interface {
	Terms(ctx context.Context) (string, error)
	Register(ctx context.Context, terms string) error
	Account(ctx context.Context) (string, error)
	ChangeKey(ctx context.Context, next *ecdsa.PrivateKey) error
	Place(ctx context.Context, names []string) (string, error)
	Look(ctx context.Context, address string, names []string) (letsencrypt.Order, error)
	Check(ctx context.Context, order letsencrypt.Order) error
	Finish(ctx context.Context, order letsencrypt.Order, request []byte) ([][]byte, error)
	RenewalInfo(ctx context.Context, der []byte) (renewalpolicy.Information, error)
	Revoke(ctx context.Context, der []byte) error
}

// resolver is the DNS as it is asked.
type resolver interface {
	Follow(ctx context.Context, name string) (string, error)
	Zone(ctx context.Context, name string) (string, []string, error)
	Servers(ctx context.Context, zone string) ([][]netip.AddrPort, error)
	Look(ctx context.Context, servers [][]netip.AddrPort, record, value string) (dnslook.Shown, error)
}

// waits are the pauses of a proof.
type waits struct {
	look   time.Duration // between two looks at the name servers
	settle time.Duration // from the moment all of them show it
	blind  time.Duration // where not all of them answer, from the moment it was written
	giveUp time.Duration // for a proof that is not shown
}

var usual = waits{look: 30 * time.Second, settle: 5 * time.Minute, blind: 10 * time.Minute, giveUp: time.Hour}

// Engine renews the certificates of one vault. Its methods are safe for concurrent
// use.
type Engine struct {
	v            *vault.Store
	certificates *certstore.Store
	// stays says whether Rootwell shows a certificate on its own pages, and came has it
	// look for a newer one there.
	stays func(fingerprint string) bool
	came  func()
	// websites are those Rootwell watches, and what each served last, and deliveries
	// the places on its own server that it keeps up to date.
	websites   func() ([]watchstore.Site, error)
	deliveries func() ([]delivery.Delivery, error)

	now       func() time.Time
	update    func(func(*vault.Tx) error) error
	authority func(*ecdsa.PrivateKey) (authority, error)
	resolver  func() (resolver, error)
	place     func(Place, placeKey) (place, error)
	waits     waits

	// turn is held by whoever speaks for the account: a step, or a person's change
	// of it.
	turn  chan struct{}
	wake  chan struct{}
	swept time.Time // guarded by turn
}

// New returns the engine of the vault v, whose certificates are in certificates.
// stays says whether Rootwell shows a certificate on its own pages: it is not deleted
// then. came is called once a new certificate is in the vault, so that those pages
// show it from then on; whoever starts Rootwell looks for one too, for a crash can come
// in between. Nothing runs until Run does.
func New(v *vault.Store, certificates *certstore.Store, stays func(fingerprint string) bool, came func()) *Engine {
	return &Engine{
		v: v, certificates: certificates, stays: stays, came: came, websites: watchstore.New(v).List,
		deliveries: delivery.New(v, certificates, nil).List,
		now:        time.Now, update: v.Update, waits: usual,
		authority: func(key *ecdsa.PrivateKey) (authority, error) { return letsencrypt.New(key) },
		resolver:  func() (resolver, error) { return dnslook.New() },
		place:     openPlace,
		turn:      make(chan struct{}, 1), wake: make(chan struct{}, 1),
	}
}

// take waits for the turn, and give passes it on.
func (e *Engine) take(ctx context.Context) error {
	select {
	case e.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if ctx.Err() != nil { // both were ready, and select picks either
		e.give()
		return ctx.Err()
	}
	return nil
}

func (e *Engine) give() { <-e.turn }

// rouse has Run look at once, after a person changed something.
func (e *Engine) rouse() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// Run renews until ctx ends. It writes one line to messages when the vault cannot
// be used, and another when it can again.
func (e *Engine) Run(ctx context.Context, messages io.Writer) {
	faulty := false
	for {
		pause, err := e.once(ctx)
		if ctx.Err() != nil {
			return
		}
		if (err != nil) != faulty {
			faulty = err != nil
			said := "Renewals go on."
			if faulty {
				said = "the renewals could not be read from the vault, or kept in it; check that its disk is not full. Rootwell tries again every ten minutes"
			}
			fmt.Fprintln(messages, said)
		}
		if err != nil {
			pause = afterFault
		}
		timer := time.NewTimer(max(pause, soon))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-e.wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// saved is a certificate in the list, as far as a renewal has to know it.
type saved struct {
	certstore.Kept
	from, to time.Time
}

// sight is what the engine sees of the vault at one moment.
type sight struct {
	held         bool
	renewals     []Renewal
	proofs       []proof
	certificates map[string]saved
	waits        map[string]wait
	revocations  []Revocation
}

func (e *Engine) look() (sight, error) {
	var s sight
	err := e.read(func(t *vault.Tx) (err error) {
		if s.certificates, err = e.list(t); err != nil {
			return err
		}
		if s.waits, err = e.waitList(t); err != nil {
			return err
		}
		if s.held, err = e.held(t); err != nil || s.held {
			return err
		}
		if s.renewals, err = renewals(t); err != nil {
			return err
		}
		if s.revocations, err = e.revocations(t); err != nil {
			return err
		}
		s.proofs, err = e.proofs(t)
		return err
	})
	return s, err
}

func (e *Engine) list(t *vault.Tx) (map[string]saved, error) {
	records, err := e.certificates.ListIn(t)
	if err != nil {
		return nil, ErrUnavailable
	}
	out := make(map[string]saved, len(records))
	for _, r := range records {
		from, err := time.Parse(time.RFC3339, r.NotBefore)
		to, endErr := time.Parse(time.RFC3339, r.NotAfter)
		if err != nil || endErr != nil {
			return nil, ErrUnavailable
		}
		out[r.Fingerprint] = saved{r, from, to}
	}
	return out, nil
}

// later reports whether the time next is still to come. One further away than
// longest was written by a clock that was wrong, and is not waited for.
func later(next, now time.Time) bool { return next.After(now) && next.Sub(now) <= longest }

// due reports whether r needs a certificate now.
func (s sight) due(r Renewal, now time.Time) bool {
	c, ok := s.certificates[r.Certificate]
	return !ok || r.Soon || !now.Before(c.to) || !r.At.IsZero() && !now.Before(r.At)
}

// next picks the renewal that is first by when among those that fit.
func next(all []Renewal, fits func(Renewal) bool, when func(Renewal) time.Time) (Renewal, bool) {
	var best Renewal
	found := false
	for _, r := range all {
		if fits(r) && (!found || when(r).Before(when(best))) {
			best, found = r, true
		}
	}
	return best, found
}

// once does the one thing that comes next, and says how long there is nothing more
// to do. An error is a vault that cannot be used, or ctx: every other trouble is
// written down with the renewal it belongs to.
func (e *Engine) once(ctx context.Context) (time.Duration, error) {
	if err := e.take(ctx); err != nil {
		return 0, err
	}
	defer e.give()
	s, err := e.look()
	if err != nil {
		return 0, err
	}
	now := e.now()
	if done := e.settled(s); len(done) > 0 {
		return 0, e.forget(done)
	}
	if s.held {
		return idle, nil
	}
	for _, r := range s.renewals {
		if _, same := follow(r, s.certificates); !same {
			return 0, e.follow(r.ID)
		}
	}
	// A key somebody else may have comes before everything, and takes one question.
	if r, ok := e.toRevoke(s, now); ok {
		return 0, e.revoke(ctx, r)
	}
	// An order that waits for its certificate holds up nothing but the same names:
	// Let's Encrypt would give the same order for them, to another key.
	free := func(r Renewal) bool {
		return r.Order == nil && !later(r.Next, now) && !slices.ContainsFunc(s.renewals, func(o Renewal) bool {
			return o.Order != nil && slices.Equal(o.Names, r.Names)
		})
	}
	end := func(r Renewal) time.Time { return s.certificates[r.Certificate].to }
	// One that failed holds everything up for an hour when its proof is never shown. So
	// those that fail wait for all others, and take turns.
	fails := func(r Renewal) bool { return r.Trouble != nil }
	asked := func(r Renewal) bool { return r.Prove || r.Certificate == "" }

	// The order that runs comes first, and nothing else begins until it ends or has to
	// wait.
	if r, ok := next(s.renewals, func(r Renewal) bool { return r.Order != nil && !later(r.Next, now) },
		func(r Renewal) time.Time { return r.Order.Began }); ok {
		return e.proceed(ctx, r, s.proofs)
	}
	if gone := s.leftover(now); len(gone) > 0 {
		return 0, e.takeOut(ctx, gone)
	}
	// Then what a person waits for: a proof of the names, or a first certificate.
	if r, ok := next(s.renewals, func(r Renewal) bool { return free(r) && !fails(r) && asked(r) },
		func(r Renewal) time.Time { return r.Added }); ok {
		return 0, e.begin(r, !s.due(r, now), s)
	}
	if r, ok := next(s.renewals, func(r Renewal) bool {
		return r.Order == nil && r.Certificate != "" && (!later(r.Ask, now) || r.Ask.Sub(now) > askAgainMost)
	}, end); ok {
		return 0, e.ask(ctx, r, s.certificates[r.Certificate])
	}
	if r, ok := next(s.renewals, func(r Renewal) bool { return free(r) && !fails(r) && s.due(r, now) }, end); ok {
		return 0, e.begin(r, false, s)
	}
	if r, ok := next(s.renewals, func(r Renewal) bool { return free(r) && fails(r) && (asked(r) || s.due(r, now)) },
		func(r Renewal) time.Time { return r.Next }); ok {
		return 0, e.begin(r, !s.due(r, now), s)
	}
	return idle, e.sweep(ctx, s, now)
}

// askAgainMost is the longest time until Let's Encrypt is asked again: a day (RFC
// 9773), and a minute for the clock.
const askAgainMost = 24*time.Hour + time.Minute

// change writes r anew as edit leaves it, unless a person or another try was there
// since was was read. When routine, what it replaces may stay in the vault's file
// until the next rewrite: a renewal's record holds no secret.
func (e *Engine) change(was Renewal, routine bool, edit func(*vault.Tx, *Renewal) error) error {
	return e.write(func(t *vault.Tx) error {
		r, err := renewal(t, was.ID)
		if err != nil {
			return err
		}
		if (r.Order == nil) != (was.Order == nil) || r.Order != nil && r.Order.ID != was.Order.ID {
			return errGone
		}
		if err := edit(t, &r); err != nil {
			return err
		}
		if routine {
			t.Routine()
		}
		return putRenewal(t, r)
	})
}

// follow says what becomes of r when a person changed its certificate meanwhile.
// One that was replaced by hand leads to the newer one, whose names are proven
// again when they are others. A certificate that is gone, or one Let's Encrypt
// cannot renew, ends the renewal: the ordinary reminders count for what is left.
// same says that nothing changed.
func follow(r Renewal, certificates map[string]saved) (out *Renewal, same bool) {
	if r.Certificate == "" {
		return &r, true
	}
	c, ok := certificates[r.Certificate]
	for range certificates {
		if !ok || c.ReplacedBy == "" {
			break
		}
		c, ok = certificates[c.ReplacedBy]
	}
	switch {
	case !ok:
		return nil, false
	case c.Fingerprint == r.Certificate:
		return &r, true
	}
	names, err := Names(c.Record)
	if err != nil {
		return nil, false
	}
	next := Renewal{ID: r.ID, Added: r.Added, Names: names, Certificate: c.Fingerprint, Proven: r.Proven, Last: r.Last,
		Prove: r.Prove || !slices.Equal(names, r.Names)}
	return &next, false
}

func (e *Engine) follow(id string) error {
	err := e.write(func(t *vault.Tx) error {
		r, err := renewal(t, id)
		if err != nil {
			return err
		}
		certificates, err := e.list(t)
		if err != nil {
			return err
		}
		next, same := follow(r, certificates)
		if same {
			return nil
		}
		if err := drop(t, id); err != nil || next == nil {
			return err
		}
		all, err := renewals(t)
		if err != nil || slices.ContainsFunc(all, func(o Renewal) bool { return o.Certificate == next.Certificate }) {
			return err // a person had the newer one renewed already
		}
		return putRenewal(t, *next)
	})
	return handled(err)
}

// handled is err but for errGone: a person was there first, and the next look finds
// what they left.
func handled(err error) error {
	if errors.Is(err, errGone) {
		return nil
	}
	return err
}

// broken reports whether err is more than a try that failed: the engine is being
// stopped, or the vault cannot be used, or the renewal is not there any more.
func broken(ctx context.Context, err error) bool {
	return err != nil && (ctx.Err() != nil || errors.Is(err, ErrUnavailable) || errors.Is(err, errGone))
}

// write runs fn in one write transaction. What the vault itself refuses, such as on
// a full disk, is ErrUnavailable.
func (e *Engine) write(fn func(*vault.Tx) error) error {
	var own error
	err := e.update(func(t *vault.Tx) error {
		own = fn(t)
		return own
	})
	if err != nil && own == nil {
		return ErrUnavailable
	}
	return err
}

// read runs fn in one read transaction.
func (e *Engine) read(fn func(*vault.Tx) error) error {
	var own error
	err := e.v.View(func(t *vault.Tx) error {
		own = fn(t)
		return own
	})
	if err != nil && own == nil {
		return ErrUnavailable
	}
	return err
}

// Names returns the names Let's Encrypt would have to prove to renew c, sorted. One that
// a wildcard beside it speaks for is not among them: other authorities take both.
func Names(c publicinventory.Record) ([]string, error) {
	parsed, err := certinspect.ParseDER(c.DER)
	if err != nil || parsed.IsCA || certinspect.CountNames(parsed) != len(parsed.DNSNames) {
		return nil, ErrNames
	}
	names := make([]string, len(parsed.DNSNames))
	for i, name := range parsed.DNSNames {
		names[i] = strings.ToLower(name)
	}
	if names = dnsname.Needed(names); !dnsname.Certificates(names) {
		return nil, ErrNames
	}
	return names, nil
}

// ask asks Let's Encrypt when it wants c renewed, and picks a moment of that time.
func (e *Engine) ask(ctx context.Context, r Renewal, c saved) error {
	var said *renewalpolicy.Information
	a, err := e.account(ctx)
	if err == nil {
		var info renewalpolicy.Information
		if info, err = a.RenewalInfo(ctx, c.DER); err == nil {
			said = &info
		}
	}
	if broken(ctx, err) {
		return err
	}
	now := e.now()
	return handled(e.change(r, true, func(_ *vault.Tx, r *Renewal) error {
		if r.Ask = now.Add(askAgain); said != nil {
			r.Ask = said.CheckAfter
		}
		r.pick(renewalpolicy.Window{Start: c.from, End: c.to}, said, now)
		return nil
	}))
}

// pick chooses the moment of the renewal: in the time Let's Encrypt said, or, when
// it said none that can be used, before two thirds of the certificate's life are
// over. A moment once picked stays: picking again and again would lead to the
// earliest. Another is picked when another time is said, or when a clock that was
// wrong picked this one.
func (r *Renewal) pick(life renewalpolicy.Window, said *renewalpolicy.Information, now time.Time) {
	stands := !r.At.IsZero() && (!r.At.After(r.To) || !now.Before(r.To))
	if said != nil {
		if picked, err := renewalpolicy.Select(life, said, now, time.Time{}); err == nil {
			if !stands || !r.From.Equal(said.Window.Start) || !r.To.Equal(said.Window.End) {
				r.From, r.To, r.At = said.Window.Start, said.Window.End, picked.At
			}
			return
		}
	}
	if stands {
		return
	}
	own, err := renewalpolicy.FallbackWindow(life)
	if err != nil { // dates that no public authority writes
		r.From, r.To = life.End.Add(-month), life.End
		r.At = r.From
		return
	}
	// A certificate that ended is refused here, and is due all the same.
	if picked, err := renewalpolicy.Select(life, nil, now, time.Time{}); err == nil {
		r.From, r.To, r.At = own.Start, own.End, picked.At
	}
}

// sweep deletes, once an hour, what nobody needs any more: certificates Rootwell
// got itself that ended long ago, the count of those asked for, reminders of what ended
// long ago, and what was to be revoked and has ended.
func (e *Engine) sweep(ctx context.Context, s sight, now time.Time) error {
	if gone := now.Sub(e.swept); gone >= 0 && gone < sweepEvery {
		return nil
	}
	delivered, err := e.deliveries()
	if err != nil {
		return ErrUnavailable
	}
	// A place on the server is tied to a certificate by its name, and goes on from there.
	stays := func(f string) bool {
		return e.stays(f) || slices.ContainsFunc(delivered, func(d delivery.Delivery) bool { return f == d.Certificate || f == d.Done })
	}
	before := now.Add(-kept)
	gone := false
	for f, c := range s.certificates {
		gone = gone || c.Automatic && c.ReplacedBy != "" && c.to.Before(before) && !stays(f)
	}
	var past []wait
	for _, w := range s.waits {
		if s.past(w, now) {
			past = append(past, w)
		}
	}
	ended := slices.DeleteFunc(slices.Clone(s.revocations), func(r Revocation) bool { return now.Sub(r.Ends) < kept })
	var old []string
	if err := e.read(func(t *vault.Tx) error {
		ids, err := t.IDs(kindMade)
		if err != nil {
			return ErrUnavailable
		}
		for _, id := range ids {
			var m made
			if ok, err := get(t, kindMade, id, &m); err != nil || !ok {
				return ErrUnavailable
			}
			if !slices.ContainsFunc(m.At, func(at time.Time) bool { return now.Sub(at) < week }) {
				old = append(old, id)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if !gone && len(past)+len(ended)+len(old) == 0 {
		e.swept = now
		return nil
	}
	// All of it goes by the clock, and for good. When that is far ahead, no certificate is
	// valid by it, and so not the one of Let's Encrypt either.
	if _, err := e.Terms(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		e.swept = now
		return nil
	}
	if gone {
		if _, err := e.certificates.ForgetEnded(before, stays); err != nil {
			return ErrUnavailable
		}
	}
	if len(past) > 0 {
		if err := e.forget(past); err != nil {
			return err
		}
	}
	if len(ended)+len(old) > 0 {
		if err := e.write(func(t *vault.Tx) error {
			for _, r := range ended {
				if err := remove(t, kindRevoke, e.revocationID(r.Certificate)); err != nil {
					return err
				}
			}
			for _, id := range old {
				if err := remove(t, kindMade, id); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	e.swept = now
	return nil
}
