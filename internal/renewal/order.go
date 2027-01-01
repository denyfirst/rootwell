package renewal

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/denyfirst/rootwell/internal/certinspect"
	"github.com/denyfirst/rootwell/internal/certstore"
	"github.com/denyfirst/rootwell/internal/dnslook"
	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/keymatch"
	"github.com/denyfirst/rootwell/internal/letsencrypt"
	"github.com/denyfirst/rootwell/internal/vault"
)

// begin starts an order for r. A trial makes no key: it ends before the
// certificate. The key of any other is sealed before Let's Encrypt is asked for
// anything.
func (e *Engine) begin(r Renewal, trial bool, s sight) error {
	now := e.now()
	var key []byte
	defer func() { clear(key) }()
	if !trial {
		var m made
		if err := e.read(func(t *vault.Tx) (err error) {
			if m, err = e.made(t, r.Names, now); err != nil {
				return err
			}
			if err := e.certificates.Room(t); errors.Is(err, certstore.ErrFull) {
				return err
			} else if err != nil {
				return ErrUnavailable
			}
			return nil
		}); errors.Is(err, certstore.ErrFull) {
			return e.failed(r, err) // before one is made that would have no place
		} else if err != nil {
			return err
		}
		most := perWeek
		if slices.ContainsFunc(s.revocations, func(o Revocation) bool { return o.Certificate == r.Certificate }) {
			most = perWeekMost
		}
		if len(m.At) >= most {
			first := slices.MinFunc(m.At, time.Time.Compare)
			return e.failed(r, &refusal{reason: OwnLimit, wait: first.Add(week).Sub(now)})
		}
		var err error
		if key, err = keyLike(s.certificates[r.Certificate]); err != nil {
			return e.failed(r, err)
		}
	}
	o := &Order{ID: newID(), Step: Placing, Trial: trial, Began: now}
	return handled(e.change(r, trial, func(t *vault.Tx, r *Renewal) error {
		r.Order, r.Next = o, time.Time{}
		if trial {
			return nil
		}
		return put(t, kindNewKey, r.ID, newKey{Order: o.ID, Key: key})
	}))
}

// keyLike makes a key of the kind old has, when Let's Encrypt takes that, and
// otherwise ECDSA P-256. It returns it as PKCS #8.
func keyLike(old saved) ([]byte, error) {
	var public any
	if c, err := certinspect.ParseDER(old.DER); err == nil {
		public = c.PublicKey
	}
	var key crypto.Signer
	var err error
	switch p := public.(type) {
	case *rsa.PublicKey:
		if size := p.N.BitLen(); size == 2048 || size == 3072 || size == 4096 {
			key, err = rsa.GenerateKey(rand.Reader, size)
		}
	case *ecdsa.PublicKey:
		if p.Curve == elliptic.P384() {
			key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		}
	}
	if key == nil && err == nil {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return nil, err
	}
	defer keymatch.ClearParsedKey(key)
	return x509.MarshalPKCS8PrivateKey(key)
}

// proceed takes the next step of the order that runs, and says how long to wait
// before the one after it.
func (e *Engine) proceed(ctx context.Context, r Renewal, proofs []proof) (time.Duration, error) {
	var pause time.Duration
	var err error
	switch r.Order.Step {
	case Placing:
		err = e.placing(ctx, r)
	case Proving:
		err = e.proving(ctx, r)
	case Showing:
		own := slices.DeleteFunc(slices.Clone(proofs), func(p proof) bool { return p.Order != r.Order.ID })
		pause, err = e.showing(ctx, r, own)
	case Checking:
		err = e.checking(ctx, r)
	case Finishing:
		err = e.finishing(ctx, r)
	}
	if err == nil || broken(ctx, err) {
		return pause, handled(err)
	}
	return 0, e.failed(r, err)
}

// pauses are the waits after one failed try, two in a row, and so on; the last
// counts from then on.
var pauses = []time.Duration{time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour, 16 * time.Hour, 24 * time.Hour}

// failed writes down that a try failed, and when the next may begin. The order ends
// with it, and its key goes, unless the certificate may have been made already: then
// the same order is asked for it again, for a day. Where somebody else may have the key,
// the certificate has to be known to be revoked, and is asked for as long as the order
// lasts.
func (e *Engine) failed(r Renewal, cause error) error {
	why, now := explain(cause), e.now()
	patience := pauses[len(pauses)-1]
	if r.Order != nil && r.Order.Exposed {
		patience = week
	}
	keep := r.Order != nil && r.Order.Step == Finishing && !why.over && now.Sub(r.Order.Began) < patience
	return handled(e.change(r, keep || r.Order == nil, func(t *vault.Tx, r *Renewal) error {
		trouble := Trouble{Reason: why.reason, Names: ofThese(why.names, r.Names), Since: now, Tries: 1}
		if was := r.Trouble; was != nil {
			trouble.Since, trouble.Tries = was.Since, was.Tries+1
			// Those that Rootwell refused count for its limit, which then says less than why.
			if why.reason == OwnLimit && (was.Reason == NotTaken || was.Reason == ClockBehind) {
				trouble.Reason = was.Reason
			}
		}
		r.Trouble, r.Last = &trouble, now
		r.Next = now.Add(min(max(pauses[min(trouble.Tries, len(pauses))-1], why.wait), longest))
		if keep || r.Order == nil {
			return nil
		}
		r.Order = nil
		return remove(t, kindNewKey, r.ID)
	}))
}

// ofThese are those of told that are names of the certificate. Let's Encrypt says them,
// and writes a wildcard without its star.
func ofThese(told, names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool {
		return !slices.Contains(told, n) && !slices.Contains(told, strings.TrimPrefix(n, "*."))
	})
}

// step moves the order of r to step.
func (e *Engine) step(r Renewal, step Step, edit func(*vault.Tx, *Order) error) error {
	return e.change(r, true, func(t *vault.Tx, r *Renewal) error {
		r.Order.Step = step
		if edit != nil {
			return edit(t, r.Order)
		}
		return nil
	})
}

// placing asks for the order. After a crash before its address was kept it asks
// again: Let's Encrypt gives the same order while it waits for its proofs, and
// another costs nothing.
func (e *Engine) placing(ctx context.Context, r Renewal) error {
	a, err := e.account(ctx)
	if err != nil {
		return err
	}
	address, err := a.Place(ctx, r.Names)
	if err != nil {
		return err
	}
	return e.step(r, Proving, func(_ *vault.Tx, o *Order) error {
		o.Address = address
		return nil
	})
}

// proving writes the proofs into the DNS. Each is on the list of what has to be
// taken out again before it is written. Every name is looked at first, so a person
// hears of all that lead nowhere at once.
func (e *Engine) proving(ctx context.Context, r Renewal) error {
	a, err := e.account(ctx)
	if err != nil {
		return err
	}
	order, err := a.Look(ctx, r.Order.Address, r.Names)
	if err != nil {
		return err
	}
	switch order.State {
	case letsencrypt.Pending:
	case letsencrypt.Ready, letsencrypt.Issued: // proven before, and still believed
		return e.proven(r)
	default:
		return letsencrypt.ErrOrder
	}
	homes, err := e.openPlaces()
	if err != nil {
		return err
	}
	dns, err := e.resolver()
	if err != nil {
		return err
	}
	var all []proof
	var trouble *refusal
	at := map[string]opened{}
	for _, p := range order.Proofs {
		if p.Done {
			continue
		}
		// A name and its wildcard are proven at one record, by two values.
		found := slices.IndexFunc(all, func(q proof) bool { return dnsname.Challenge(q.Names[0]) == p.Record })
		if found >= 0 {
			q := all[found]
			q.Value, q.Names = p.Value, []string{p.Name}
			all = append(all, q)
			continue
		}
		record, err := ends(ctx, dns, p.Record)
		var place opened
		var zone string
		if err == nil {
			place, zone, err = home(ctx, dns, homes, record)
		}
		if broken(ctx, err) {
			return err
		}
		if err != nil {
			why := explain(err)
			if trouble == nil {
				trouble = &refusal{reason: why.reason, wait: why.wait}
			}
			if why.reason == trouble.reason {
				trouble.names = append(trouble.names, p.Name)
			}
			continue
		}
		at[place.id] = place
		all = append(all, proof{Order: r.Order.ID, Place: place.id, Zone: zone, Record: record, Value: p.Value, Names: []string{p.Name}})
	}
	if trouble != nil {
		return trouble
	}
	if len(all) == 0 {
		return e.step(r, Checking, nil)
	}
	if err := e.change(r, true, func(t *vault.Tx, _ *Renewal) error {
		for _, p := range all {
			if err := put(t, kindProof, e.proofID(p), p); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for _, group := range together(all) {
		if err := at[group[0].Place].Add(ctx, group[0].Zone, values(group)); err != nil {
			return err
		}
	}
	now := e.now()
	return e.step(r, Showing, func(_ *vault.Tx, o *Order) error {
		o.Written = now
		return nil
	})
}

// together groups proofs by the place and the zone they are written in, as many as
// one certificate has at most.
func together(all []proof) [][]proof {
	type where struct{ place, zone string }
	groups := map[where][]proof{}
	var order []where
	for _, p := range all {
		w := where{p.Place, p.Zone}
		if groups[w] == nil {
			order = append(order, w)
		}
		groups[w] = append(groups[w], p)
	}
	var out [][]proof
	for _, w := range order {
		out = slices.AppendSeq(out, slices.Chunk(groups[w], dnsname.MaxNames))
	}
	return out
}

func values(group []proof) []value {
	out := make([]value, len(group))
	for i, p := range group {
		out[i] = value{Record: p.Record, Value: p.Value}
	}
	return out
}

// showing waits until the DNS shows the proofs. Let's Encrypt looks from many places,
// and a proof that one of them does not see ends the order: so every name server has
// to show each, and then a while passes for the copies nobody outside can ask. Where
// not all of them answer, as where port 53 is closed to the outside, a longer while
// has to do, unless one that does answer lacks a proof.
func (e *Engine) showing(ctx context.Context, r Renewal, proofs []proof) (time.Duration, error) {
	now, o := e.now(), r.Order
	if o.Written.After(now) || o.Shown.After(now) { // the clock went back: count anew
		return 0, e.step(r, Showing, func(_ *vault.Tx, o *Order) error {
			o.Written, o.Shown = now, time.Time{}
			return nil
		})
	}
	if !o.Shown.IsZero() {
		if left := e.waits.settle - now.Sub(o.Shown); left > 0 {
			return left, nil
		}
		return 0, e.step(r, Checking, nil)
	}
	everywhere, lacking := e.shown(ctx, proofs)
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	now = e.now()
	since := now.Sub(o.Written)
	switch {
	case everywhere:
		return 0, e.step(r, Showing, func(_ *vault.Tx, o *Order) error {
			o.Shown = now
			return nil
		})
	case since >= e.waits.blind && len(lacking) == 0:
		return 0, e.step(r, Checking, nil)
	case since >= e.waits.giveUp:
		return 0, &refusal{reason: NotShown, names: lacking}
	}
	return e.waits.look, nil
}

// shown asks the name servers for every proof. everywhere says that all of them
// show all; lacking are the certificate's names whose proof one that answered does
// not show.
func (e *Engine) shown(ctx context.Context, proofs []proof) (everywhere bool, lacking []string) {
	dns, err := e.resolver()
	if err != nil {
		return false, nil
	}
	servers := map[string][][]netip.AddrPort{}
	for _, p := range proofs {
		if _, asked := servers[p.Zone]; !asked {
			servers[p.Zone], _ = dns.Servers(ctx, p.Zone) // none, when nobody says
		}
	}
	looks := make([]dnslook.Shown, len(proofs))
	var all sync.WaitGroup
	for i, p := range proofs {
		all.Go(func() { looks[i], _ = dns.Look(ctx, servers[p.Zone], p.Record, p.Value) })
	}
	all.Wait()
	everywhere = true
	for i, look := range looks {
		everywhere = everywhere && look.Everywhere()
		if look.Shows < look.Answered {
			lacking = append(lacking, proofs[i].Names...)
		}
	}
	return everywhere, dnsname.Sorted(lacking)
}

// checking has Let's Encrypt look for the proofs. After a crash it finds the order
// where Let's Encrypt left it.
func (e *Engine) checking(ctx context.Context, r Renewal) error {
	a, err := e.account(ctx)
	if err != nil {
		return err
	}
	order, err := a.Look(ctx, r.Order.Address, r.Names)
	if err != nil {
		return err
	}
	switch order.State {
	case letsencrypt.Pending:
		if err := a.Check(ctx, order); err != nil {
			return err
		}
	case letsencrypt.Ready, letsencrypt.Issued:
	default:
		return letsencrypt.ErrProof
	}
	return e.proven(r)
}

// proven goes on once Let's Encrypt believes the names. A trial ends here. For every
// other the certificate is counted before it is asked for: it may be made even when
// the answer never comes.
func (e *Engine) proven(r Renewal) error {
	now := e.now()
	if r.Order.Trial {
		return e.change(r, true, func(_ *vault.Tx, r *Renewal) error {
			r.Order, r.Trouble, r.Prove = nil, nil, false
			r.Proven, r.Last, r.Next = now, now, time.Time{}
			return nil
		})
	}
	return e.step(r, Finishing, func(t *vault.Tx, _ *Order) error {
		m, err := e.made(t, r.Names, now)
		if err != nil {
			return err
		}
		m.At = append(m.At, now)
		return put(t, kindMade, e.madeID(r.Names), m)
	})
}

// finishing asks for the certificate and keeps it, with its key, in the place of the
// old one. The order closes in the same write.
func (e *Engine) finishing(ctx context.Context, r Renewal) error {
	a, err := e.account(ctx)
	if err != nil {
		return err
	}
	var key newKey
	defer func() { clear(key.Key) }()
	if err := e.read(func(t *vault.Tx) error {
		if ok, err := get(t, kindNewKey, r.ID, &key); err != nil || !ok || key.Order != r.Order.ID {
			return errors.Join(err, letsencrypt.ErrOrder) // it was made for another
		}
		return nil
	}); err != nil {
		return err
	}
	order, err := a.Look(ctx, r.Order.Address, r.Names)
	if err != nil {
		return err
	}
	if order.State == letsencrypt.Over {
		return letsencrypt.ErrOrder
	}
	request, err := requestFor(key.Key, r.Names)
	if err != nil {
		return err
	}
	chain, err := a.Finish(ctx, order, request)
	if err != nil {
		return err
	}
	now := e.now()
	err = e.change(r, false, func(t *vault.Tx, r *Renewal) error {
		fingerprint, err := e.certificates.Renewed(t, chain, key.Key, r.Certificate)
		switch {
		case errors.Is(err, certstore.ErrReplaced):
			return errGone // a person's own certificate has the place now
		case errors.Is(err, certstore.ErrUnavailable):
			return ErrUnavailable
		case err != nil:
			return err
		}
		// It is not in use yet: the one before it is, or none.
		waits := wait{Certificate: r.Certificate, Since: now}
		if r.Certificate == "" {
			waits.Certificate, waits.First = fingerprint, true
		}
		if err := put(t, kindWait, e.waitID(waits.Certificate), waits); err != nil {
			return err
		}
		exposed := r.Order.Exposed
		*r = Renewal{ID: r.ID, Names: r.Names, Added: r.Added, Certificate: fingerprint, Proven: now, Last: now, Soon: exposed}
		if exposed {
			if err := e.expose(t, fingerprint, chain[0]); err != nil {
				return err
			}
		}
		return remove(t, kindNewKey, r.ID)
	})
	if err == nil {
		e.came()
	}
	return err
}

// requestFor is a certificate request for names, signed with key.
func requestFor(key []byte, names []string) (request []byte, err error) {
	err = keymatch.WithPrivateKey(key, func(lent any, _ keymatch.Encoding) (err error) {
		request, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, lent)
		return err
	})
	return request, err
}

// leftover are the proofs no order needs any more, and that may be tried now.
func (s sight) leftover(now time.Time) []proof {
	needed := map[string]bool{}
	for _, r := range s.renewals {
		if r.Order != nil && r.Order.Step != Finishing {
			needed[r.Order.ID] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(s.proofs), func(p proof) bool { return needed[p.Order] || later(p.Next, now) })
}

// takeOut takes the first of gone, and those written beside it, out of the DNS, and
// off the list only then. When a place does not let it, they are tried again later.
func (e *Engine) takeOut(ctx context.Context, gone []proof) error {
	group := together(gone)[0]
	homes, err := e.openPlaces()
	if err != nil {
		return err
	}
	at := slices.IndexFunc(homes, func(p opened) bool { return p.id == group[0].Place })
	if at < 0 {
		err = errNoKey
	} else {
		err = homes[at].Remove(ctx, group[0].Zone, values(group))
	}
	if broken(ctx, err) {
		return err
	}
	now := e.now()
	return e.write(func(t *vault.Tx) error {
		t.Routine()
		for _, p := range group {
			id := e.proofID(p)
			if err == nil {
				if err := remove(t, kindProof, id); err != nil {
					return err
				}
				continue
			}
			p.Tries++
			p.Next = now.Add(pauses[min(p.Tries, len(pauses))-1])
			if err := put(t, kindProof, id, p); err != nil {
				return err
			}
		}
		return nil
	})
}

var errNoKey = errors.New("renewal: the key of that place cannot be used")
