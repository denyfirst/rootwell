package delivery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/denyfirst/rootwell/internal/certificatepair"
	"github.com/denyfirst/rootwell/internal/certstore"
	"github.com/denyfirst/rootwell/internal/handover"
	"github.com/denyfirst/rootwell/internal/publicinventory"
	"github.com/denyfirst/rootwell/internal/vault"
)

const (
	day = 24 * time.Hour
	// longest is the longest wait that is kept: a day, and an hour for the clock. A
	// later time was written by a clock that was wrong.
	longest = day + time.Hour
	// afterNobody is when somebody looks again at a place that was not as it should be.
	afterNobody = time.Hour

	// idle is how long the engine rests when nothing is to be done, and soon between
	// two steps.
	idle = time.Minute
	soon = time.Second
	// afterFault is the rest after the vault could not be read or written.
	afterFault = 10 * time.Minute
)

// Engine puts certificates in their place. Its methods are safe for concurrent use.
type Engine struct {
	v            *vault.Store
	certificates *certstore.Store
	// held says whether nothing may go out, as after a restore.
	held func(*vault.Tx) (bool, error)

	now    func() time.Time
	update func(func(*vault.Tx) error) error
	call   func(context.Context, handover.Request) (handover.Answer, error)
	wake   chan struct{}
}

// New returns the engine of the vault v, whose certificates are in certificates. held
// says whether nothing may go out, as after a restore. Nothing runs until Run does.
func New(v *vault.Store, certificates *certstore.Store, held func(*vault.Tx) (bool, error)) *Engine {
	return &Engine{v: v, certificates: certificates, held: held, now: time.Now, update: v.Update,
		call: func(ctx context.Context, q handover.Request) (handover.Answer, error) {
			return handover.Call(ctx, handover.Socket, q)
		}, wake: make(chan struct{}, 1)}
}

// Rouse has Run look at once: there is a new certificate, or a person changed something.
func (e *Engine) Rouse() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// Run puts certificates in their place until ctx ends. It writes one line to messages
// when the vault cannot be used, and another when it can again.
func (e *Engine) Run(ctx context.Context, messages io.Writer) {
	faulty := false
	for {
		pause, err := e.once(ctx)
		if ctx.Err() != nil {
			return
		}
		if (err != nil) != faulty {
			faulty = err != nil
			said := "Certificates are put in their place on this server again."
			if faulty {
				said = "what Rootwell keeps about its own server could not be read from the vault, or kept in it; check that its disk is not full. Rootwell tries again every ten minutes"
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

// later reports whether the time next is still to come. One further away than longest
// was written by a clock that was wrong, and is not waited for.
func later(next, now time.Time) bool { return next.After(now) && next.Sub(now) <= longest }

// once does the one thing that comes next, and says how long there is nothing more to
// do. An error is a vault that cannot be used, or ctx.
func (e *Engine) once(ctx context.Context) (time.Duration, error) {
	var all []Delivery
	var certificates map[string]saved
	held := false
	if err := e.view(func(t *vault.Tx) (err error) {
		if all, err = e.listIn(t); err != nil || len(all) == 0 {
			return err
		}
		if certificates, err = e.certificatesIn(t); err != nil {
			return err
		}
		held, err = e.held(t)
		return err
	}); err != nil {
		return 0, err
	}
	now := e.now()
	look := false
	for _, d := range all {
		if n := newest(certificates, d.Certificate); n != d.Certificate {
			return 0, e.follow(d, n)
		}
		if held {
			continue
		}
		if !d.Waits() {
			look = look || !later(d.Next, now)
			continue
		}
		c, t := certificates[d.Certificate], d.Trouble
		if t != nil && t.Certificate != d.Certificate {
			t = nil // it was about the one before
		}
		if why := c.unready(now); why != "" {
			if t == nil || t.Reason != why {
				return 0, e.failed(d, why, time.Time{})
			}
			continue
		}
		if t == nil || t.Reason.own() || !t.Reason.Halts() && !later(d.Next, now) {
			return 0, e.deliver(ctx, d)
		}
	}
	if look {
		return 0, e.look(ctx)
	}
	return idle, nil
}

// unready says why c cannot be put anywhere, or is "".
func (c saved) unready(now time.Time) Reason {
	switch {
	case !now.Before(c.to):
		return Ended
	case now.Before(c.from):
		return Early
	case !c.paired():
		return NoKey
	}
	return ""
}

// change writes d anew as edit leaves it, unless a person or another try was there
// first.
func (e *Engine) change(d Delivery, edit func(*Delivery)) error {
	err := e.write(func(t *vault.Tx) error {
		is, err := e.read(t, e.id(d.Place))
		if err != nil {
			return err
		}
		if !is.Added.Equal(d.Added) || is.Certificate != d.Certificate {
			return ErrNotFound
		}
		edit(&is)
		t.Routine() // it holds no secret
		return e.put(t, is)
	})
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// follow goes on with the certificate that took the place of the one d has. Where a
// person deleted it, there is nothing to put there any more.
func (e *Engine) follow(d Delivery, newest string) error {
	if newest == "" {
		if err := e.Detach(d.Place); !errors.Is(err, ErrNotFound) {
			return err
		}
		return nil
	}
	return e.change(d, func(d *Delivery) { d.Certificate, d.Next = newest, time.Time{} })
}

// failed writes down why d is not in use, and when it is tried again.
func (e *Engine) failed(d Delivery, why Reason, next time.Time) error {
	now := e.now()
	return e.change(d, func(d *Delivery) {
		t := Trouble{Reason: why, Certificate: d.Certificate, Since: now}
		if d.Trouble != nil && d.Trouble.Certificate == d.Certificate {
			t.Since, t.Tries = d.Trouble.Since, d.Trouble.Tries
			if d.Trouble.Reason != why {
				t.Tries = 0
			}
		}
		t.Tries++
		d.Trouble, d.Next = &t, next
		if next.IsZero() && !why.own() {
			d.Next = now.Add(why.again(t.Tries))
		}
	})
}

// deliver hands the certificate of d over, and writes down what came of it.
func (e *Engine) deliver(ctx context.Context, d Delivery) error {
	q := handover.Request{Do: handover.Put, Place: d.Place}
	defer func() { clear(q.Key) }()
	if err := e.lend(d.Certificate, &q); err != nil || q.Key == nil {
		return err // it changed meanwhile, and the next look finds out how
	}
	q.Was = d.was()
	// This is kept first: the answer may never come.
	if len(d.Sent) == 0 || d.Sent[len(d.Sent)-1] != d.Certificate {
		if err := e.change(d, func(d *Delivery) {
			d.Sent = append(slices.DeleteFunc(slices.Clone(d.Sent), func(f string) bool { return f == d.Certificate }), d.Certificate)
			d.Sent = d.Sent[max(0, len(d.Sent)-mostSent):]
		}); err != nil {
			return err
		}
	}
	a, err := e.call(ctx, q)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	why := Reason(a.Result)
	switch {
	case errors.Is(err, handover.ErrMalformed):
		why = Reason(handover.Misunderstood)
	case errors.Is(err, handover.ErrNoAnswer):
		why = NoAnswer
	case err != nil:
		why = Nobody
	case a.Result == handover.Shown || a.Result == handover.Placed:
		now := e.now()
		return e.change(d, func(d *Delivery) {
			if d.Done != d.Certificate || d.At.IsZero() {
				d.At = now
			}
			d.Done, d.Seen, d.Again, d.Sent = d.Certificate, a.Result == handover.Shown, false, nil
			d.Trouble, d.Next = nil, now.Add(day)
		})
	}
	return e.failed(d, why, time.Time{})
}

// lend puts the certificate, those that lead to its root and its key into q. The key
// stays nil when there is none, or when the list was changed at the same moment.
func (e *Engine) lend(fingerprint string, q *handover.Request) error {
	_, generation, err := e.certificates.List()
	if err != nil {
		return ErrUnavailable
	}
	err = e.certificates.WithCertificate(generation, fingerprint, func(r publicinventory.Record, key []byte) error {
		if r.HasPrivateKey && r.KeyStatus == "matched" {
			q.Chain = append([][]byte{r.DER}, certificatepair.Intermediates(r.IssuerDER)...)
			q.Key = slices.Clone(key)
		}
		return nil
	})
	if errors.Is(err, certstore.ErrUnavailable) {
		return ErrUnavailable
	}
	return nil
}

// look asks, once a day, whether what was put on the server is still there. Nothing
// is put back by itself: somebody may have had a reason.
func (e *Engine) look(ctx context.Context) error {
	places, err := e.Places(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	there := map[string]handover.Place{}
	for _, p := range places {
		there[p.Name] = p
	}
	now := e.now()
	return e.write(func(t *vault.Tx) error {
		t.Routine()
		all, listErr := e.listIn(t)
		if listErr != nil {
			return listErr
		}
		for _, d := range all {
			if d.Waits() {
				continue
			}
			p, ok := there[d.Place]
			why := Reason("")
			switch {
			case errors.Is(err, handover.ErrMalformed):
				why = Reason(handover.Misunderstood)
			case errors.Is(err, handover.ErrNoAnswer):
				why = NoAnswer
			case err != nil:
				why = Nobody
			case !ok:
				why = Reason(handover.NoPlace)
			case p.Certificate == "":
				why = Reason(handover.NoFiles)
			case p.Certificate != d.Done:
				why = Changed
			}
			if d.Next = now.Add(day); why == "" {
				d.Trouble, d.Program = nil, p.Program
			} else {
				d.Next = now.Add(afterNobody)
				if d.Trouble == nil || d.Trouble.Reason != why {
					d.Trouble = &Trouble{Reason: why, Certificate: d.Certificate, Since: now}
				}
				d.Trouble.Tries++
			}
			if err := e.put(t, d); err != nil {
				return err
			}
		}
		return nil
	})
}

// write runs fn in one write transaction. What the vault itself refuses, such as on a
// full disk, is ErrUnavailable.
func (e *Engine) write(fn func(*vault.Tx) error) error { return through(e.update, fn) }

func (e *Engine) view(fn func(*vault.Tx) error) error { return through(e.v.View, fn) }

func through(run func(func(*vault.Tx) error) error, fn func(*vault.Tx) error) error {
	var own error
	err := run(func(t *vault.Tx) error {
		own = fn(t)
		return own
	})
	if err != nil && own == nil {
		return ErrUnavailable
	}
	return err
}
