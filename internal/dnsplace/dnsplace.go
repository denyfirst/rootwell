// Package dnsplace holds what the places have in common where the proofs of a
// renewal are written (ADR 0135): what a proof and a right are, why a place
// refuses, how requests are sent, and how a key is held to proofs at a place that
// does not say what it may do.
//
// deSEC lets a token read its own limits. Amazon Route 53, Azure DNS and a DNS
// server of one's own do not. There the key is asked for something that changes
// nothing: to take away what is not there. A place answers that with a refusal when
// the key has no right to it, and otherwise not, so a key that could write more than
// proofs is seen before anything is written with it.
package dnsplace

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"

	"github.com/denyfirst/rootwell/internal/dnsname"
)

// Why a place refuses or fails. None holds a key, or a word of an answer.
var (
	// ErrInput is something that is not sent.
	ErrInput = errors.New("dns place: invalid input")
	// ErrKey is a key that was refused: wrong, ended, or not taken from here.
	ErrKey = errors.New("dns place: the key was refused")
	// ErrClock is a key that was refused because this server's clock, or the place's,
	// is wrong.
	ErrClock = errors.New("dns place: the clocks are too far apart")
	// ErrWide is a key that may write more than proofs.
	ErrWide = errors.New("dns place: the key may write more than proofs")
	// ErrElsewhere is a record the key may not write.
	ErrElsewhere = errors.New("dns place: the key may not write this record")
	// ErrNoZone is a zone the place does not have.
	ErrNoZone = errors.New("dns place: the zone is not there")
	// ErrPrivate is a zone the internet does not see, nor does Let's Encrypt.
	ErrPrivate = errors.New("dns place: the zone is not public")
	// ErrRefused is a change the place does not take.
	ErrRefused = errors.New("dns place: the change was refused")
	// ErrBusy is a place that asks to wait longer than it is waited here. Wait says how
	// long.
	ErrBusy = errors.New("dns place: it asks to wait")
	// ErrAddress is a server whose name leads to an address Rootwell does not go to.
	ErrAddress = errors.New("dns place: the server is at an address that is not gone to")
	// ErrAnswer is an answer that cannot be read, or is not expected.
	ErrAnswer = errors.New("dns place: the answer could not be read")
	// ErrDown is a place out of reach, or failing on its side.
	ErrDown = errors.New("dns place: it could not be reached")
)

// Proof is one value to be shown in the TXT records at Record.
type Proof struct {
	Record string
	Value  string // dnsname.Proof takes it
}

// Grant is where a key may write proofs: at Record, or in Zone when Record is empty.
type Grant struct {
	Zone   string `json:"zone"`
	Record string `json:"record,omitempty"`
}

// Holds reports whether the proof at record is one of those g is for.
func (g Grant) Holds(record string) bool {
	_, inside := dnsname.Under(record, g.Zone)
	return inside && (g.Record == "" || g.Record == record)
}

// Set is the proofs of one change that belong to one record.
type Set struct {
	Record string
	Values []string
}

// Service is one zone at a place that does not say what the key may do. Place
// holds it to proofs.
type Service interface {
	// Name returns the zone's name. It is asked at most once.
	Name(ctx context.Context) (string, error)
	// May reports whether the key may change the records of kind, "TXT" or "A", at
	// name, and changes nothing. Only what the place says for sure is an answer; all
	// else is an error.
	May(ctx context.Context, name, kind string) (bool, error)
	// Change adds the values of sets, or takes them out. A value that is there
	// already, or is gone, is no error, and every other one stays.
	Change(ctx context.Context, sets []Set, add bool) error
}

// Place writes proofs, and nothing else, in the zone of a Service. It is opened for
// one piece of work: what it learned of the key is not asked again.
type Place struct {
	service       Service
	named, looked bool
	zone          string
	nameErr, err  error
}

// Hold returns a Place for s.
func Hold(s Service) *Place { return &Place{service: s} }

func (p *Place) name(ctx context.Context) (string, error) {
	if !p.named {
		p.zone, p.nameErr = p.service.Name(ctx)
		if p.nameErr == nil && !dnsname.Record(p.zone) {
			p.nameErr = ErrAnswer
		}
		p.named = true
	}
	return p.zone, p.nameErr
}

// look returns the zone, and refuses a key that may write more than proofs there.
func (p *Place) look(ctx context.Context) (string, error) {
	if !p.looked {
		var zone string
		if zone, p.err = p.name(ctx); p.err == nil {
			p.err = p.narrow(ctx, zone)
		}
		p.looked = true
	}
	return p.zone, p.err
}

// narrow asks for two things no key for proofs may have: a TXT record at a name that
// is none for proofs, which could speak for the mail or the domain, and an address
// there. In a zone that is itself for proofs, nothing else can stand.
func (p *Place) narrow(ctx context.Context, zone string) error {
	if dnsname.IsChallenge(zone) {
		return nil
	}
	name := Nobodys() + "." + zone
	if !dnsname.Record(name) {
		return ErrInput // the zone's own name leaves no room
	}
	for _, kind := range []string{"TXT", "A"} {
		if err := p.mayNot(ctx, name, kind); err != nil {
			return err
		}
	}
	return nil
}

func (p *Place) mayNot(ctx context.Context, name, kind string) error {
	may, err := p.service.May(ctx, name, kind)
	if err == nil && may {
		return ErrWide
	}
	return err
}

// Nobodys is a word that is a name of nobody's and a value of nobody's: to ask to
// take it away changes nothing. It says whose question it is, to whoever finds it in
// the log of the place.
func Nobodys() string {
	var raw [8]byte
	_, _ = rand.Read(raw[:]) // never fails: Go stops the program first
	return "rootwell-check-" + hex.EncodeToString(raw[:])
}

// Grants returns the zone the key was given for. The place does not say at which
// names in it the key may write: Zone finds out for each.
func (p *Place) Grants(ctx context.Context) ([]Grant, error) {
	zone, err := p.look(ctx)
	if err != nil {
		return nil, err
	}
	return []Grant{{Zone: zone}}, nil
}

// Zone returns the zone that holds record, when the key may write proofs there and
// nothing but them. ErrElsewhere says that it is not for this place.
func (p *Place) Zone(ctx context.Context, record string) (string, error) {
	zone, err := p.name(ctx)
	if err != nil {
		return "", err
	}
	if !dnsname.ForProofs(record, zone) {
		return "", ErrElsewhere // the key is not even asked
	}
	if _, err := p.look(ctx); err != nil {
		return "", err
	}
	switch may, err := p.service.May(ctx, record, "TXT"); {
	case err != nil:
		return "", err
	case !may:
		return "", ErrElsewhere
	}
	if !dnsname.IsChallenge(zone) {
		if err := p.mayNot(ctx, record, "A"); err != nil {
			return "", err
		}
	}
	return zone, nil
}

// Add shows proofs in zone.
func (p *Place) Add(ctx context.Context, zone string, proofs []Proof) error {
	if _, err := p.look(ctx); err != nil {
		return err
	}
	return p.change(ctx, zone, proofs, true)
}

// Remove takes proofs out of zone. It does not ask first how much the key may do:
// what Rootwell wrote goes in any case.
func (p *Place) Remove(ctx context.Context, zone string, proofs []Proof) error {
	return p.change(ctx, zone, proofs, false)
}

func (p *Place) change(ctx context.Context, zone string, proofs []Proof, add bool) error {
	own, err := p.name(ctx)
	switch {
	case err != nil:
		return err
	case own != zone:
		return ErrNoZone // the key was changed for one of another zone
	case len(proofs) == 0 || len(proofs) > dnsname.MaxNames:
		return ErrInput
	}
	for _, q := range proofs {
		if !dnsname.ForProofs(q.Record, zone) || !dnsname.Proof(q.Value) {
			return ErrInput
		}
	}
	return p.service.Change(ctx, Sets(proofs), add)
}

// Sets gathers proofs by their record, in the order they came. A name and its
// wildcard are proven at one record, by two values.
func Sets(proofs []Proof) []Set {
	var sets []Set
	at := map[string]int{}
	for _, p := range proofs {
		i, seen := at[p.Record]
		if !seen {
			i = len(sets)
			at[p.Record] = i
			sets = append(sets, Set{Record: p.Record})
		}
		sets[i].Values = append(sets[i].Values, p.Value)
	}
	return sets
}
