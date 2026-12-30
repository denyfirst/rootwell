package renewal

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/desec"
	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/publicinventory"
	"github.com/denyfirst/rootwell/internal/vault"
)

// Every record is sealed in the vault. What is secret stands apart from what a
// page shows, so that showing it opens no key: the account's key, a DNS key, and
// the key made for a certificate that is not here yet.
const (
	kindRenewal    = "renewal"
	kindNewKey     = "renewal-new-key"     // by the renewal's ID
	kindProof      = "renewal-proof"       // each value written into a DNS, until it is out of it
	kindPlace      = "renewal-place"       // a DNS service, and which records it takes
	kindPlaceKey   = "renewal-place-key"   // the key for it
	kindAccount    = "renewal-account"     // the account at Let's Encrypt
	kindAccountKey = "renewal-account-key" // its key
	kindMade       = "renewal-made"        // when certificates were asked for, by their names
	kindHold       = "renewal-hold"        // there while nothing may go out

	maxPlaces = 10
)

var (
	// ErrUnavailable hides a vault refusal: a damaged record, or a full disk.
	ErrUnavailable = errors.New("the renewals could not be read or kept")
	// errGone says that a person, or a later try, was there first.
	errGone = errors.New("the renewal is not as it was")
)

// Step is where an order stands. Each is written down before it is taken, and can
// be taken again: Rootwell goes on with it after a crash.
type Step string

const (
	// Placing asks Let's Encrypt for the order.
	Placing Step = "placing"
	// Proving writes the proofs into the DNS.
	Proving Step = "proving"
	// Showing waits until the DNS shows them.
	Showing Step = "showing"
	// Checking has Let's Encrypt look for them.
	Checking Step = "checking"
	// Finishing has the certificate made, and takes it.
	Finishing Step = "finishing"
)

// Order is a try that runs.
type Order struct {
	ID   string `json:"id"`
	Step Step   `json:"step"`
	// Trial is an order that proves the names and stops before the certificate.
	Trial bool      `json:"trial,omitempty"`
	Began time.Time `json:"began"`
	// Address is where the order is at Let's Encrypt.
	Address string `json:"address,omitempty"`
	// Written is when the proofs were in the DNS, and Shown when every name server
	// showed them.
	Written time.Time `json:"written,omitzero"`
	Shown   time.Time `json:"shown,omitzero"`
}

// Trouble is what stands between a renewal and its certificate.
type Trouble struct {
	Reason Reason `json:"reason"`
	// Names are the certificate's names it is about, when that is known.
	Names []string `json:"names,omitempty"`
	// Since is the first of the tries that failed in a row, and Tries counts them.
	Since time.Time `json:"since"`
	Tries int       `json:"tries"`
}

// Renewal is a certificate Rootwell renews by itself.
type Renewal struct {
	ID    string    `json:"id"`
	Names []string  `json:"names"`
	Added time.Time `json:"added"`
	// Certificate is the saved one that is renewed, or "" until there is one.
	Certificate string `json:"certificate,omitempty"`

	// Prove asks for a proof of the names now, long before a certificate is due.
	// Proven is when they were proven last.
	Prove  bool      `json:"prove,omitempty"`
	Proven time.Time `json:"proven,omitzero"`

	// From and To are the time in which the certificate is best renewed, At the
	// moment in it that was picked, once, and Ask when to ask for that time again.
	From time.Time `json:"from,omitzero"`
	To   time.Time `json:"to,omitzero"`
	At   time.Time `json:"at,omitzero"`
	Ask  time.Time `json:"ask,omitzero"`
	// Soon is a person's wish not to wait for that moment.
	Soon bool `json:"soon,omitempty"`

	// Last is when the last try ended, and Next when another may begin. While an
	// order is there, Next is when it goes on after a step that failed.
	Last    time.Time `json:"last,omitzero"`
	Next    time.Time `json:"next,omitzero"`
	Trouble *Trouble  `json:"trouble,omitempty"`
	Order   *Order    `json:"order,omitempty"`
}

// newKey is the key made for a certificate that is not here yet.
type newKey struct {
	Order string `json:"order"`
	Key   []byte `json:"key"` // PKCS #8
}

// proof is one value Rootwell wrote into a DNS, or was about to.
type proof struct {
	Order  string    `json:"order"`
	Place  string    `json:"place"`
	Zone   string    `json:"zone"`
	Record string    `json:"record"`
	Value  string    `json:"value"`
	Names  []string  `json:"names"` // the certificate's names it proves
	Tries  int       `json:"tries,omitempty"`
	Next   time.Time `json:"next,omitzero"`
}

// Grant is what a DNS key may write: the proofs at Record, or anywhere in Zone when
// Record is empty.
type Grant struct {
	Zone   string `json:"zone"`
	Record string `json:"record,omitempty"`
}

// DeSEC is the one kind of Place there is so far.
const DeSEC = "desec"

// Place is a DNS service where Rootwell may write proofs.
type Place struct {
	ID    string    `json:"id"`
	Kind  string    `json:"kind"`
	Added time.Time `json:"added"`
	// TokenID names the key at the service, and is no secret.
	TokenID string `json:"token_id"`
	// Grants are what the key could write when it was given.
	Grants []Grant `json:"grants"`
}

type placeKey struct {
	Token string `json:"token"`
}

// Account is the account at Let's Encrypt.
type Account struct {
	// Terms is the address of the agreement a person agreed to, and Agreed when.
	Terms  string    `json:"terms"`
	Agreed time.Time `json:"agreed"`
	// Address names the account, and is "" until Let's Encrypt opened it.
	Address string `json:"address,omitempty"`
}

type accountKey struct {
	Key []byte `json:"key"` // PKCS #8
	// Next is the key that is taking its place: which of the two the account has is
	// not known until Let's Encrypt was asked.
	Next []byte `json:"next,omitempty"`
}

type made struct {
	Names []string    `json:"names"`
	At    []time.Time `json:"at"`
}

type hold struct {
	Since time.Time `json:"since"`
}

// newID returns a name nobody can guess, which also says nothing.
func newID() string {
	var raw [16]byte
	_, _ = rand.Read(raw[:]) // never fails: Go stops the program first
	return hex.EncodeToString(raw[:])
}

func validID(id string) bool {
	return len(id) == 32 && !strings.ContainsFunc(id, func(r rune) bool { return (r < '0' || r > '9') && (r < 'a' || r > 'f') })
}

func (o *Order) valid() bool {
	switch o.Step {
	case Placing:
		return validID(o.ID) && !o.Began.IsZero() && o.Address == ""
	case Proving, Showing, Checking, Finishing:
		return validID(o.ID) && !o.Began.IsZero() && o.Address != "" &&
			(o.Step != Showing || !o.Written.IsZero()) && (o.Step != Finishing || !o.Trial)
	}
	return false
}

func (r *Renewal) valid() bool {
	return validID(r.ID) && dnsname.Certificates(r.Names) && !r.Added.IsZero() &&
		(r.Certificate == "" || publicinventory.ValidFingerprint(r.Certificate)) &&
		(r.Order == nil || r.Order.valid()) &&
		(r.Trouble == nil || r.Trouble.Reason != "" && r.Trouble.Tries > 0 && !r.Trouble.Since.IsZero())
}

func (p *proof) valid() bool {
	_, inside := dnsname.Under(p.Record, p.Zone)
	return validID(p.Order) && validID(p.Place) && dnsname.Record(p.Zone) && dnsname.Record(p.Record) && inside &&
		dnsname.Proof(p.Value) && len(p.Names) > 0 && p.Tries >= 0
}

func (p *Place) valid() bool {
	return validID(p.ID) && p.Kind == DeSEC && desec.ValidID(p.TokenID) && len(p.Grants) > 0 && !p.Added.IsZero()
}

// strict reads one record. A field it does not know is refused: it was not written
// by this Rootwell, and could mean something.
func strict(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return ErrUnavailable
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) { // something more
		return ErrUnavailable
	}
	return nil
}

// get reads one record into v, and says whether there is one.
func get(t *vault.Tx, kind, id string, v any) (bool, error) {
	plain, _, err := t.Get(kind, id)
	defer clear(plain)
	if errors.Is(err, vault.ErrMissing) {
		return false, nil
	}
	if err != nil || strict(plain, v) != nil {
		return false, ErrUnavailable
	}
	return true, nil
}

func put(t *vault.Tx, kind, id string, v any) error {
	plain, err := json.Marshal(v) // #nosec G117 -- sealed by the vault at once, and cleared below.
	defer clear(plain)
	if err != nil || t.Put(kind, id, plain) != nil {
		return ErrUnavailable
	}
	return nil
}

func remove(t *vault.Tx, kind, id string) error {
	if t.Delete(kind, id) != nil {
		return ErrUnavailable
	}
	return nil
}

// every reads each record of a kind that valid takes, under the ID it says.
func every[T any](t *vault.Tx, kind string, valid func(id string, v *T) bool) ([]T, error) {
	ids, err := t.IDs(kind)
	if err != nil {
		return nil, ErrUnavailable
	}
	out := make([]T, 0, len(ids))
	for _, id := range ids {
		var v T
		if ok, err := get(t, kind, id, &v); err != nil || !ok || !valid(id, &v) {
			return nil, ErrUnavailable
		}
		out = append(out, v)
	}
	return out, nil
}

func renewals(t *vault.Tx) ([]Renewal, error) {
	return every(t, kindRenewal, func(id string, r *Renewal) bool { return r.valid() && r.ID == id })
}

// renewal reads one renewal. One that is not there is errGone.
func renewal(t *vault.Tx, id string) (Renewal, error) {
	var r Renewal
	if !validID(id) {
		return r, errGone
	}
	ok, err := get(t, kindRenewal, id, &r)
	switch {
	case err != nil:
		return Renewal{}, err
	case !ok:
		return Renewal{}, errGone
	case !r.valid() || r.ID != id:
		return Renewal{}, ErrUnavailable
	}
	return r, nil
}

func putRenewal(t *vault.Tx, r Renewal) error {
	if !r.valid() {
		return ErrUnavailable
	}
	return put(t, kindRenewal, r.ID, r)
}

// drop takes a renewal away, with the key of an order that runs. Its proofs stay on
// the list of those to take out of the DNS.
func drop(t *vault.Tx, id string) error {
	return errors.Join(remove(t, kindNewKey, id), remove(t, kindRenewal, id))
}

func (e *Engine) proofID(p proof) string { return e.v.Index(kindProof, p.Record+" "+p.Value) }

func (e *Engine) proofs(t *vault.Tx) ([]proof, error) {
	return every(t, kindProof, func(id string, p *proof) bool { return p.valid() && e.proofID(*p) == id })
}

func places(t *vault.Tx) ([]Place, error) {
	all, err := every(t, kindPlace, func(id string, p *Place) bool { return p.valid() && p.ID == id })
	slices.SortStableFunc(all, func(a, b Place) int { return a.Added.Compare(b.Added) })
	return all, err
}

// one is the ID of a kind that has a single record.
func (e *Engine) one(kind string) string { return e.v.Index(kind, kind) }

func (e *Engine) held(t *vault.Tx) (bool, error) {
	var h hold
	return get(t, kindHold, e.one(kindHold), &h)
}

// madeID stands for the names of a certificate, whichever renewal asks for it.
func (e *Engine) madeID(names []string) string { return e.v.Index(kindMade, strings.Join(names, " ")) }

// made reads when certificates for names were asked for in the last week.
func (e *Engine) made(t *vault.Tx, names []string, now time.Time) (made, error) {
	m := made{Names: names}
	if _, err := get(t, kindMade, e.madeID(names), &m); err != nil || !slices.Equal(m.Names, names) {
		return made{}, ErrUnavailable
	}
	// A time to come is one of a clock that was wrong.
	m.At = slices.DeleteFunc(m.At, func(at time.Time) bool { return at.After(now) || now.Sub(at) >= week })
	return m, nil
}
