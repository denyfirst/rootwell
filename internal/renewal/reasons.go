package renewal

import (
	"errors"
	"time"

	"github.com/denyfirst/rootwell/internal/certificatepair"
	"github.com/denyfirst/rootwell/internal/certstore"
	"github.com/denyfirst/rootwell/internal/desec"
	"github.com/denyfirst/rootwell/internal/dnslook"
	"github.com/denyfirst/rootwell/internal/dnsplace"
	"github.com/denyfirst/rootwell/internal/letsencrypt"
	"github.com/denyfirst/rootwell/internal/publicinventory"
)

// Reason is why a try gave no certificate. What a person reads is written from it,
// and never from what Let's Encrypt or a DNS service sent.
type Reason string

const (
	// Only a person can mend these.

	// NoAccount is an account that was never opened, or was closed.
	NoAccount Reason = "account"
	// NewTerms is an agreement that changed. Rootwell never agrees to one.
	NewTerms Reason = "terms"
	// NameRefused is a name Let's Encrypt gives no certificate for.
	NameRefused Reason = "name"
	// Forbidden is a CAA record that leaves Let's Encrypt, or this account, out.
	Forbidden Reason = "caa"
	// Elsewhere is a name whose record leads nowhere Rootwell may write.
	Elsewhere Reason = "elsewhere"
	// Circle is a name whose CNAMEs lead nowhere.
	Circle Reason = "circle"
	// KeyRefused is a DNS key that is not taken any more.
	KeyRefused Reason = "dns-key"
	// KeyTooWide is a DNS key that may write more than proofs.
	KeyTooWide Reason = "dns-key-wide"
	// ClockWrong is a DNS key that was refused because this server's clock, or that of
	// the place, is wrong.
	ClockWrong Reason = "clock"
	// ListFull is a list of certificates with no place for one more.
	ListFull Reason = "full"
	// NotTaken is a request Let's Encrypt refused, or a certificate Rootwell did: not
	// the one asked for, or with a root it does not know. A newer Rootwell may mend it.
	NotTaken Reason = "refused"

	// These pass by themselves.

	// CADown is Let's Encrypt out of reach or not done.
	CADown Reason = "ca-down"
	// CALimit is a limit of Let's Encrypt's.
	CALimit Reason = "ca-limit"
	// OwnLimit is Rootwell's own limit on certificates for the same names.
	OwnLimit Reason = "own-limit"
	// DNSDown is the DNS service out of reach, or asking to wait.
	DNSDown Reason = "dns-down"
	// Unanswered is a question the DNS did not answer.
	Unanswered Reason = "dns-silent"
	// NotShown is a proof the name servers do not show an hour after it was written.
	NotShown Reason = "not-shown"
	// NotFound is a proof Let's Encrypt did not find.
	NotFound Reason = "not-found"
	// OrderOver is an order that ended before its certificate.
	OrderOver Reason = "over"
	// Unknown is an answer Rootwell cannot use, or a fault of its own.
	Unknown Reason = "unknown"
)

// needPerson are the reasons that do not pass.
var needPerson = map[Reason]bool{
	NoAccount: true, NewTerms: true, NameRefused: true, Forbidden: true, Elsewhere: true, Circle: true,
	KeyRefused: true, KeyTooWide: true, ClockWrong: true, ListFull: true, NotTaken: true,
}

// NeedsPerson reports whether only a person can mend it: such a reason is told at
// once, and every other after a day.
func (r Reason) NeedsPerson() bool { return needPerson[r] }

// refusal is a failed try: its reason, the certificate's names it is about, how
// long there was asked to wait, and whether the order is over with it.
type refusal struct {
	reason Reason
	names  []string
	wait   time.Duration
	over   bool
}

func (r *refusal) Error() string { return "renewal: " + string(r.reason) }

// known are the failures of the parts below, and what each means here. An order
// whose certificate may be made already is kept unless over says that it gives none.
var known = []struct {
	err    error
	reason Reason
	over   bool
}{
	{letsencrypt.ErrDown, CADown, false},
	{letsencrypt.ErrLimit, CALimit, false},
	{letsencrypt.ErrAccount, NoAccount, false},
	{letsencrypt.ErrTerms, NewTerms, false},
	{letsencrypt.ErrAnswer, Unknown, false},
	{letsencrypt.ErrName, NameRefused, true},
	{letsencrypt.ErrCAA, Forbidden, true},
	{letsencrypt.ErrProof, NotFound, true},
	{letsencrypt.ErrOrder, OrderOver, true},
	{letsencrypt.ErrRequest, NotTaken, true},
	{letsencrypt.ErrCertificate, NotTaken, true},

	{dnsplace.ErrKey, KeyRefused, false},
	{desec.ErrTokenID, KeyRefused, false},
	{dnsplace.ErrClock, ClockWrong, false},
	{dnsplace.ErrWide, KeyTooWide, false},
	{desec.ErrManages, KeyTooWide, false},
	{desec.ErrOpen, KeyTooWide, false},
	{desec.ErrUsed, KeyTooWide, false},
	{dnsplace.ErrElsewhere, Elsewhere, false},
	{dnsplace.ErrNoZone, Elsewhere, false},
	{dnsplace.ErrPrivate, Elsewhere, false},
	{dnsplace.ErrBusy, DNSDown, false},
	{dnsplace.ErrDown, DNSDown, false},

	{dnslook.ErrNoResolver, Unanswered, false},
	{dnslook.ErrNoAnswer, Unanswered, false},
	{dnslook.ErrLinks, Circle, false},

	{certstore.ErrFull, ListFull, false},
	{certificatepair.ErrInvalid, NotTaken, true},
	{publicinventory.ErrDuplicate, NotTaken, true},
}

// explain names what err means. What it does not know is Unknown.
func explain(err error) *refusal {
	var own *refusal
	if errors.As(err, &own) {
		return own
	}
	r := &refusal{reason: Unknown}
	for _, k := range known {
		if errors.Is(err, k.err) {
			r.reason, r.over = k.reason, k.over
			break
		}
	}
	var f *letsencrypt.Failure
	if errors.As(err, &f) {
		r.wait, r.names = f.Wait, f.Names
	}
	r.wait = max(r.wait, dnsplace.Wait(err))
	return r
}
