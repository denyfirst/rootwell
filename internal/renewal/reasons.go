package renewal

import (
	"errors"
	"fmt"
	"strings"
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
	// Inside is a DNS server whose name leads to an address Rootwell does not go to.
	Inside Reason = "dns-address"
	// ClockWrong is a DNS key that was refused because this server's clock, or that of
	// the place, is wrong.
	ClockWrong Reason = "clock"
	// ClockBehind is a certificate that is not valid yet by this server's clock.
	ClockBehind Reason = "clock-behind"
	// Unchangeable is a DNS server that takes no changes, or not this one.
	Unchangeable Reason = "dns-refused"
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
	KeyRefused: true, KeyTooWide: true, Inside: true, ClockWrong: true, ClockBehind: true, Unchangeable: true, ListFull: true, NotTaken: true,
}

// NeedsPerson reports whether only a person can mend it: such a reason is told at
// once, and every other after a day.
func (r Reason) NeedsPerson() bool { return needPerson[r] }

// some lists the first of the names a reason is about, or whose they are.
func some(names []string) string {
	const most = 3
	switch n := len(names); {
	case n == 0:
		return "its names"
	case n > most:
		return strings.Join(names[:most], ", ") + fmt.Sprintf(" and %d more", n-most)
	}
	return strings.Join(names, ", ")
}

// texts say what each reason means and what a person can do. %s stands for names.
var texts = map[Reason]string{
	NoAccount:    "Let's Encrypt does not know Rootwell's account any more. Agree to its terms again on Renewals. If nobody of yours closed it, somebody may have a copy of Rootwell's keys.",
	NewTerms:     "Let's Encrypt has new terms, and Rootwell never agrees for you. Read them on Renewals, and agree there.",
	NameRefused:  "Let's Encrypt gives no certificate for %s. Get one from another authority, or one without that name.",
	Forbidden:    "A CAA record in the DNS keeps Let's Encrypt, or the account of this Rootwell, from giving a certificate for %s. The right record is on Renewals, under “Let's Encrypt”.",
	Elsewhere:    "Rootwell may not write the proof for %s. Check the CNAME record made for it, and what the DNS key may write.",
	Circle:       "The CNAME records made for %s lead in a circle, or too far.",
	KeyRefused:   "The DNS key is not accepted any more. Give Rootwell another on Renewals.",
	KeyTooWide:   "The DNS key may change more than the proofs, so Rootwell does not use it. Give it a narrower one on Renewals.",
	Inside:       "The name of the DNS server leads to Rootwell's own machine, or to an address Rootwell does not go to. Give Rootwell its key again on Renewals, with the address the server has in your network.",
	ClockWrong:   "The DNS key was refused because a clock is wrong. Set the clock of Rootwell's server.",
	ClockBehind:  "Let's Encrypt gave a certificate that is not valid yet by the clock of Rootwell's server. So that clock is behind. Set it right.",
	Unchangeable: "The DNS server does not take the proof for %s. Let it take changes with the key, and look whether its record there is an ordinary TXT record.",
	ListFull:     "Rootwell keeps 500 certificates, and has no room for another. Delete some that nobody needs.",
	NotTaken:     "Let's Encrypt refused the request, or sent something else than was asked for. A newer Rootwell may mend that.",
	CADown:       "Let's Encrypt did not answer, or could not do it.",
	CALimit:      "Let's Encrypt gives no more certificates for now.",
	OwnLimit:     "Rootwell got as many certificates with the same names as it asks for within a week, and waits before the next.",
	DNSDown:      "The DNS service did not answer, or asked to wait.",
	Unanswered:   "The DNS did not answer about %s.",
	NotShown:     "The DNS servers did not show the proof for %s within an hour.",
	NotFound:     "Let's Encrypt did not find the proof for %s in the DNS.",
	OrderOver:    "Let's Encrypt ended the order before there was a certificate.",
	Unknown:      "Something went wrong that Rootwell cannot name.",
}

// Text says to a person why a try gave no certificate, which names it is about, and
// what to do.
func (r Reason) Text(names []string) string {
	text, ok := texts[r]
	if !ok {
		text = texts[Unknown]
	}
	text = strings.ReplaceAll(text, "%s", some(names))
	if r.NeedsPerson() {
		return text + " Rootwell goes on once that is mended."
	}
	return text + " Rootwell tries again by itself."
}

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
	{letsencrypt.ErrClock, ClockBehind, false}, // the same order gives it once the clock is right

	{dnsplace.ErrKey, KeyRefused, false},
	{desec.ErrTokenID, KeyRefused, false},
	{dnsplace.ErrClock, ClockWrong, false},
	{dnsplace.ErrAddress, Inside, false},
	{dnsplace.ErrRefused, Unchangeable, false},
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
