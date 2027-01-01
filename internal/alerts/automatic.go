package alerts

// What Rootwell does about certificates by itself, as alerts tell it (ADR 0135).
//
// A certificate that renews itself needs no reminder a month before its end: it
// would come before every renewal that goes as it should. A renewal that fails does,
// and so does the certificate that was renewed: the new one lies in Rootwell, and a
// server still shows the old one until somebody installs the new one there.

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Automatic is what Rootwell does about a certificate by itself.
type Automatic struct {
	// Renewal names the renewal, or is "" when the certificate does not renew itself.
	// A certificate that is not here yet is remembered by it.
	Renewal string
	// Stopped says, in one sentence, why no renewal runs. The certificate is then
	// reminded of as any other.
	Stopped string
	// Trouble is why the last tries failed, or nil.
	Trouble *Trouble
	// Newer is the certificate that has this one's place and is not known to be in
	// use, or nil. For the first one with its names it is that certificate itself.
	Newer *Newer
}

// Trouble is why a renewal fails.
type Trouble struct {
	// Reason is the word it is remembered by, and Text what a person reads.
	Reason, Text string
	Since        time.Time
	// NeedsPerson says that it does not pass by itself.
	NeedsPerson bool
}

// Newer is a certificate that has to be installed: one Rootwell got, or one it could not
// put on its own server.
type Newer struct {
	Fingerprint string
	NotAfter    time.Time
	Since       time.Time
	// Shown says that Rootwell shows it itself, to who opens its pages.
	Shown bool
	// Undelivered says why Rootwell could not put it on its own server, or is "".
	Undelivered string
}

const (
	// patience is how long after it came a new certificate is told of. What Rootwell
	// can do with it by itself is done by then.
	patience = time.Hour
	// lasting is how long a trouble that may pass by itself goes on until it is told.
	lasting = day
	// late is the step from which a certificate that should have been renewed is told
	// of, and fails the one from which one whose renewal fails is, as well as one whose
	// newer one is not installed.
	late, fails = 7, 14
	// near is how soon after another message a step would only repeat it.
	near = 3 * day
)

// young reports whether less than d passed since. A time to come was written by a
// clock that was wrong, and holds nothing back.
func young(since, now time.Time, d time.Duration) bool {
	return !since.After(now) && now.Sub(since) < d
}

// installs reports whether a newer certificate is to be installed in the place of c.
func (c Certificate) installs() bool {
	return c.Automatic != nil && c.Automatic.Newer != nil && c.Automatic.Newer.Fingerprint != c.Fingerprint
}

// renews reports whether c renews itself, and is not held back.
func (c Certificate) renews() bool {
	return c.Automatic != nil && c.Automatic.Renewal != "" && c.Automatic.Stopped == ""
}

// key is what a certificate is remembered by.
func (c Certificate) key() string {
	if c.Fingerprint == "" && c.Automatic != nil {
		return c.Automatic.Renewal
	}
	return c.Fingerprint
}

// after is what to remember about c once a person was told all there is to tell now.
// It is last when there is nothing new. fresh says that a new certificate is told of
// for the first time.
func (c Certificate) after(last SentStep, now time.Time) (next SentStep, fresh bool) {
	next = last
	reached := step(c.NotAfter, now)
	switch a := c.Automatic; {
	case a != nil && a.Newer != nil && a.Newer.Fingerprint != last.Newer:
		if young(a.Newer.Since, now, patience) {
			return last, false
		}
		next.Newer, next.Step = a.Newer.Fingerprint, reached
		if soon := step(c.NotAfter, now.Add(near)); soon > 0 {
			next.Step = soon
		}
		return next, true
	case c.installs():
		if reached <= fails {
			next.Step = min(last.Step, reached)
		}
	case c.renews():
		from := late
		if t := a.Trouble; t != nil && (t.NeedsPerson || !young(t.Since, now, lasting)) {
			from = fails
			if !t.Since.Equal(last.Since) {
				next.Since, next.Reasons = t.Since, nil
			}
			if !slices.Contains(next.Reasons, t.Reason) {
				next.Reasons = append(slices.Clone(next.Reasons), t.Reason)
			}
		}
		if reached <= from {
			next.Step = min(last.Step, reached)
		}
	default:
		next.Step = min(last.Step, reached)
	}
	return next, false
}

// subject says in a few words what a is about.
func (a Alert) subject() string {
	c := a.Certificate
	switch name := plain(c.Name); {
	case c.installs() && a.Fresh:
		return "install the new certificate for " + name
	case c.installs():
		return name + " " + what(a) + ", and its new certificate is not installed"
	case a.Fresh:
		return "the certificate for " + name + " is here"
	case c.renews() && c.Fingerprint == "":
		return "no certificate for " + name + " yet"
	case c.renews() && c.Automatic.Trouble != nil && a.Step > fails:
		return name + " could not be renewed"
	case c.renews() && c.Automatic.Trouble != nil:
		return name + " " + what(a) + ", and could not be renewed"
	case c.renews():
		return name + " " + what(a) + ", and is not renewed yet"
	default:
		return name + " " + what(a)
	}
}

// says is what a tells, before where the certificate is used, and what to do, after it.
func (a Alert) says() (first, last string) {
	c := a.Certificate
	name, end := plain(c.Name), dateOf(c.NotAfter)
	ends := name + " " + what(a) + ", on " + end + "."
	if a.Step == 0 {
		ends = name + " expired on " + end + "."
	}
	done := "Once it is installed, say so in Rootwell, on that certificate. Then these reminders end.\n"
	put, undelivered := "Now it has to be installed on the server that uses it.\n", ""
	if c.Automatic != nil && c.Automatic.Newer != nil {
		n := c.Automatic.Newer
		if n.Shown {
			put = "Now it has to be installed on every other server that uses it: Rootwell's own pages show it already.\n"
		}
		if n.Undelivered != "" {
			put = "Rootwell could not install it on its own server yet. " + bounded(n.Undelivered, maxSentence) + "\n"
			undelivered, done = put, "These reminders end once it is there.\n"
		}
	}
	switch {
	case c.installs() && a.Fresh:
		first = "The new certificate for " + name + " is here, good until " + dateOf(c.Automatic.Newer.NotAfter) + ".\n" + put
		if a.Step == 0 {
			return first + "The one before it expired on " + end + ".\n", done
		}
		return first + "Do it before " + end + ", when the one in use ends.\n", done
	case c.installs():
		return ends + "\nIts new certificate, good until " + dateOf(c.Automatic.Newer.NotAfter) + ", is not installed yet, as far as Rootwell knows.\n" + undelivered, done
	case a.Fresh:
		return "The certificate for " + name + " is here, good until " + end + ".\n" + put, done
	case !c.renews():
		if c.Automatic != nil && c.Automatic.Stopped != "" {
			last = bounded(c.Automatic.Stopped, maxSentence) + "\n"
		}
		return ends + "\n", last
	case c.Automatic.Trouble == nil:
		return ends + "\nRootwell renews it by itself, but has not done so yet.\n", ""
	}
	why := " " + bounded(c.Automatic.Trouble.Text, maxSentence) + "\n"
	switch {
	case c.Fingerprint == "":
		return "Rootwell could not get the certificate for " + name + "." + why, ""
	case a.Step == 0:
		return name + " could not be renewed." + why + "It expired on " + end + ".\n", ""
	}
	return name + " could not be renewed." + why + "It " + what(a) + ", on " + end + ".\n", ""
}

// once leaves, of the alerts about certificates that wait for the same newer one, the
// one that ends first.
func once(due []Alert) []Alert {
	named := map[string]bool{}
	return slices.DeleteFunc(slices.Clone(due), func(a Alert) bool {
		if !a.Certificate.installs() {
			return false
		}
		newer := a.Certificate.Automatic.Newer.Fingerprint
		again := named[newer]
		named[newer] = true
		return again
	})
}

// Compose writes one message for everything due, soonest first. link is the address of
// a certificate's sheet, or "".
func Compose(due []Alert, link func(fingerprint string) string) (subject, text string) {
	due = once(due)
	subject = "Rootwell: " + due[0].subject()
	if len(due) > 1 {
		subject = fmt.Sprintf("Rootwell: %d certificates need attention", len(due))
	}
	listed := due[:min(len(due), maxListed)]
	var b strings.Builder
	for i, a := range listed {
		if i > 0 {
			b.WriteString("\n")
		}
		c := a.Certificate
		first, last := a.says()
		b.WriteString(first)
		if len(c.Places) > 0 {
			places := make([]string, 0, maxPlaces)
			for _, place := range c.Places[:min(len(c.Places), maxPlaces)] {
				places = append(places, plain(place))
			}
			if more := len(c.Places) - maxPlaces; more > 0 {
				places[maxPlaces-1] += fmt.Sprintf(" and %d more", more)
			}
			b.WriteString("Used on: " + strings.Join(places, ", ") + "\n")
		}
		if owner := plain(c.Owner); owner != "" {
			b.WriteString("Owner: " + owner + "\n")
		}
		at := c.Fingerprint
		if c.installs() {
			at = c.Automatic.Newer.Fingerprint
		}
		if to := link(at); at != "" && to != "" {
			b.WriteString(to + "\n")
		}
		b.WriteString(last)
	}
	if more := len(due) - len(listed); more > 0 {
		fmt.Fprintf(&b, "\nAnd %d more. Certificates lists them all.\n", more)
	}
	if slices.ContainsFunc(due, func(a Alert) bool { return a.Certificate.Automatic != nil }) {
		b.WriteString("\nRootwell writes when a certificate comes close to its end, and when a renewal needs you.")
	} else {
		b.WriteString("\nRootwell sends this 30, 14 and 7 days before a certificate ends, and on the day it ends.")
	}
	return subject, b.String()
}
