// Package alerts tells a person, by e-mail or Telegram, when a saved
// certificate comes close to its end: 30, 14 and 7 days before, and on the
// day it ends. Each step is sent once per certificate. This file decides what
// is due; it sends nothing and reads no clock of its own.
package alerts

import (
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/certinspect"
	"github.com/denyfirst/rootwell/internal/publicinventory"
)

// Steps are the days before the end at which an alert goes out. 0 is the end
// itself: the day a certificate expires, or any day after it was missed.
var Steps = []int{30, 14, 7, 0}

const day = 24 * time.Hour

// Certificate is what an alert says about one saved certificate.
type Certificate struct {
	Fingerprint string
	Name        string
	NotAfter    time.Time
	Places      []string
	Owner       string
	// Automatic is what Rootwell does about it by itself, or nil.
	Automatic *Automatic
}

// About is what an alert says about a saved certificate, unless its end cannot be
// read.
func About(r publicinventory.Record) (Certificate, bool) {
	end, err := time.Parse(time.RFC3339, r.NotAfter)
	if err != nil {
		return Certificate{}, false
	}
	name := ""
	if c, err := certinspect.ParseDER(r.DER); err == nil {
		name = c.Subject.CommonName
		if name == "" && len(c.DNSNames) > 0 {
			name = c.DNSNames[0]
		}
		if name == "" && len(c.IPAddresses) > 0 {
			name = c.IPAddresses[0].String()
		}
	}
	if name == "" {
		name = "A certificate"
	}
	return Certificate{Fingerprint: r.Fingerprint, Name: name, NotAfter: end, Places: append([]string{}, r.Locations...), Owner: r.Owner}, true
}

// Alert is one message due now.
type Alert struct {
	Certificate Certificate
	// Step is the step reached: 30, 14, 7 or 0, or never.
	Step int
	// DaysLeft counts whole days to the end, rounded up; 0 or less is ended.
	DaysLeft int
	// Fresh says that it is the first about a new certificate Rootwell got.
	Fresh bool
	// Told is what to remember once it went out.
	Told SentStep
}

// Sent remembers, per certificate fingerprint, the last step an alert went
// out for, and the end date it was about. A certificate whose end moved, such
// as one that was renewed in place, starts again.
type Sent map[string]SentStep

// SentStep is one certificate's last alert.
type SentStep struct {
	Step     int       `json:"step"`
	NotAfter time.Time `json:"not_after"`
	// Newer is the certificate it said to install, by its fingerprint.
	Newer string `json:"newer,omitempty"`
	// Reasons are those it told for a renewal that fails, since Since.
	Since   time.Time `json:"since,omitzero"`
	Reasons []string  `json:"reasons,omitempty"`
}

// same reports whether nothing was told between s and other.
func (s SentStep) same(other SentStep) bool {
	return s.Step == other.Step && s.Newer == other.Newer && s.Since.Equal(other.Since) && slices.Equal(s.Reasons, other.Reasons)
}

// never stands for a step that was not reached, or not told.
const never = 1000

// daysLeft rounds up: 13 days and an hour left is 14.
func daysLeft(notAfter, now time.Time) int {
	left := notAfter.Sub(now)
	if left <= 0 {
		return 0
	}
	return int((left + day - 1) / day)
}

// step is the smallest step a certificate has reached, or never when it has
// more than 30 days left, or is not here yet.
func step(notAfter, now time.Time) int {
	if notAfter.IsZero() {
		return never
	}
	left := daysLeft(notAfter, now)
	if !now.Before(notAfter) {
		return 0
	}
	reached := never
	for _, s := range Steps {
		if s > 0 && left <= s {
			reached = s
		}
	}
	return reached
}

// Due lists the alerts to send now, soonest end first: one per certificate
// that reached a step it has not been told about, or whose renewal has news.
// Only the nearest step is sent: a certificate added with 5 days left gets the
// 7-day alert, not three.
func Due(certificates []Certificate, sent Sent, now time.Time) []Alert {
	var due []Alert
	for _, c := range certificates {
		last, ok := sent[c.key()]
		if !ok || !last.NotAfter.Equal(c.NotAfter) {
			last = SentStep{Step: never, NotAfter: c.NotAfter}
		}
		told, fresh := c.after(last, now)
		if told.same(last) {
			continue
		}
		due = append(due, Alert{Certificate: c, Step: step(c.NotAfter, now), DaysLeft: daysLeft(c.NotAfter, now), Fresh: fresh, Told: told})
	}
	slices.SortFunc(due, func(a, b Alert) int {
		if c := a.Certificate.NotAfter.Compare(b.Certificate.NotAfter); c != 0 {
			return c
		}
		return strings.Compare(a.Certificate.key(), b.Certificate.key())
	})
	return due
}

// Remember records that alerts went out, and forgets certificates that are
// no longer listed, so the record never grows past the list.
func Remember(sent Sent, delivered []Alert, listed []Certificate) Sent {
	out := Sent{}
	keep := map[string]bool{}
	for _, c := range listed {
		keep[c.key()] = true
	}
	for fingerprint, last := range sent {
		if keep[fingerprint] {
			out[fingerprint] = last
		}
	}
	for _, a := range delivered {
		out[a.Certificate.key()] = a.Told
	}
	return out
}
