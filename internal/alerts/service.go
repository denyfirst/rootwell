package alerts

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"
)

// ErrNoChannel says no channel is set up, or not the one asked for.
var ErrNoChannel = errors.New("no alert channel is set up")

// ErrNotRecorded says a message went out, but the vault could not keep that it
// did: its disk is full, or what it kept about past alerts is damaged. The
// message is not sent again for that (ADR 0114).
var ErrNotRecorded = errors.New("the alert was sent, but could not be recorded")

// Service decides what is due and sends it on every channel set up. One send
// runs at a time.
type Service struct {
	store *Store
	// certificates lists the certificates alerts are about: the saved ones
	// that are not replaced.
	certificates func() ([]Certificate, error)
	// roots verifies a mail server: the public roots for "", or only the
	// authority saved in Certificates with that fingerprint (ADR 0102).
	roots func(root string) (*x509.CertPool, error)
	// link is the address of a certificate's sheet, or "".
	link     func(fingerprint string) string
	now      func() time.Time
	email    emailSender
	telegram telegramSender
	mu       sync.Mutex
	// unsaved is what Run delivered but could not record, so a vault that
	// takes no writes does not repeat an alert every hour. It is nil once the
	// vault has it.
	unsaved Sent
}

// NewService sends through the real networks.
func NewService(store *Store, certificates func() ([]Certificate, error), roots func(string) (*x509.CertPool, error), link func(string) string) *Service {
	return &Service{store: store, certificates: certificates, roots: roots, link: link, now: time.Now,
		email: newEmailSender(), telegram: newTelegramSender()}
}

// Run sends what is due now. It records a step as sent when at least one
// channel delivered it, so a channel that is down does not repeat the other
// one's messages; when none delivered, the next run tries again. A step that
// was delivered but could not be recorded is remembered here, and recorded by
// a later run; until one does, every run says so with ErrNotRecorded.
func (s *Service) Run(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	email, telegram, err := s.store.channels()
	if err != nil {
		return err
	}
	if email == nil && telegram == nil {
		return nil
	}
	defer forget(email, telegram)
	_, state, err := s.store.Settings()
	if err != nil {
		return err
	}
	listed, err := s.certificates()
	if err != nil {
		return err
	}
	now := s.now()
	sent := state.Sent
	if s.unsaved != nil {
		sent = s.unsaved
	}
	due := Due(listed, sent, now)
	var entry *Entry
	if len(due) > 0 {
		subject, text := s.compose(due)
		tried := s.deliver(ctx, email, telegram, subject, text, now)
		entry = &tried
		if !tried.delivered() {
			due = nil
		}
	}
	sent = Remember(sent, due, listed)
	if err := s.store.record(sent, entry); err != nil {
		if len(due) == 0 && s.unsaved == nil {
			return err
		}
		s.unsaved = sent
		return ErrNotRecorded
	}
	s.unsaved = nil
	return nil
}

// Notify sends one message about something other than a certificate's end,
// such as a watched website, on every channel set up, and logs it. told says
// nobody is left to tell: a channel delivered it, or none is set up. When it
// is false, the caller says it again later (ADR 0100). An error never takes
// back what was told: a message that went out but could not be logged is told,
// with ErrNotRecorded.
func (s *Service) Notify(ctx context.Context, subject, text string) (told bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	email, telegram, err := s.store.channels()
	if err != nil {
		return false, err
	}
	if email == nil && telegram == nil {
		return true, nil
	}
	defer forget(email, telegram)
	entry := s.deliver(ctx, email, telegram, plain(subject), text, s.now())
	told = entry.delivered()
	err = s.store.record(nil, &entry)
	if err != nil && told {
		err = ErrNotRecorded
	}
	return told, err
}

// Test sends a short message on one channel now, and says how it went.
func (s *Service) Test(ctx context.Context, channel string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	email, telegram, err := s.store.channels()
	if err != nil {
		return err
	}
	defer forget(email, telegram)
	switch channel {
	case "email":
		telegram = nil
	case "telegram":
		email = nil
	default:
		return ErrNoChannel
	}
	if email == nil && telegram == nil {
		return ErrNoChannel
	}
	now := s.now()
	subject := "Rootwell: a test alert"
	text := "This is a test from Rootwell. Alerts about certificates come here, 30, 14 and 7 days before one ends, and on the day it ends."
	entry := s.deliver(ctx, email, telegram, subject, text, now)
	entry.Test = true
	recorded := s.store.record(nil, &entry)
	if result := entry.Results[channel]; result != "" {
		return errors.New(result)
	}
	if recorded != nil {
		return errors.New(Explain(ErrNotRecorded))
	}
	return nil
}

func (s *Service) deliver(ctx context.Context, email *Email, telegram *Telegram, subject, text string, now time.Time) Entry {
	entry := Entry{At: now.UTC(), Subject: subject, Results: map[string]string{}}
	if email != nil {
		entry.Results["email"] = ""
		roots, err := s.roots(email.Root)
		if err == nil {
			err = s.email.send(ctx, *email, roots, subject, text, now)
		}
		if err != nil {
			entry.Results["email"] = Explain(err)
		}
	}
	if telegram != nil {
		entry.Results["telegram"] = ""
		if err := s.telegram.send(ctx, *telegram, subject+"\n\n"+text); err != nil {
			entry.Results["telegram"] = Explain(err)
		}
	}
	return entry
}

// forget drops the secrets opened for one send.
func forget(email *Email, telegram *Telegram) {
	if email != nil {
		email.Password = ""
	}
	if telegram != nil {
		telegram.Token = ""
	}
}

func dateOf(t time.Time) string { return t.UTC().Format("2 Jan 2006") }

// what says, in a few words, where a certificate stands.
func what(a Alert) string {
	switch {
	case a.Step == 0:
		return "has expired"
	case a.DaysLeft == 1:
		return "ends tomorrow"
	}
	return fmt.Sprintf("ends in %d days", a.DaysLeft)
}

// plain makes text from a certificate safe for one line of a message: no
// control, format, line or paragraph separator characters, no "=?", and at
// most 200 characters. "=?" starts an encoded word (RFC 2047): a mail reader
// shows what such a word decodes to, not what the certificate says.
// subjectLine encodes it, but a mail filter that decodes a subject and writes
// it again, as one that adds "[External]" does, could leave it bare.
func plain(text string) string {
	out := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, text)
	out = strings.ReplaceAll(out, "=?", "= ?")
	if runes := []rune(out); len(runes) > 200 {
		out = string(runes[:200]) + "…"
	}
	return strings.TrimSpace(out)
}

// One message names at most maxListed certificates and maxPlaces places for
// each, and counts the rest, so it stays a size every channel takes
// (ADR 0101).
const (
	maxListed = 10
	maxPlaces = 3
)

// compose writes one message for everything due, soonest first.
func (s *Service) compose(due []Alert) (string, string) {
	subject := "Rootwell: " + plain(due[0].Certificate.Name) + " " + what(due[0])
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
		c.Name, c.Owner = plain(c.Name), plain(c.Owner)
		places := make([]string, 0, maxPlaces)
		for _, place := range c.Places[:min(len(c.Places), maxPlaces)] {
			places = append(places, plain(place))
		}
		if more := len(c.Places) - maxPlaces; more > 0 {
			places[maxPlaces-1] += fmt.Sprintf(" and %d more", more)
		}
		c.Places = places
		if a.Step == 0 {
			b.WriteString(c.Name + " expired on " + dateOf(c.NotAfter) + ".\n")
		} else {
			b.WriteString(c.Name + " " + what(a) + ", on " + dateOf(c.NotAfter) + ".\n")
		}
		if len(c.Places) > 0 {
			b.WriteString("Used on: " + strings.Join(c.Places, ", ") + "\n")
		}
		if c.Owner != "" {
			b.WriteString("Owner: " + c.Owner + "\n")
		}
		if link := s.link(c.Fingerprint); link != "" {
			b.WriteString(link + "\n")
		}
	}
	if more := len(due) - len(listed); more > 0 {
		fmt.Fprintf(&b, "\nAnd %d more. Certificates lists them all.\n", more)
	}
	b.WriteString("\nRootwell sends this 30, 14 and 7 days before a certificate ends, and on the day it ends.")
	return subject, b.String()
}
