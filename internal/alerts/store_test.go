package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/vault"
)

func newTestStore(t *testing.T) (*Store, *vault.Store) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the vault opens only in a private Linux directory")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key, err := vault.NewInstanceKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.Create(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	return NewStore(v), v
}

func TestTheSecretsAreKeptApartAndNeverShown(t *testing.T) {
	s, v := newTestStore(t)
	mail := settings("starttls", 587)
	if err := s.SetEmail(mail, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTelegram(Telegram{Token: testToken, ChatID: "42"}, false); err != nil {
		t.Fatal(err)
	}
	shown, _, err := s.Settings()
	if err != nil {
		t.Fatal(err)
	}
	listed, _ := json.Marshal(shown)
	if strings.Contains(string(listed), mail.Password) || strings.Contains(string(listed), "AAH-") || !shown.Email.HasPassword || shown.Telegram.ChatID != "42" {
		t.Fatalf("the settings show %s", listed)
	}
	if err := v.View(func(t *vault.Tx) error {
		plain, _, err := t.Get(kindSettings, s.id(kindSettings))
		if err != nil || strings.Contains(string(plain), mail.Password) || strings.Contains(string(plain), "AAH-") {
			return errors.New("the settings record holds a secret")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// The page sends no password back: keeping it keeps the one stored.
	changed := mail
	changed.Password, changed.To = "", []string{"night@rootwell.test"}
	if err := s.SetEmail(changed, true); err != nil {
		t.Fatal(err)
	}
	email, telegram, err := s.channels()
	if err != nil || email.Password != mail.Password || email.To[0] != "night@rootwell.test" || telegram.Token != testToken {
		t.Fatalf("channels: %+v %+v %v", email, telegram, err)
	}
	// Keeping a password that was never stored, or sending one while keeping,
	// is refused and changes nothing.
	changed.Password = "another"
	if err := s.SetEmail(changed, true); !errors.Is(err, ErrEmailSettings) {
		t.Fatalf("keep and send a password: %v", err)
	}
	if err := s.SetTelegram(Telegram{ChatID: "not a chat"}, true); err == nil {
		t.Fatal("a bad chat was kept")
	}
	if err := s.Remove("telegram"); err != nil {
		t.Fatal(err)
	}
	if _, telegram, _ := s.channels(); telegram != nil {
		t.Fatal("a removed channel still sends")
	}
	if err := v.View(func(t *vault.Tx) error {
		plain, _, err := t.Get(kindSecrets, s.id(kindSecrets))
		if err != nil || strings.Contains(string(plain), "AAH-") || !strings.Contains(string(plain), mail.Password) {
			return errors.New("turning Telegram off did not forget only its token")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTelegram(Telegram{ChatID: "42"}, true); err == nil {
		t.Fatal("a removed token was kept")
	}
}

// A kept password goes only to the server and user it was given for: a new
// host, port, security or user name needs it typed again, and a refusal
// changes nothing (ADR 0101).
func TestAKeptPasswordStaysWithItsServer(t *testing.T) {
	s, _ := newTestStore(t)
	mail := settings("starttls", 587)
	if err := s.SetEmail(mail, false); err != nil {
		t.Fatal(err)
	}
	kept := mail
	kept.Password = ""
	for name, change := range map[string]func(*Email){
		"host":      func(e *Email) { e.Host = "mail.evil.test" },
		"port":      func(e *Email) { e.Port = 2525 },
		"security":  func(e *Email) { e.Security, e.Port = "tls", 587 },
		"user":      func(e *Email) { e.Username = "someone-else" },
		"authority": func(e *Email) { e.Root = testRoot },
	} {
		moved := kept
		moved.To = []string{"moved@rootwell.test"}
		change(&moved)
		if err := s.SetEmail(moved, true); !errors.Is(err, ErrEmailPasswordAgain) {
			t.Fatalf("another %s kept the password: %v", name, err)
		}
		if !strings.Contains(Explain(ErrEmailPasswordAgain), "enter the password again") {
			t.Fatal("the page does not say what to do")
		}
		email, _, err := s.channels()
		if err != nil || email.Host != mail.Host || email.Port != mail.Port || email.Username != mail.Username || email.Root != mail.Root || email.Password != mail.Password || email.To[0] != mail.To[0] {
			t.Fatalf("a refused change after another %s changed the settings: %+v %v", name, email, err)
		}
		// Typed again, the same change is saved.
		moved.Password = "the new server's password"
		if err := s.SetEmail(moved, false); err != nil {
			t.Fatalf("another %s with its password: %v", name, err)
		}
		if err := s.SetEmail(mail, false); err != nil {
			t.Fatal(err)
		}
	}
	// The same server and user keep it, whatever else changes.
	kept.From, kept.To = "night@rootwell.test", []string{"night@rootwell.test"}
	if err := s.SetEmail(kept, true); err != nil {
		t.Fatal(err)
	}
	if email, _, _ := s.channels(); email.Password != mail.Password || email.From != "night@rootwell.test" {
		t.Fatalf("the password was not kept for the same server: %+v", email)
	}
	// The chosen authority is kept, shown, and given to each send; the same
	// authority keeps the password too.
	chosen := mail
	chosen.Root = testRoot
	if err := s.SetEmail(chosen, false); err != nil {
		t.Fatal(err)
	}
	chosen.Password, chosen.From = "", "day@rootwell.test"
	if err := s.SetEmail(chosen, true); err != nil {
		t.Fatalf("the same authority did not keep the password: %v", err)
	}
	settings, _, _ := s.Settings()
	email, _, _ := s.channels()
	if settings.Email.Root != testRoot || email.Root != testRoot || email.Password != mail.Password {
		t.Fatalf("the authority was not kept: %+v %+v", settings.Email, email)
	}
	// Back to the public roots is another trust, so the password again.
	chosen.Root = ""
	if err := s.SetEmail(chosen, true); !errors.Is(err, ErrEmailPasswordAgain) {
		t.Fatalf("the public roots kept a password given with an authority: %v", err)
	}
}

func TestAlertRecordsAreReadStrictly(t *testing.T) {
	s, v := newTestStore(t)
	if err := s.SetTelegram(Telegram{Token: testToken, ChatID: "42"}, false); err != nil {
		t.Fatal(err)
	}
	if err := v.Update(func(t *vault.Tx) error {
		return t.Put(kindSettings, s.id(kindSettings), []byte(`{"telegram":{"chat_id":"42","url":"https://elsewhere.invalid"}}`))
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Settings(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a record with an unknown field was read: %v", err)
	}
}

// telegramStandIn counts the messages Telegram would get, and can be down.
type telegramStandIn struct {
	mu       sync.Mutex
	messages []string
	down     bool
}

func (f *telegramStandIn) start(t *testing.T) telegramSender {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.down {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":502}`))
			return
		}
		var body map[string]any
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		f.messages = append(f.messages, body["text"].(string))
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(server.Close)
	return testTelegram(server)
}

func TestAlertsGoOutOnceAndRetryWhenNothingArrived(t *testing.T) {
	s, _ := newTestStore(t)
	if err := s.SetTelegram(Telegram{Token: testToken, ChatID: "42"}, false); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	listed := []Certificate{
		{Fingerprint: "AA", Name: "shop.test", NotAfter: now.Add(13 * day), Places: []string{"web-1"}, Owner: "Web team"},
		{Fingerprint: "BB", Name: "mail.test\r\nBcc: x@evil.invalid", NotAfter: now.Add(-2 * day)},
		{Fingerprint: "CC", Name: "far.test", NotAfter: now.Add(200 * day)},
	}
	f := &telegramStandIn{down: true}
	service := &Service{store: s, certificates: func() ([]Certificate, error) { return listed, nil }, roots: noRoots,
		link: func(fp string) string { return "https://rootwell.lab.test:4180/certificates#" + strings.ToLower(fp) }, now: func() time.Time { return now },
		telegram: f.start(t)}
	// Telegram is down: nothing is recorded as sent, and the log says why.
	if err := service.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, state, _ := s.Settings()
	if len(state.Sent) != 0 || len(state.Log) != 1 || state.Log[0].Results["telegram"] != Explain(ErrTelegramRefused) {
		t.Fatalf("a failed send: %+v", state)
	}
	f.down = false
	if err := service.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.messages) != 1 {
		t.Fatalf("%d messages", len(f.messages))
	}
	text := f.messages[0]
	for _, want := range []string{"Rootwell: 2 certificates need attention", "mail.test  Bcc: x@evil.invalid expired on 25 Nov 2026.",
		"shop.test ends in 13 days, on 10 Dec 2026.\nUsed on: web-1\nOwner: Web team\nhttps://rootwell.lab.test:4180/certificates#aa"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the message lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "far.test") || strings.Contains(text, "\r") {
		t.Fatalf("the message:\n%s", text)
	}
	// Once sent, a step is not sent again; the next step is.
	if err := service.Run(context.Background()); err != nil || len(f.messages) != 1 {
		t.Fatalf("sent again: %d %v", len(f.messages), err)
	}
	now = now.Add(7 * day)
	if err := service.Run(context.Background()); err != nil || len(f.messages) != 2 || !strings.HasPrefix(f.messages[1], "Rootwell: shop.test ends in 6 days") {
		t.Fatalf("the 7-day step: %v %q", err, f.messages)
	}
	_, state, _ = s.Settings()
	if len(state.Log) != 3 || state.Log[0].Results["telegram"] != "" {
		t.Fatalf("the log: %+v", state.Log)
	}
	// A test message goes out on the channel asked for, and is logged as one.
	if err := service.Test(context.Background(), "telegram"); err != nil || len(f.messages) != 3 {
		t.Fatalf("test: %v", err)
	}
	if err := service.Test(context.Background(), "email"); !errors.Is(err, ErrNoChannel) {
		t.Fatalf("a test on a channel not set up: %v", err)
	}
	f.down = true
	if err := service.Test(context.Background(), "telegram"); err == nil || err.Error() != Explain(ErrTelegramRefused) {
		t.Fatalf("a failed test: %v", err)
	}
}

// Notify says when channels are set up and none delivered, so a watched
// change is said again; a message delivered, or no channel set up, is not
// (ADR 0100).
func TestNotifySaysWhenNothingArrived(t *testing.T) {
	s, _ := newTestStore(t)
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	service := &Service{store: s, roots: noRoots, now: func() time.Time { return now }}
	if told, err := service.Notify(context.Background(), "Rootwell: shop.example has a problem", "The chain is incomplete."); !told || err != nil {
		t.Fatalf("no channel set up: told %v, %v", told, err)
	}
	if err := s.SetTelegram(Telegram{Token: testToken, ChatID: "42"}, false); err != nil {
		t.Fatal(err)
	}
	f := &telegramStandIn{down: true}
	service.telegram = f.start(t)
	if told, err := service.Notify(context.Background(), "Rootwell: shop.example has a problem", "The chain is incomplete."); told || err != nil {
		t.Fatalf("nothing arrived: told %v, %v", told, err)
	}
	_, state, _ := s.Settings()
	if len(state.Log) != 1 || state.Log[0].Results["telegram"] != Explain(ErrTelegramRefused) {
		t.Fatalf("the log: %+v", state.Log)
	}
	f.down = false
	if told, err := service.Notify(context.Background(), "Rootwell: shop.example has a problem", "The chain is incomplete."); !told || err != nil || len(f.messages) != 1 {
		t.Fatalf("delivered: told %v, %v, %d messages", told, err, len(f.messages))
	}
}

// With two channels, an alert is told once one of them delivered it, so a
// mail server that is down does not repeat what Telegram brought; the log says
// which one failed.
func TestOneChannelThatDeliversIsEnough(t *testing.T) {
	s, _ := newTestStore(t)
	if err := s.SetTelegram(Telegram{Token: testToken, ChatID: "42"}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetEmail(settings("tls", 465), false); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	f := &telegramStandIn{}
	service := &Service{store: s, roots: noRoots, link: func(string) string { return "" }, now: func() time.Time { return now }, telegram: f.start(t),
		certificates: func() ([]Certificate, error) {
			return []Certificate{{Fingerprint: "AA", Name: "shop.test", NotAfter: now.Add(13 * day)}}, nil
		},
		email: emailSender{
			lookup: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("10.0.0.25")}, nil
			},
			dial: func(context.Context, string) (net.Conn, error) { return nil, errors.New("nothing answers") },
		}}
	for range 2 {
		if err := service.Run(context.Background()); err != nil || len(f.messages) != 1 {
			t.Fatalf("a certificate: %v, %d messages", err, len(f.messages))
		}
	}
	if told, err := service.Notify(context.Background(), "Rootwell: shop.example has a problem", "x"); !told || err != nil || len(f.messages) != 2 {
		t.Fatalf("a watched change: told %v, %v, %d messages", told, err, len(f.messages))
	}
	_, state, err := s.Settings()
	if err != nil || len(state.Log) != 2 || state.Log[0].Results["telegram"] != "" || state.Log[0].Results["email"] != Explain(ErrEmailUnreachable) || state.Sent["AA"].Step != 14 {
		t.Fatalf("the log: %+v %v", state, err)
	}
}

// spoil makes the record of past alerts unreadable, so nothing can be added
// to it, and gives back what puts it right again.
func spoil(t *testing.T, s *Store, v *vault.Store) func() {
	t.Helper()
	var before []byte
	if err := v.Update(func(tx *vault.Tx) error {
		kept, _, err := tx.Get(kindState, s.id(kindState))
		if errors.Is(err, vault.ErrMissing) {
			kept, err = []byte("{}"), nil
		}
		before = slices.Clone(kept)
		if err != nil {
			return err
		}
		return tx.Put(kindState, s.id(kindState), []byte("damaged"))
	}); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := v.Update(func(tx *vault.Tx) error { return tx.Put(kindState, s.id(kindState), before) }); err != nil {
			t.Fatal(err)
		}
	}
}

// An alert that arrived is told, even when the vault cannot keep that it was:
// a certificate's step is not sent again the next hour, and is recorded as
// soon as the vault takes it; a watched change is not said again; a test says
// so. What did not arrive is still tried again (ADR 0114).
func TestAnAlertThatArrivedIsNotRepeatedWhenItCannotBeRecorded(t *testing.T) {
	s, v := newTestStore(t)
	if err := s.SetTelegram(Telegram{Token: testToken, ChatID: "42"}, false); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	listed := []Certificate{{Fingerprint: "AA", Name: "shop.test", NotAfter: now.Add(13 * day)}}
	// The vault stops taking the record while the message is on its way.
	var during func()
	var sent []string
	status := http.StatusOK
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if during != nil {
			during()
		}
		raw, _ := io.ReadAll(r.Body)
		w.WriteHeader(status)
		if status != http.StatusOK {
			_, _ = w.Write([]byte(`{"ok":false,"error_code":502}`))
			return
		}
		sent = append(sent, string(raw))
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	service := &Service{store: s, certificates: func() ([]Certificate, error) { return listed, nil }, roots: noRoots,
		link: func(string) string { return "" }, now: func() time.Time { return now }, telegram: testTelegram(server)}
	var restore func()
	during = func() { restore = spoil(t, s, v) }
	// Not delivered and not recorded: nothing is held back.
	status = http.StatusBadGateway
	if err := service.Run(context.Background()); err == nil || errors.Is(err, ErrNotRecorded) || len(sent) != 0 {
		t.Fatalf("neither sent nor recorded: %v, %d messages", err, len(sent))
	}
	restore()
	status = http.StatusOK
	if err := service.Run(context.Background()); !errors.Is(err, ErrNotRecorded) || len(sent) != 1 {
		t.Fatalf("sent but not recorded: %v, %d messages", err, len(sent))
	}
	restore()
	during = nil
	if _, state, err := s.Settings(); err != nil || len(state.Sent) != 0 {
		t.Fatalf("the vault has the step already: %+v %v", state, err)
	}
	now = now.Add(time.Hour)
	if err := service.Run(context.Background()); err != nil || len(sent) != 1 {
		t.Fatalf("an hour later: %v, %d messages", err, len(sent))
	}
	if _, state, _ := s.Settings(); state.Sent["AA"].Step != 14 || service.unsaved != nil {
		t.Fatalf("the step was not recorded later: %+v, held %v", state, service.unsaved)
	}
	// The next step still goes out.
	now = now.Add(7 * day)
	if err := service.Run(context.Background()); err != nil || len(sent) != 2 {
		t.Fatalf("the next step: %v, %d messages", err, len(sent))
	}

	restore = spoil(t, s, v)
	defer restore()
	if told, err := service.Notify(context.Background(), "Rootwell: shop.example has a problem", "x"); !told || !errors.Is(err, ErrNotRecorded) || len(sent) != 3 {
		t.Fatalf("a watched change that arrived: told %v, %v", told, err)
	}
	if err := service.Test(context.Background(), "telegram"); err == nil || err.Error() != Explain(ErrNotRecorded) || len(sent) != 4 {
		t.Fatalf("a test that arrived: %v", err)
	}
	status = http.StatusBadGateway
	if told, err := service.Notify(context.Background(), "Rootwell: shop.example has a problem", "x"); told || err == nil || errors.Is(err, ErrNotRecorded) {
		t.Fatalf("a watched change that did not arrive: told %v, %v", told, err)
	}
	if err := service.Test(context.Background(), "telegram"); err == nil || err.Error() != Explain(ErrTelegramRefused) {
		t.Fatalf("a test that did not arrive: %v", err)
	}
}

// Alerts that arrive one after another while the vault takes no writes are all
// remembered, none is sent again, and every run says that the record is
// missing, also one that sends nothing (ADR 0115).
func TestTwoAlertsThatCannotBeRecordedAreBothRemembered(t *testing.T) {
	s, v := newTestStore(t)
	if err := s.SetTelegram(Telegram{Token: testToken, ChatID: "42"}, false); err != nil {
		t.Fatal(err)
	}
	var sent int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sent++
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	listed := []Certificate{{Fingerprint: "AA", Name: "a.test", NotAfter: now.Add(13 * day)}, {Fingerprint: "BB", Name: "b.test", NotAfter: now.Add(16 * day)}}
	full, restore := true, func() {}
	service := &Service{store: s, roots: noRoots, link: func(string) string { return "" }, now: func() time.Time { return now }, telegram: testTelegram(server),
		// The vault is read first and stops taking the record after.
		certificates: func() ([]Certificate, error) {
			if full {
				restore = spoil(t, s, v)
			}
			return listed, nil
		}}
	run := func(messages int, want error) {
		t.Helper()
		before := sent
		err := service.Run(context.Background())
		restore()
		restore = func() {}
		if !errors.Is(err, want) || sent-before != messages {
			t.Fatalf("%s: %v, %d messages; want %v, %d", now.Format(time.DateTime), err, sent-before, want, messages)
		}
		now = now.Add(time.Hour)
	}
	run(1, ErrNotRecorded) // both are due: one message
	run(0, ErrNotRecorded)
	now = now.Add(3 * day)
	run(1, ErrNotRecorded) // the second reaches its 14 days
	run(0, ErrNotRecorded)
	run(0, ErrNotRecorded)
	full = false
	run(0, nil)
	if _, state, err := s.Settings(); err != nil || state.Sent["AA"].Step != 14 || state.Sent["BB"].Step != 14 || service.unsaved != nil {
		t.Fatalf("recorded later: %+v %v, held %v", state, err, service.unsaved)
	}
	run(0, nil)
	// With nothing held back, a vault that takes no writes is only that.
	full = true
	if err := service.Run(context.Background()); err == nil || errors.Is(err, ErrNotRecorded) {
		t.Fatalf("nothing was sent, and the run says %v", err)
	}
	restore()
}

// While nothing is delivered, the same try fails every hour. It keeps one line
// of the log, with the last time, so a change of a watched website that no
// channel delivered can still be read there days later (ADR 0115).
func TestTheAlertLogKeepsOneLineForTheSameFailure(t *testing.T) {
	s, _ := newTestStore(t)
	if err := s.SetTelegram(Telegram{Token: testToken, ChatID: "42"}, false); err != nil {
		t.Fatal(err)
	}
	down := true
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	listed := []Certificate{{Fingerprint: "AA", Name: "shop.test", NotAfter: now.Add(13 * day)}}
	service := &Service{store: s, certificates: func() ([]Certificate, error) { return listed, nil }, roots: noRoots,
		link: func(string) string { return "" }, now: func() time.Time { return now }, telegram: testTelegram(server)}
	const change = "Rootwell: site.example now serves another certificate"
	if told, err := service.Notify(context.Background(), change, "x"); told || err != nil {
		t.Fatalf("the change: %v %v", told, err)
	}
	for range 100 {
		now = now.Add(time.Hour)
		if err := service.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		_ = service.Test(context.Background(), "telegram")
	}
	subjects := func() (out []string) {
		_, state, err := s.Settings()
		if err != nil {
			t.Fatal(err)
		}
		for i, entry := range state.Log {
			out = append(out, entry.Subject)
			if i > 0 && entry.At.After(state.Log[i-1].At) {
				t.Fatalf("the log is not the latest first: %+v", state.Log)
			}
		}
		return out
	}
	// Five days of tries, a line for each number of days left, and one test.
	want := []string{"Rootwell: a test alert", "Rootwell: shop.test ends in 9 days", "Rootwell: shop.test ends in 10 days", "Rootwell: shop.test ends in 11 days",
		"Rootwell: shop.test ends in 12 days", "Rootwell: shop.test ends in 13 days", change}
	if got := subjects(); !slices.Equal(got, want) {
		t.Fatalf("after 100 hours the log has %q", got)
	}
	if _, state, _ := s.Settings(); !state.Log[0].At.Equal(now) || !state.Log[1].At.Equal(now) {
		t.Fatalf("a repeated line keeps an older time: %+v", state.Log[:2])
	}
	// What arrives has a line of its own, each time.
	down = false
	for range 2 {
		now = now.Add(time.Minute)
		if told, err := service.Notify(context.Background(), change, "x"); !told || err != nil {
			t.Fatalf("delivered: %v %v", told, err)
		}
	}
	if got := subjects(); len(got) != len(want)+2 || got[0] != change || got[1] != change || got[len(got)-1] != change {
		t.Fatalf("after two that arrived the log has %q", got)
	}
	// Every watched website can fail and leave its line.
	down = true
	for i := range 50 {
		now = now.Add(time.Minute)
		_, _ = service.Notify(context.Background(), fmt.Sprintf("Rootwell: site%d.example has a problem", i), "x")
	}
	got := subjects()
	if len(got) != min(len(want)+2+50, maxLog) || got[0] != "Rootwell: site49.example has a problem" || !slices.Contains(got, "Rootwell: site0.example has a problem") || !slices.Contains(got, change) {
		t.Fatalf("with every website failing the log has %d lines: %q", len(got), got)
	}
	for i := range 20 {
		_, _ = service.Notify(context.Background(), fmt.Sprintf("Rootwell: more%d.example has a problem", i), "x")
	}
	if got := subjects(); len(got) != maxLog || got[0] != "Rootwell: more19.example has a problem" {
		t.Fatalf("the log grew to %d lines", len(got))
	}
}

func TestWhichLineOfTheLogRepeatsAnother(t *testing.T) {
	line := func(subject string, test bool, results ...string) Entry {
		entry := Entry{Subject: subject, Test: test, Results: map[string]string{}}
		for i := 0; i < len(results); i += 2 {
			entry.Results[results[i]] = results[i+1]
		}
		return entry
	}
	failed := line("a", false, "email", "It is down.", "telegram", "It is down.")
	for name, tc := range map[string]struct {
		newer, older Entry
		want         bool
	}{
		"the same failure":              {failed, failed, true},
		"another subject":               {failed, line("b", false, "email", "It is down.", "telegram", "It is down."), false},
		"another reason":                {failed, line("a", false, "email", "It is down.", "telegram", "It was refused."), false},
		"one channel more":              {failed, line("a", false, "email", "It is down."), false},
		"one arrived before":            {failed, line("a", false, "email", "", "telegram", "It is down."), false},
		"the same, one arrived":         {line("a", false, "email", "", "telegram", "It is down."), line("a", false, "email", "", "telegram", "It is down."), false},
		"the same, all arrived":         {line("a", false, "email", ""), line("a", false, "email", ""), false},
		"a test again":                  {line("t", true, "email", ""), line("t", true, "email", "It is down."), true},
		"a test of the other channel":   {line("t", true, "email", ""), line("t", true, "telegram", ""), false},
		"a test and no test":            {line("t", true, "email", "It is down."), line("t", false, "email", "It is down."), false},
		"an alert, and a test before":   {line("t", false, "email", "It is down."), line("t", true, "email", "It is down."), false},
		"another subject, both a test":  {line("t", true, "email", ""), line("u", true, "email", ""), false},
		"an alert of the other channel": {line("a", false, "email", "It is down."), line("a", false, "telegram", "It is down."), false},
	} {
		if got := tc.newer.again(tc.older); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A line of a message holds no character that starts another line, or turns
// the text around.
func TestPlainTextStaysOnOneLine(t *testing.T) {
	char := func(r rune) string { return string(r) }
	for in, want := range map[string]string{
		"shop.test":                "shop.test",
		"a\r\nBcc: x@evil.invalid": "a  Bcc: x@evil.invalid",
		"a" + char(0x2028) + "Sign in at evil.invalid":                   "a Sign in at evil.invalid",
		"a" + char(0x2029) + "b" + char(0x85) + "c" + char(0x202e) + "d": "a b c d",
		char(0x2028) + strings.Repeat("x", 300):                          strings.Repeat("x", 199) + char(0x2026),
	} {
		if got := plain(in); got != want {
			t.Errorf("plain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNoChannelSendsNothing(t *testing.T) {
	s, _ := newTestStore(t)
	called := false
	service := &Service{store: s, certificates: func() ([]Certificate, error) { called = true; return nil, nil }, now: time.Now}
	if err := service.Run(context.Background()); err != nil || called {
		t.Fatalf("without a channel: %v, listed %v", err, called)
	}
}
