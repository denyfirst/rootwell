package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// Telegram takes at most 4096 characters, counted in UTF-16. A longer alert
// goes as several messages, split at line ends, in order, each marked, and
// the text comes back whole when they are read in order (ADR 0101).
func TestTelegramSplitsWhatIsTooLongForOneMessage(t *testing.T) {
	wide := string(rune(0x1F512)) // two UTF-16 units
	var lines []string
	for i := range 300 {
		lines = append(lines, fmt.Sprintf("%s certificate %03d ends in 7 days, on 3 Dec 2026. Used on: web-%03d", wide, i, i))
	}
	text := strings.Join(lines, "\n")
	var mu sync.Mutex
	var got []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		message := body["text"].(string)
		if units(message) > 4096 || message == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":400,"description":"Bad Request: message is too long"}`))
			return
		}
		mu.Lock()
		got = append(got, message)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	if err := testTelegram(server).send(context.Background(), Telegram{Token: testToken, ChatID: "42"}, text); err != nil {
		t.Fatal(err)
	}
	if len(got) < 6 || len(got) > maxTelegramParts {
		t.Fatalf("%d messages", len(got))
	}
	var back []string
	for i, message := range got {
		mark := fmt.Sprintf("\n(%d/%d)", i+1, len(got))
		if !strings.HasSuffix(message, mark) {
			t.Fatalf("message %d is not marked: %q", i, message[max(0, len(message)-20):])
		}
		back = append(back, strings.TrimSuffix(message, mark))
	}
	if strings.Join(back, "\n") != text {
		t.Fatal("the messages read in order are not the alert")
	}
	// A short alert is one message, unmarked.
	if parts := telegramParts("shop.test ends in 14 days"); len(parts) != 1 || parts[0] != "shop.test ends in 14 days" {
		t.Fatalf("a short alert: %q", parts)
	}
	// One line longer than a message is cut between characters.
	parts := telegramParts(strings.Repeat(wide, 3000))
	if len(parts) != 2 || units(parts[0]) != maxTelegramText || !utf8.ValidString(parts[0]) || parts[0]+parts[1] != strings.Repeat(wide, 3000) {
		t.Fatalf("a long line: %d parts, %d units", len(parts), units(parts[0]))
	}
	// Far too much is cut to maxTelegramParts, the last saying so.
	parts = telegramParts(strings.Repeat(strings.Repeat("x", 3999)+"\n", 40))
	if len(parts) != maxTelegramParts || !strings.HasSuffix(parts[maxTelegramParts-1], "Rootwell's pages show all of it.") {
		t.Fatalf("far too much: %d parts", len(parts))
	}
	for _, part := range parts {
		if units(part) > maxTelegramText {
			t.Fatalf("a part of %d units", units(part))
		}
	}
}

// A subject is cut at maxSubject characters, encoded when it is not plain
// ASCII or holds "=?", and folded between its encoded words: no line of the
// mail is longer than 998 octets, none with an encoded word is longer than 76,
// and a reader gets the subject back (ADR 0101, ADR 0114).
func TestAMailSubjectIsFoldedAndBounded(t *testing.T) {
	wide := string(rune(0x1F512))
	for _, tc := range []struct{ subject, want string }{
		{"Rootwell: shop.test ends in 14 days", "Rootwell: shop.test ends in 14 days"},
		{"Rootwell: " + strings.Repeat(wide, 220) + " ends in 7 days", "Rootwell: " + strings.Repeat(wide, 220) + " ends in 7 days"},
		{strings.Repeat("ş", 600), strings.Repeat("ş", maxSubject-1) + string(rune(0x2026))},
		{strings.Repeat("a ", 600), strings.Repeat("a ", (maxSubject-1)/2) + "a" + string(rune(0x2026))},
		// What every encoder must get right: its own marks, a double space, a
		// space at a fold, and a character whose octets do not fit the line.
		{"a_b=c?d  e" + strings.Repeat(" ş", 60), "a_b=c?d  e" + strings.Repeat(" ş", 60)},
		{strings.Repeat("x", 250), strings.Repeat("x", 250)},
		// A name that is an encoded word itself is shown, not decoded.
		{"Rootwell: =?UTF-8?B?4oCu?=gnp.exe ends in 7 days", "Rootwell: =?UTF-8?B?4oCu?=gnp.exe ends in 7 days"},
		{"=?utf-8?q?x=0D=0AReply-To:_x?=", "=?utf-8?q?x=0D=0AReply-To:_x?="},
	} {
		body, err := message("rootwell@rootwell.test", []string{"ops@rootwell.test"}, tc.subject, "text", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		head, _, _ := strings.Cut(string(body), "\r\n\r\n")
		var subject []string
		in := false
		for _, line := range strings.Split(head, "\r\n") {
			if len(line) > 998 || (strings.Contains(line, "=?") && len(line) > 76) {
				t.Fatalf("a line of %d octets: %s", len(line), line)
			}
			switch {
			case strings.HasPrefix(line, "Subject: "):
				in, subject = true, []string{strings.TrimPrefix(line, "Subject: ")}
			case in && strings.HasPrefix(line, " "):
				subject = append(subject, line[1:])
			default:
				in = false
			}
		}
		decoded, err := new(mime.WordDecoder).DecodeHeader(strings.Join(subject, " "))
		if err != nil || decoded != tc.want {
			t.Fatalf("the subject reads %q, %v; want %q", decoded, err, tc.want)
		}
	}
}

// Whoever answers a watched address, or gives the person a certificate,
// chooses its name. One that is an encoded word (RFC 2047) is shown as it is
// written: no reader of the mail, and no filter that writes its subject again,
// turns it into characters plain takes out (ADR 0114).
func TestANameIsNeverReadAsAnEncodedWord(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	s := &Service{link: func(string) string { return "" }}
	for _, name := range []string{
		"=?UTF-8?B?4oCu?=gnp.exe",                // U+202E, which turns the text around
		"=?UTF-8?Q?a=E2=80=A8Sign_in_again_at?=", // U+2028, a line separator
		"=?UTF-8?Q?x=0D=0AReply-To:_x?=",         // a line break
		"=" + string(rune(0x200b)) + "?UTF-8?B?4oCu?=",
		"==??UTF-8?B?4oCu?=",
	} {
		due := []Alert{{Step: 7, DaysLeft: 7, Certificate: Certificate{Fingerprint: "AA", Name: name, Owner: name, Places: []string{name}, NotAfter: now.Add(7 * day)}}}
		subject, text := s.compose(due)
		if strings.Contains(subject, "=?") || strings.Contains(text, "=?") || !strings.Contains(subject, "?UTF-8?") {
			t.Errorf("the name %q went out as %q and\n%s", name, subject, text)
		}
		// The mail is right on its own too, for a subject nobody cleaned.
		for _, one := range []string{subject, "Rootwell: " + name + " ends in 7 days"} {
			body, err := message("rootwell@rootwell.test", []string{"ops@rootwell.test"}, one, text, now)
			if err != nil {
				t.Fatal(err)
			}
			read, err := mail.ReadMessage(strings.NewReader(string(body)))
			if err != nil {
				t.Fatal(err)
			}
			shown, err := new(mime.WordDecoder).DecodeHeader(read.Header.Get("Subject"))
			if err != nil || shown != one {
				t.Errorf("the subject %q is shown as %q, %v", one, shown, err)
			}
		}
	}
}

// Ten recipients with the longest addresses go one on each line, so no line
// of the header is longer than a mail server takes, and all ten are read back
// (ADR 0114).
func TestEveryRecipientHasItsOwnLine(t *testing.T) {
	e := settings("starttls", 587)
	e.To = nil
	for i := range maxRecipients {
		e.To = append(e.To, fmt.Sprintf("%s%02d@%s.%s.%s.test", strings.Repeat("a", 62), i, strings.Repeat("b", 60), strings.Repeat("c", 60), strings.Repeat("d", 55)))
	}
	if err := e.Check(); err != nil {
		t.Fatalf("the settings: %v", err)
	}
	body, err := message(e.From, e.To, "Rootwell: a test alert", "text", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	head, _, _ := strings.Cut(string(body), "\r\n\r\n")
	for _, line := range strings.Split(head, "\r\n") {
		if len(line) > 998 || strings.Count(line, "@") > 1 {
			t.Fatalf("a line of %d octets: %s", len(line), line)
		}
	}
	read, err := mail.ReadMessage(strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	back, err := read.Header.AddressList("To")
	if err != nil || len(back) != maxRecipients {
		t.Fatalf("%d recipients read back, %v", len(back), err)
	}
	for i, address := range back {
		if address.Address != e.To[i] || address.Name != "" {
			t.Fatalf("recipient %d is %+v, want %s", i, address, e.To[i])
		}
	}
}

// One message names at most maxListed certificates and maxPlaces places for
// each, and counts the rest.
func TestOneMessageListsABoundedNumberOfCertificates(t *testing.T) {
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	var due []Alert
	for i := range 25 {
		due = append(due, Alert{Step: 7, DaysLeft: 7, Certificate: Certificate{Fingerprint: fmt.Sprintf("%02X", i), Name: fmt.Sprintf("site%02d.test", i),
			NotAfter: now.Add(7 * day), Places: []string{"web-1", "web-2", "web-3", "web-4", "web-5", "web-6"}}})
	}
	s := &Service{link: func(string) string { return "" }}
	subject, text := s.compose(due)
	if subject != "Rootwell: 25 certificates need attention" {
		t.Fatalf("subject %q", subject)
	}
	if strings.Count(text, " ends in 7 days") != maxListed || !strings.Contains(text, "site09.test") || strings.Contains(text, "site10.test") ||
		!strings.Contains(text, "\nAnd 15 more. Certificates lists them all.\n") || !strings.Contains(text, "Used on: web-1, web-2, web-3 and 3 more\n") ||
		strings.Contains(text, "web-4") {
		t.Fatalf("the message:\n%s", text)
	}
	if subject, text := s.compose(due[:1]); subject != "Rootwell: site00.test ends in 7 days" || strings.Contains(text, "more.") {
		t.Fatalf("one certificate:\n%s\n%s", subject, text)
	}
}
