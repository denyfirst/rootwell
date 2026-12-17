package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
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
// ASCII, and folded between its encoded words: no line of the mail is longer
// than 998 octets, and a reader gets the subject back (ADR 0101).
func TestAMailSubjectIsFoldedAndBounded(t *testing.T) {
	wide := string(rune(0x1F512))
	for _, tc := range []struct{ subject, want string }{
		{"Rootwell: shop.test ends in 14 days", "Rootwell: shop.test ends in 14 days"},
		{"Rootwell: " + strings.Repeat(wide, 220) + " ends in 7 days", "Rootwell: " + strings.Repeat(wide, 220) + " ends in 7 days"},
		{strings.Repeat("ş", 600), strings.Repeat("ş", maxSubject-1) + string(rune(0x2026))},
		{strings.Repeat("a ", 600), strings.Repeat("a ", (maxSubject-1)/2) + "a" + string(rune(0x2026))},
	} {
		body, err := message("rootwell@rootwell.test", []string{"ops@rootwell.test"}, tc.subject, "text", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		head, _, _ := strings.Cut(string(body), "\r\n\r\n")
		var subject []string
		in := false
		for _, line := range strings.Split(head, "\r\n") {
			if len(line) > 998 {
				t.Fatalf("a line of %d octets", len(line))
			}
			switch {
			case strings.HasPrefix(line, "Subject: "):
				in, subject = true, []string{strings.TrimPrefix(line, "Subject: ")}
			case in && strings.HasPrefix(line, " "):
				if len(line) > 78 {
					t.Fatalf("a folded line of %d octets", len(line))
				}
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
