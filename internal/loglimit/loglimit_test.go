package loglimit

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

type clock struct{ at time.Time }

func (c *clock) now() time.Time { return c.at }

func TestAFewMessagesAMinuteAreWrittenAndTheRestCounted(t *testing.T) {
	c := &clock{at: time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)}
	var out bytes.Buffer
	logger := log.New(New(&out, 3, c.now), "", 0)
	for i := range 1000 {
		logger.Printf("message %d", i)
	}
	if got := out.String(); got != "message 0\nmessage 1\nmessage 2\n" {
		t.Fatalf("a minute of 1,000 messages wrote\n%s", got)
	}
	// Still the same minute.
	c.at = c.at.Add(59 * time.Second)
	logger.Print("late")
	if strings.Contains(out.String(), "late") {
		t.Fatal("a fourth message was written in the first minute")
	}
	// The next minute writes the count first, then the message.
	c.at = c.at.Add(time.Second)
	out.Reset()
	logger.Print("next")
	logger.Print("and")
	if got := out.String(); got != "rootwelld: left out 998 more messages; it writes at most 3 a minute\nnext\nand\n" {
		t.Fatalf("the next minute wrote\n%s", got)
	}
	// A count is written once: after a quiet minute there is none.
	c.at = c.at.Add(time.Hour)
	out.Reset()
	logger.Print("quiet")
	if got := out.String(); got != "quiet\n" {
		t.Fatalf("after a quiet hour: %q", got)
	}
	// A clock set back starts a new minute rather than silencing the log.
	c.at = c.at.Add(-24 * time.Hour)
	out.Reset()
	for range 3 {
		logger.Print("back")
	}
	if got := out.String(); got != "back\nback\nback\n" {
		t.Fatalf("after the clock went back: %q", got)
	}
}

func TestAMessageLeftOutIsStillTakenWhole(t *testing.T) {
	c := &clock{at: time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)}
	w := New(&bytes.Buffer{}, 1, c.now)
	for _, message := range []string{"written\n", "left out\n"} {
		if n, err := w.Write([]byte(message)); n != len(message) || err != nil {
			t.Fatalf("%q: %d, %v", message, n, err)
		}
	}
}

func TestAMessageIsWrittenAsOneBoundedLine(t *testing.T) {
	if MaxLine != 2048 {
		t.Fatalf("a line stops at %d bytes; ADR 0099 says 2 KiB", MaxLine)
	}
	write := func(message string) string {
		var out bytes.Buffer
		log.New(New(&out, 10, time.Now), "", 0).Print(message)
		return out.String()
	}
	for message, want := range map[string]string{
		"http: TLS handshake error from 192.0.2.7:51234: EOF": "http: TLS handshake error from 192.0.2.7:51234: EOF\n",
		"one\nhttp: a line of its own":                        `one\nhttp: a line of its own` + "\n",
		"carriage\rreturn, tab\tand escape\x1b[31m":           `carriage\x0dreturn, tab\tand escape\x1b[31m` + "\n",
		"a backslash \\n is not a line break":                 `a backslash \\n is not a line break` + "\n",
		"bakı.test, a word in right-to-left\u202etxt.exe":     `bakı.test, a word in right-to-left\u202etxt.exe` + "\n",
		"a broken byte \xff and a nul \x00":                   `a broken byte \xff and a nul \x00` + "\n",
		"a rune past the first plane \U000e0001":              `a rune past the first plane \U000e0001` + "\n",
	} {
		if got := write(message); got != want {
			t.Errorf("%q was written as %q, want %q", message, got, want)
		}
	}
	// A long message is cut to MaxLine bytes, on a whole character.
	for _, long := range []string{strings.Repeat("a", 70_000), strings.Repeat("ı", 40_000), strings.Repeat("\n", 70_000)} {
		got := write(long)
		line := strings.TrimSuffix(got, "\n")
		if strings.Count(got, "\n") != 1 || len(line) > MaxLine || len(line) < MaxLine-8 || !strings.HasSuffix(line, " [cut]") || !utf8.ValidString(line) {
			t.Errorf("a %d-byte message was written as %d bytes: %.60q", len(long), len(line), line)
		}
	}
	// A message that just fits is not cut.
	if got := write(strings.Repeat("b", MaxLine)); got != strings.Repeat("b", MaxLine)+"\n" {
		t.Errorf("a message of exactly MaxLine bytes was written as %d bytes", len(got))
	}
}
