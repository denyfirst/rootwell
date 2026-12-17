// Package loglimit bounds a log that strangers can write to: the HTTPS
// server's own messages, one for every connection that fails its handshake,
// which anybody who reaches the port can cause (ADR 0099).
package loglimit

import (
	"fmt"
	"io"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// MaxLine is the most of one message that is written, in bytes. A TLS error
// that names every protocol a client offered runs to tens of kilobytes; a
// panic's message and the top of its stack fit.
const MaxLine = 2048

const cut = " [cut]"

// Writer passes at most a set number of messages a minute to its output,
// each on one line of at most MaxLine bytes, and counts the rest. The count
// is written before the next message that is let through.
type Writer struct {
	mu        sync.Mutex
	out       io.Writer
	perMinute int
	now       func() time.Time
	start     time.Time
	written   int
	left      int
}

// New writes at most perMinute messages a minute to out, by the clock now.
func New(out io.Writer, perMinute int, now func() time.Time) *Writer {
	return &Writer{out: out, perMinute: perMinute, now: now}
}

// Write takes one message, as a log.Logger gives it. It reports the whole
// message taken even when it is left out, so a logger never stops at one.
func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	if w.start.IsZero() || now.Before(w.start) || now.Sub(w.start) >= time.Minute {
		w.start, w.written = now, 0
	}
	if w.written >= w.perMinute {
		w.left++
		return len(p), nil
	}
	w.written++
	var line []byte
	if w.left > 0 {
		line = fmt.Appendf(line, "rootwelld: left out %d more messages; it writes at most %d a minute\n", w.left, w.perMinute)
		w.left = 0
	}
	line = append(oneLine(line, p), '\n')
	_, err := w.out.Write(line)
	return len(p), err
}

// oneLine appends message to b as one line: every character that is not
// printable, a line break among them, is written as an escape, so a message
// cannot start a line of its own, and the line stops at MaxLine bytes.
func oneLine(b, message []byte) []byte {
	if n := len(message); n > 0 && message[n-1] == '\n' {
		message = message[:n-1]
	}
	start := len(b)
	for len(message) > 0 && len(b)-start <= MaxLine {
		r, size := utf8.DecodeRune(message)
		switch {
		case r == utf8.RuneError && size == 1:
			b = fmt.Appendf(b, `\x%02x`, message[0])
		case r == '\\':
			b = append(b, `\\`...)
		case r == '\n':
			b = append(b, `\n`...)
		case r == '\t':
			b = append(b, `\t`...)
		case unicode.IsPrint(r):
			b = append(b, message[:size]...)
		case r < utf8.RuneSelf:
			b = fmt.Appendf(b, `\x%02x`, r)
		case r <= 0xffff:
			b = fmt.Appendf(b, `\u%04x`, r)
		default:
			b = fmt.Appendf(b, `\U%08x`, r)
		}
		message = message[size:]
	}
	if len(b)-start > MaxLine {
		end := start + MaxLine - len(cut)
		for end > start && !utf8.RuneStart(b[end]) {
			end--
		}
		b = append(b[:end], cut...)
	}
	return b
}
