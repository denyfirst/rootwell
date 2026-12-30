package dnsupdate

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/dnsplace"
)

const (
	typeA    = 1
	typeSOA  = 6
	typeTXT  = 16
	typeTSIG = 250

	classIN   = 1
	classNone = 254 // of a record that is to be deleted
	classAny  = 255

	headerSize = 12
	response   = 1 << 15
	opcodes    = 15 << 11
	opUpdate   = 5 << 11
)

// record is one change: a record to add, or with classNone one to delete.
type record struct {
	name  string
	kind  uint16
	class uint16
	ttl   uint32
	data  []byte
}

// text is the content of a TXT record of one string. It is one of at most 255 bytes: a
// proof has 43.
func text(s string) []byte { return append([]byte{byte(len(s))}, s...) } // #nosec G115 -- a proof, or a word of our own.

// appendName writes a name that dnsname.Record took, without shortening it.
func appendName(b []byte, name string) []byte {
	for label := range strings.SplitSeq(name, ".") {
		b = append(append(b, byte(len(label))), label...) // #nosec G115 -- a label has at most 63 bytes.
	}
	return append(b, 0)
}

// build writes an update of zone (RFC 2136, section 2).
func build(id uint16, zone string, changes []record) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	// One zone, nothing that has to be so before, the changes, and nothing beside them.
	for _, n := range []uint16{opUpdate, 1, 0, uint16(len(changes)), 0} { // #nosec G115 -- a certificate has at most 25 names.
		b = binary.BigEndian.AppendUint16(b, n)
	}
	b = appendName(b, zone)
	b = binary.BigEndian.AppendUint16(b, typeSOA)
	b = binary.BigEndian.AppendUint16(b, classIN)
	for _, r := range changes {
		b = appendName(b, r.name)
		b = binary.BigEndian.AppendUint16(b, r.kind)
		b = binary.BigEndian.AppendUint16(b, r.class)
		b = binary.BigEndian.AppendUint32(b, r.ttl)
		b = binary.BigEndian.AppendUint16(b, uint16(len(r.data))) // #nosec G115 -- an address, or a text of at most 256 bytes.
		b = append(b, r.data...)
	}
	return b
}

// key signs messages and checks signatures (RFC 8945).
type key struct {
	name, algorithm string
	secret          []byte
}

// stamp is what a signature says beside the signature itself.
type stamp struct {
	at    uint64 // seconds since 1970, in 48 bits
	fudge uint16
	code  uint16
	other []byte
}

func (s stamp) appendTime(b []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(s.at>>32)) // #nosec G115 -- the upper 16 of 48 bits.
	b = binary.BigEndian.AppendUint32(b, uint32(s.at))     // #nosec G115 -- the lower 32 of them.
	return binary.BigEndian.AppendUint16(b, s.fudge)
}

// mac is the signature of message, and for an answer of the question's signature
// before it.
func (k key) mac(before, message []byte, s stamp) []byte {
	h := hmac.New(algorithms[k.algorithm], k.secret)
	if before != nil {
		_, _ = h.Write(binary.BigEndian.AppendUint16(nil, uint16(len(before)))) // #nosec G115 -- a signature of at most 64 bytes.
		_, _ = h.Write(before)
	}
	_, _ = h.Write(message)
	b := appendName(nil, k.name)
	b = binary.BigEndian.AppendUint16(b, classAny)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = appendName(b, k.algorithm)
	b = s.appendTime(b)
	b = binary.BigEndian.AppendUint16(b, s.code)
	b = binary.BigEndian.AppendUint16(b, uint16(len(s.other))) // #nosec G115 -- read with this length.
	_, _ = h.Write(append(b, s.other...))
	return h.Sum(nil)
}

// sign puts the key's signature at the end of message, and returns it by itself too.
func (k key) sign(message []byte, now time.Time) (signed, mac []byte) {
	s := stamp{at: uint64(max(now.Unix(), 0)), fudge: fudge} // #nosec G115 -- not below zero.
	mac = k.mac(nil, message, s)
	return k.attach(message, mac, s), mac
}

// attach writes the record that carries mac.
func (k key) attach(message, mac []byte, s stamp) []byte {
	data := s.appendTime(appendName(nil, k.algorithm))
	data = binary.BigEndian.AppendUint16(data, uint16(len(mac))) // #nosec G115 -- a signature of at most 64 bytes.
	data = append(append(data, mac...), message[:2]...)
	data = binary.BigEndian.AppendUint16(data, s.code)
	data = binary.BigEndian.AppendUint16(data, uint16(len(s.other))) // #nosec G115 -- read with this length, or none.
	data = append(data, s.other...)

	b := appendName(bytes.Clone(message), k.name)
	b = binary.BigEndian.AppendUint16(b, typeTSIG)
	b = binary.BigEndian.AppendUint16(b, classAny)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data))) // #nosec G115 -- a few hundred bytes.
	b = append(b, data...)
	binary.BigEndian.PutUint16(b[10:], binary.BigEndian.Uint16(b[10:])+1)
	return b
}

// read checks the answer to the update with id that was signed with mac, and returns
// its code, and whether the key signed it. Without a signature it is a refusal or
// nothing.
func (k key) read(answer []byte, id [2]byte, mac []byte, now time.Time) (code int, signed bool, err error) {
	w := walk{b: answer}
	var head [6]uint16
	for i := range head {
		head[i] = w.uint16()
	}
	if w.bad || head[0] != binary.BigEndian.Uint16(id[:]) || head[1]&response == 0 || head[1]&opcodes != opUpdate {
		return 0, false, dnsplace.ErrAnswer
	}
	code = int(head[1] & 15)
	for range head[2] {
		w.name()
		w.skip(4)
	}
	records := int(head[3]) + int(head[4]) + int(head[5])
	var start int
	var owner, algorithm string
	var got []byte
	var s stamp
	there := false
	for i := range records {
		start = w.at
		owner = w.name()
		kind, class := w.uint16(), w.uint16()
		high, low := w.uint16(), w.uint16()
		size := int(w.uint16())
		if kind != typeTSIG || class != classAny || high != 0 || low != 0 || i != records-1 || head[5] == 0 {
			w.skip(size)
			continue
		}
		end := w.at + size
		algorithm = w.name()
		s.at = uint64(w.uint16())<<32 | uint64(w.uint16())<<16 | uint64(w.uint16())
		s.fudge = w.uint16()
		got = w.take(int(w.uint16()))
		original := w.take(2)
		s.code = w.uint16()
		s.other = w.take(int(w.uint16()))
		there = w.at == end && bytes.Equal(original, id[:])
		w.bad = w.bad || !there
	}
	switch {
	case w.bad || w.at != len(answer):
		return 0, false, dnsplace.ErrAnswer
	case len(got) > 0: // it is signed: see below
	case code == notAuth && s.code == badSig:
		return 0, false, dnsplace.ErrKey
	case code == notAuth && s.code == badKey:
		return badKey, false, nil
	case !there && (code == notAuth || code == refused):
		return code, false, nil
	default:
		return 0, false, dnsplace.ErrAnswer
	}
	message := bytes.Clone(answer[:start])
	binary.BigEndian.PutUint16(message[10:], head[5]-1)
	if owner != k.name || algorithm != k.algorithm || !hmac.Equal(got, k.mac(mac, message, s)) {
		return 0, false, dnsplace.ErrAnswer
	}
	if apart := time.Unix(int64(s.at), 0).Sub(now).Abs(); s.code == badTime || apart > fudge*time.Second { // #nosec G115 -- 48 bits.
		return 0, false, dnsplace.ErrClock
	}
	if s.code != 0 {
		return 0, false, dnsplace.ErrKey
	}
	return code, true, nil
}

// walk reads a message from its beginning. Past its end, or at a name that cannot be
// one, bad is set, and everything read after that is nothing.
type walk struct {
	b   []byte
	at  int
	bad bool
}

func (w *walk) take(n int) []byte {
	if w.bad || n > len(w.b)-w.at {
		w.bad = true
		return nil
	}
	w.at += n
	return w.b[w.at-n : w.at]
}

func (w *walk) skip(n int) { w.take(n) }

func (w *walk) uint16() uint16 {
	b := w.take(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

// name reads a name, in small letters and without the last dot. It may go on at an
// earlier place of the message (RFC 1035, section 4.1.4), and each jump leads further
// back, so it ends.
func (w *walk) name() string {
	var labels []string
	total, back := 0, -1
	from := w.at
	for {
		size := w.take(1)
		if size == nil {
			return ""
		}
		switch n := int(size[0]); {
		case n == 0:
			if back >= 0 {
				w.at = back
			}
			return strings.ToLower(strings.Join(labels, "."))
		case n < 64:
			label := w.take(n)
			if total += n + 1; label == nil || total > 254 {
				w.bad = true
				return ""
			}
			labels = append(labels, string(label))
		case n >= 192:
			low := w.take(1)
			if low == nil {
				return ""
			}
			to := (n-192)<<8 | int(low[0])
			if back < 0 {
				back = w.at
			}
			if to >= from {
				w.bad = true
				return ""
			}
			from, w.at = to, to
		default:
			w.bad = true
			return ""
		}
	}
}
