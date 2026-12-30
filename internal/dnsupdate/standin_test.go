package dnsupdate

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/denyfirst/rootwell/internal/dnsplace"
)

const (
	proof1 = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
	proof2 = "aaaXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
	zone   = "example.com"
	shop   = "_acme-challenge.shop.example.com"
	others = "somebody else's words"
)

var (
	shared = []byte("thirty-two bytes that nobody has")
	secret = base64.StdEncoding.EncodeToString(shared)
	good   = Zone{Server: "ns1.example.com", Name: zone, Key: "rootwell.key", Algorithm: "hmac-sha256"}
)

// server is a stand-in for a DNS server that takes updates. It reads messages with
// another reader than the connector's, and makes and checks signatures by itself, as
// RFC 8945 writes them down. It answers like BIND, or with knot like Knot DNS.
type server struct {
	t *testing.T

	mu      sync.Mutex
	zone    string
	knot    bool
	strange bool // it does not know the key
	may     func(name string, kind dnsmessage.Type) bool
	records map[string][]string
	updates int // those that changed something, or could have
	now     func() time.Time
	// tamper changes an answer on its way.
	tamper func([]byte) []byte
}

func start(t *testing.T, may func(string, dnsmessage.Type) bool) (*server, *client) {
	t.Helper()
	s := &server{t: t, zone: zone, may: may, records: map[string][]string{}, now: time.Now}
	c, err := newClient(Port, good, secret, func(_ context.Context, name string, port uint16) (net.Conn, error) {
		if name != good.Server || port != 53 {
			t.Errorf("connected was to %s, port %d", name, port)
		}
		return s.connect(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, c
}

func proofsAt(names ...string) func(string, dnsmessage.Type) bool {
	return func(name string, kind dnsmessage.Type) bool {
		return kind == dnsmessage.TypeTXT && slices.Contains(names, name)
	}
}

func (s *server) connect() net.Conn {
	ours, theirs := net.Pipe()
	go func() {
		defer ours.Close()
		var size [2]byte
		if _, err := io.ReadFull(ours, size[:]); err != nil {
			return
		}
		message := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(ours, message); err != nil {
			return
		}
		s.mu.Lock()
		answer := s.answer(message)
		if s.tamper != nil {
			answer = s.tamper(answer)
		}
		s.mu.Unlock()
		_, _ = ours.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
	}()
	return theirs
}

// wire writes a name as it is sent.
func wire(name string) []byte {
	var b []byte
	for _, label := range strings.Split(name, ".") {
		b = append(append(b, byte(len(label))), label...)
	}
	return append(b, 0)
}

func be(size int, n uint64) []byte {
	b := binary.BigEndian.AppendUint64(nil, n)
	return b[8-size:]
}

// tsig is the signature of message after before, by RFC 8945, section 4.3.3.
func tsig(before, message []byte, at uint64, fudge, code uint16, other []byte) []byte {
	h := hmac.New(sha256.New, shared)
	if before != nil {
		h.Write(be(2, uint64(len(before))))
		h.Write(before)
	}
	h.Write(message)
	for _, part := range [][]byte{wire(good.Key), {0, 255}, {0, 0, 0, 0}, wire(good.Algorithm), be(6, at), be(2, uint64(fudge)), be(2, uint64(code)), be(2, uint64(len(other))), other} {
		h.Write(part)
	}
	return h.Sum(nil)
}

// seal puts a TSIG record at the end of message, which counts one more by then.
func seal(message, mac []byte, id []byte, at uint64, fudge, code uint16, other []byte) []byte {
	data := slices.Concat(wire(good.Algorithm), be(6, at), be(2, uint64(fudge)), be(2, uint64(len(mac))), mac, id, be(2, uint64(code)), be(2, uint64(len(other))), other)
	out := slices.Concat(message, wire(good.Key), []byte{0, 250, 0, 255, 0, 0, 0, 0}, be(2, uint64(len(data))), data)
	binary.BigEndian.PutUint16(out[10:], binary.BigEndian.Uint16(out[10:])+1)
	return out
}

func (s *server) answer(message []byte) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(message); err != nil || m.OpCode != 5 || m.Response || len(m.Questions) != 1 || len(m.Answers) != 0 || len(m.Additionals) != 1 {
		s.t.Errorf("not an update with a signature: %v %+v", err, m.Header)
		return nil
	}
	q, sig := m.Questions[0], m.Additionals[0]
	raw, ok := sig.Body.(*dnsmessage.UnknownResource)
	if q.Type != dnsmessage.TypeSOA || q.Class != dnsmessage.ClassINET || !ok || raw.Type != 250 || sig.Header.Class != 255 || sig.Header.TTL != 0 || sig.Header.Name.String() != good.Key+"." {
		s.t.Errorf("the zone or the signature is not as it should be: %+v %+v", q, sig)
		return nil
	}
	reply := func(code byte) []byte {
		b := slices.Concat(message[:2], []byte{0xa8, code, 0, 1, 0, 0, 0, 0, 0, 0}, wire(strings.TrimSuffix(q.Name.String(), ".")), []byte{0, 6, 0, 1})
		return b
	}
	// What was signed is the message without the last record.
	data := raw.Data
	name := wire(good.Algorithm)
	if !bytes.HasPrefix(data, name) {
		s.t.Errorf("another algorithm: %q", data)
	}
	rest := data[len(name):]
	at := uint64(binary.BigEndian.Uint16(rest))<<32 | uint64(binary.BigEndian.Uint32(rest[2:]))
	fudge, size := binary.BigEndian.Uint16(rest[6:]), int(binary.BigEndian.Uint16(rest[8:]))
	mac, tail := rest[10:10+size], rest[10+size:]
	if fudge != 300 || !bytes.Equal(tail, slices.Concat(message[:2], []byte{0, 0, 0, 0})) {
		s.t.Errorf("the signature's fields: %d %x", fudge, tail)
	}
	bare := bytes.Clone(message[:len(message)-len(data)-10-len(wire(good.Key))])
	binary.BigEndian.PutUint16(bare[10:], 0)
	if s.strange {
		return seal(reply(9), nil, message[:2], at, fudge, 17, nil) // BADKEY
	}
	if !hmac.Equal(mac, tsig(nil, bare, at, fudge, 0, nil)) {
		return seal(reply(9), nil, message[:2], at, fudge, 16, nil) // BADSIG
	}
	now := uint64(s.now().Unix())
	if max(now, at)-min(now, at) > 300 {
		r, other := reply(9), be(6, now)
		return seal(r, tsig(mac, r, at, 300, 18, other), message[:2], at, 300, 18, other) // BADTIME
	}
	signed := func(code byte) []byte {
		r := reply(code)
		return seal(r, tsig(mac, r, now, 300, 0, nil), message[:2], now, 300, 0, nil)
	}
	if q.Name.String() != s.zone+"." {
		if s.knot {
			return reply(9)
		}
		return signed(9)
	}
	after := map[string][]string{}
	for k, v := range s.records {
		after[k] = slices.Clone(v)
	}
	for _, r := range m.Authorities {
		name := strings.TrimSuffix(r.Header.Name.String(), ".")
		if !strings.HasSuffix(name, s.zone) {
			return signed(10)
		}
		if !s.may(name, r.Header.Type) {
			if s.knot {
				return seal(reply(9), nil, message[:2], at, fudge, 17, nil) // BADKEY
			}
			return signed(5)
		}
		value := ""
		switch b := r.Body.(type) {
		case *dnsmessage.TXTResource:
			value = strings.Join(b.TXT, "")
		case *dnsmessage.AResource:
			value = net.IP(b.A[:]).String()
		}
		at := name + " " + r.Header.Type.String()
		i := slices.Index(after[at], value)
		switch {
		case r.Header.Class == dnsmessage.ClassINET && r.Header.TTL == 60 && value != "":
			if i < 0 {
				after[at] = append(after[at], value)
			}
		case r.Header.Class == 254 && r.Header.TTL == 0 && value != "":
			if i >= 0 {
				after[at] = slices.Delete(after[at], i, i+1)
			}
		default:
			s.t.Errorf("a change that is none: %+v", r)
		}
	}
	s.updates++
	s.records = after
	return signed(0)
}

func (s *server) shown(name string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.records[name+" "+dnsmessage.TypeTXT.String()]
}

func (s *server) on(f func([]byte) []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tamper = f
}

func proof(shop, value string) dnsplace.Proof { return dnsplace.Proof{Record: shop, Value: value} }

func reads(t *testing.T, code int, signed bool, err error) string {
	t.Helper()
	return fmt.Sprintf("%d %v %v", code, signed, err)
}
