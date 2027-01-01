package dnslook

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	proof1 = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
	proof2 = "aaaXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
)

// zoneServer answers over UDP and TCP on this computer with the records it is
// given: "name TYPE" to values.
type zoneServer struct {
	at      netip.AddrPort
	mu      sync.Mutex
	records map[string][]string
	code    dnsmessage.RCode
	silent  bool
	cut     bool                         // over UDP, say the answer was cut
	owner   string                       // whose the records are said to be, when not the name asked for
	twist   func(answer []byte) [][]byte // what is sent instead of the answer
	asked   []string
}

// listenBoth listens on one port over TCP and UDP. Windows keeps blocks of a hundred
// ports and more from one of the two, so the next port is no better than the last:
// each try is anywhere, below the ports systems give out by themselves.
func listenBoth(t *testing.T) (net.Listener, net.PacketConn) {
	t.Helper()
	for range 100 {
		at := fmt.Sprintf("127.0.0.1:%d", 10000+rand.IntN(20000))
		tcp, err := net.Listen("tcp", at)
		if err != nil {
			continue
		}
		if udp, err := net.ListenPacket("udp", at); err == nil {
			return tcp, udp
		}
		_ = tcp.Close()
	}
	t.Fatal("no port is free over both TCP and UDP")
	return nil, nil
}

func serveDNS(t *testing.T, records map[string][]string) *zoneServer {
	t.Helper()
	tcp, udp := listenBoth(t)
	s := &zoneServer{at: tcp.Addr().(*net.TCPAddr).AddrPort(), records: records}
	t.Cleanup(func() { _ = udp.Close(); _ = tcp.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := udp.ReadFrom(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				continue // Windows says here that an earlier answer reached nobody
			}
			for _, m := range s.answer(buf[:n], true) {
				_, _ = udp.WriteTo(m, from)
			}
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				var size [2]byte
				if _, err := io.ReadFull(conn, size[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(conn, q); err != nil {
					return
				}
				for _, m := range s.answer(q, false) {
					_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...))
				}
			}()
		}
	}()
	return s
}

// but changes how s answers, which it may be doing already.
func (s *zoneServer) but(change func(s *zoneServer)) *zoneServer {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
	return s
}

func (s *zoneServer) answer(query []byte, udp bool) [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	kind := strings.TrimPrefix(q.Type.String(), "Type")
	over := "tcp"
	if udp {
		over = "udp"
	}
	s.asked = append(s.asked, over+" "+q.Name.String()+" "+kind)
	if s.silent {
		return nil
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RCode: s.code, Truncated: udp && s.cut})
	b.EnableCompression()
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	if s.code == dnsmessage.RCodeSuccess && !(udp && s.cut) {
		rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}
		if s.owner != "" {
			rh.Name = dnsmessage.MustNewName(s.owner)
		}
		for _, v := range s.records[strings.ToLower(q.Name.String())+" "+kind] {
			switch q.Type {
			case dnsmessage.TypeCNAME:
				_ = b.CNAMEResource(rh, dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(v)})
			case dnsmessage.TypeNS:
				_ = b.NSResource(rh, dnsmessage.NSResource{NS: dnsmessage.MustNewName(v)})
			case dnsmessage.TypeA:
				_ = b.AResource(rh, dnsmessage.AResource{A: netip.MustParseAddr(v).As4()})
			case dnsmessage.TypeAAAA:
				_ = b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(v).As16()})
			case dnsmessage.TypeTXT:
				_ = b.TXTResource(rh, dnsmessage.TXTResource{TXT: strings.Split(v, "|")})
			}
		}
	}
	m, err := b.Finish()
	if err != nil {
		return nil
	}
	if s.twist != nil {
		return s.twist(m)
	}
	return [][]byte{m}
}

func TestTheWayOfARecordIsFollowed(t *testing.T) {
	records := map[string][]string{
		"_acme-challenge.shop.example.com. CNAME": {"Shop.Example.Com.proofs.dedyn.io."},
		"a.example.com. CNAME":                    {"b.example.com."},
		"b.example.com. CNAME":                    {"c.example.com."},
		"round.example.com. CNAME":                {"trip.example.com."},
		"trip.example.com. CNAME":                 {"round.example.com."},
		"self.example.com. CNAME":                 {"self.example.com."},
		"two.example.com. CNAME":                  {"x.example.com.", "y.example.com."},
		"top.example.com. CNAME":                  {"com."},
		"strange.example.com. CNAME":              {"a/b.example.com."},
	}
	for i := range maxLinks + 1 {
		records[fmt.Sprintf("n%d.example.com. CNAME", i)] = []string{fmt.Sprintf("n%d.example.com.", i+1)}
	}
	k := NewAt(serveDNS(t, records).at)
	for name, want := range map[string]struct {
		to  string
		err error
	}{
		"_acme-challenge.shop.example.com": {"shop.example.com.proofs.dedyn.io", nil},
		"_acme-challenge.www.example.com":  {"_acme-challenge.www.example.com", nil},
		"a.example.com":                    {"c.example.com", nil},
		"n1.example.com":                   {fmt.Sprintf("n%d.example.com", maxLinks+1), nil},
		"n0.example.com":                   {"", ErrLinks},
		"round.example.com":                {"", ErrLinks},
		"self.example.com":                 {"", ErrLinks},
		"two.example.com":                  {"", ErrLinks},
		"top.example.com":                  {"", ErrLinks},
		"strange.example.com":              {"", ErrLinks},
		"*.example.com":                    {"", ErrInput},
		"example":                          {"", ErrInput},
	} {
		if to, err := k.Follow(context.Background(), name); to != want.to || !errors.Is(err, want.err) || (err == nil) != (want.err == nil) {
			t.Errorf("Follow(%q) = %q, %v", name, to, err)
		}
	}
}

func TestTheZoneOfARecordIsFound(t *testing.T) {
	many := make([]string, maxServers+3)
	for i := range many {
		many[i] = fmt.Sprintf("ns%02d.many.example.", i)
	}
	records := map[string][]string{
		"example.com. NS":      {"NS2.Host.Example.", "ns1.host.example."},
		"in.example.com. NS":   {"ns.other.example."},
		"com. NS":              {"a.gtld.example."},
		"strange.example. NS":  {"a/b.example."},
		"many.example.net. NS": many,
	}
	server := serveDNS(t, records)
	k := NewAt(server.at)
	for name, want := range map[string]struct {
		zone    string
		servers []string
		err     error
	}{
		"_acme-challenge.shop.example.com": {"example.com", []string{"ns1.host.example", "ns2.host.example"}, nil},
		"a.in.example.com":                 {"in.example.com", []string{"ns.other.example"}, nil},
		"example.com":                      {"example.com", []string{"ns1.host.example", "ns2.host.example"}, nil},
		"_acme-challenge.nobody.com":       {"", nil, ErrNoZone},
		"x.strange.example":                {"", nil, ErrNoZone},
		"*.example.com":                    {"", nil, ErrInput},
		"com":                              {"", nil, ErrInput},
	} {
		zone, servers, err := k.Zone(context.Background(), name)
		if zone != want.zone || !slices.Equal(servers, want.servers) || !errors.Is(err, want.err) || (err == nil) != (want.err == nil) {
			t.Errorf("Zone(%q) = %q %q, %v", name, zone, servers, err)
		}
	}
	if zone, servers, err := k.Zone(context.Background(), "a.many.example.net"); zone != "many.example.net" || len(servers) != maxServers || err != nil {
		t.Errorf("a zone with many servers: %q, %d of them, %v", zone, len(servers), err)
	}
	// Silence is not a zone that is not there.
	server.but(func(s *zoneServer) { s.code = dnsmessage.RCodeServerFailure })
	if _, _, err := k.Zone(context.Background(), "shop.example.com"); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a resolver that failed: %v", err)
	}
}

func TestAResolverThatCannotTellIsNotTheLastWord(t *testing.T) {
	broken := serveDNS(t, nil).but(func(s *zoneServer) { s.code = dnsmessage.RCodeServerFailure })
	silent := serveDNS(t, nil).but(func(s *zoneServer) { s.silent = true })
	good := serveDNS(t, map[string][]string{"a.example.com. CNAME": {"b.example.com."}})
	k := &Asker{resolvers: []netip.AddrPort{broken.at, silent.at, good.at}, patience: time.Second / 2}
	if to, err := k.Follow(context.Background(), "a.example.com"); to != "b.example.com" || err != nil {
		t.Errorf("Follow = %q, %v", to, err)
	}
	k.resolvers = k.resolvers[:1]
	if _, err := k.Follow(context.Background(), "a.example.com"); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a resolver that failed was believed: %v", err)
	}
	stopped, stop := context.WithCancel(context.Background())
	stop()
	if _, err := k.Follow(stopped, "a.example.com"); !errors.Is(err, context.Canceled) {
		t.Errorf("a stopped look: %v", err)
	}
	none := serveDNS(t, nil).but(func(s *zoneServer) { s.code = dnsmessage.RCodeNameError })
	if to, err := NewAt(none.at).Follow(context.Background(), "a.example.com"); to != "a.example.com" || err != nil {
		t.Errorf("a name that is not there yet: %q, %v", to, err)
	}
}

func TestAnAnswerToSomethingElseIsNotRead(t *testing.T) {
	const name = "a.example.com"
	records := map[string][]string{name + ". CNAME": {"b.example.com."}}
	forge := func(change func(m []byte)) func([]byte) [][]byte {
		return func(m []byte) [][]byte {
			forged := slices.Clone(m)
			change(forged)
			return [][]byte{forged}
		}
	}
	for what, change := range map[string]func(m []byte){
		"another ID":         func(m []byte) { m[0] ^= 1 },
		"a question":         func(m []byte) { m[2] &^= 0x80 },
		"another operation":  func(m []byte) { m[2] |= 0x10 },
		"about another name": func(m []byte) { m[13] = 'z' },
		"of another type":    func(m []byte) { m[12+15+1] = 16 },
		"broken":             func(m []byte) { m[len(m)-1] = 0xff },
	} {
		s := serveDNS(t, records).but(func(s *zoneServer) { s.twist = forge(change) })
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		if to, err := NewAt(s.at).Follow(ctx, name); err == nil {
			t.Errorf("%s was read: %q", what, to)
		}
		cancel()
		// The true answer after a false one still counts.
		s.but(func(s *zoneServer) {
			s.twist = func(m []byte) [][]byte { return append(forge(change)(m), []byte("x"), m) }
		})
		if to, err := NewAt(s.at).Follow(context.Background(), name); to != "b.example.com" || err != nil {
			t.Errorf("the true answer after %s: %q, %v", what, to, err)
		}
	}
}

func TestRecordsOfAnotherNameAreNotTheAnswer(t *testing.T) {
	const record = "_acme-challenge.shop.example.com"
	s := serveDNS(t, map[string][]string{record + ". CNAME": {"b.example.com."}, record + ". TXT": {proof1}})
	s.but(func(s *zoneServer) { s.owner = "other.example.com." })
	k := NewAt(s.at)
	if to, err := k.Follow(context.Background(), record); to != record || err != nil {
		t.Errorf("another name's CNAME was followed: %q, %v", to, err)
	}
	if got, err := k.Look(context.Background(), [][]netip.AddrPort{{s.at}}, record, proof1); err != nil || got != (Shown{1, 1, 0}) {
		t.Errorf("another name's value was taken: %+v, %v", got, err)
	}
}

func TestACutAnswerIsAskedForAgainOverTCP(t *testing.T) {
	s := serveDNS(t, map[string][]string{"a.example.com. CNAME": {"b.example.com."}})
	s.but(func(s *zoneServer) { s.cut = true })
	if to, err := NewAt(s.at).Follow(context.Background(), "a.example.com"); to != "b.example.com" || err != nil {
		t.Errorf("Follow = %q, %v", to, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.asked) < 2 || s.asked[0] != "udp a.example.com. CNAME" || s.asked[1] != "tcp a.example.com. CNAME" {
		t.Errorf("asked %q", s.asked)
	}
}

func TestTheServersOfAZoneAreOnTheInternet(t *testing.T) {
	s := serveDNS(t, map[string][]string{
		"example.com. NS":    {"ns1.example.net.", "NS2.example.net.", "inside.example.net.", "gone.example.net."},
		"ns1.example.net. A": {"8.8.4.4", "10.0.0.1"}, "ns1.example.net. AAAA": {"2001:4860:4860::8844", "fd00::1"},
		"ns2.example.net. A":    {"1.1.1.1"},
		"inside.example.net. A": {"192.168.1.1", "127.0.0.1", "169.254.169.254", "100.64.0.1"},
		"many.com. NS":          {"a.x.net.", "b.x.net.", "c.x.net.", "d.x.net.", "e.x.net.", "f.x.net.", "g.x.net.", "h.x.net.", "i.x.net.", "j.x.net.", "k.x.net.", "l.x.net.", "m.x.net.", "n.x.net."},
		"odd.com. NS":           {"ns1.example.net.", "a*b.example.net."},
		"last.com. NS":          {"ns1.example.net.", "zone.example.net."},
		"inside.com. NS":        {"inside.example.net."},
	})
	s.but(func(s *zoneServer) {
		for c := 'a'; c <= 'n'; c++ {
			s.records[string(c)+".x.net. A"] = []string{"8.8.8.1", "8.8.8.2", "8.8.8.3", "8.8.8.4", "8.8.8.5"}
		}
	})
	k := &Asker{resolvers: []netip.AddrPort{s.at}, port: 53, patience: time.Second, reachable: public}
	got, err := k.Servers(context.Background(), "example.com")
	// Two of them have no address that is asked. They are servers all the same.
	want := [][]netip.AddrPort{
		nil, nil,
		{netip.MustParseAddrPort("8.8.4.4:53"), netip.MustParseAddrPort("[2001:4860:4860::8844]:53")},
		{netip.MustParseAddrPort("1.1.1.1:53")},
	}
	if err != nil || !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("Servers = %v, %v", got, err)
	}
	if got, err := k.Servers(context.Background(), "odd.com"); err != nil || len(got) != 2 || len(got[0]) != 0 || len(got[1]) != 2 {
		t.Errorf("a server with a name nobody can ask for: %v, %v", got, err)
	}
	if got, err := k.Servers(context.Background(), "last.com"); err != nil || len(got) != 2 || len(got[0]) != 2 || len(got[1]) != 0 {
		t.Errorf("the last server has no address: %v, %v", got, err)
	}
	if got, err := k.Servers(context.Background(), "many.com"); err != nil || len(got) != maxServers || len(got[0]) != maxAddresses {
		t.Errorf("%d servers were taken: %v", len(got), err)
	}
	for _, zone := range []string{"inside.com", "none.com"} {
		if got, err := k.Servers(context.Background(), zone); !errors.Is(err, ErrNoAnswer) {
			t.Errorf("the servers of %s: %v, %v", zone, got, err)
		}
	}
	if _, err := k.Servers(context.Background(), "a/b.com"); !errors.Is(err, ErrInput) {
		t.Errorf("a name that cannot be asked for: %v", err)
	}
}

func TestAProofIsLookedForAtEveryServer(t *testing.T) {
	const record = "_acme-challenge.shop.example.com"
	with := serveDNS(t, map[string][]string{record + ". TXT": {proof2, proof1[:20] + "|" + proof1[20:]}})
	without := serveDNS(t, map[string][]string{record + ". TXT": {proof2}})
	refuses := serveDNS(t, nil).but(func(s *zoneServer) { s.code = dnsmessage.RCodeRefused })
	silent := serveDNS(t, nil).but(func(s *zoneServer) { s.silent = true })
	k := &Asker{patience: time.Second / 2}
	for what, c := range map[string]struct {
		servers [][]netip.AddrPort
		want    Shown
		all     bool
	}{
		"everywhere":                {[][]netip.AddrPort{{with.at}, {with.at}}, Shown{2, 2, 2}, true},
		"at one of two":             {[][]netip.AddrPort{{with.at}, {without.at}}, Shown{2, 2, 1}, false},
		"one says nothing":          {[][]netip.AddrPort{{with.at}, {silent.at}}, Shown{2, 1, 1}, false},
		"one does not know":         {[][]netip.AddrPort{{with.at}, {refuses.at}}, Shown{2, 1, 1}, false},
		"at its second address":     {[][]netip.AddrPort{{refuses.at, with.at}}, Shown{1, 1, 1}, true},
		"no server says a word":     {[][]netip.AddrPort{{silent.at}}, Shown{1, 0, 0}, false},
		"there is no server at all": {nil, Shown{}, false},
	} {
		got, err := k.Look(context.Background(), c.servers, record, proof1)
		if err != nil || got != c.want || got.Everywhere() != c.all {
			t.Errorf("%s: %+v, %v", what, got, err)
		}
	}
	if _, err := k.Look(context.Background(), nil, record, "v=spf1 -all"); !errors.Is(err, ErrInput) {
		t.Errorf("words were looked for: %v", err)
	}
}

func TestResolversComeFromTheServersOwnFile(t *testing.T) {
	const file = "# made by hand\nsearch example.com\nnameserver 127.0.0.11\nnameserver\nnameserver not-one\n" +
		"nameserver 0.0.0.0\n\tnameserver  2001:4860:4860::8888  \nnameserver 10.0.0.1 # inside\nnameserver 10.0.0.2\n"
	want := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.11:53"), netip.MustParseAddrPort("[2001:4860:4860::8888]:53"), netip.MustParseAddrPort("10.0.0.1:53")}
	if got := readResolvers([]byte(file)); !slices.Equal(got, want) {
		t.Errorf("the resolvers are %v", got)
	}
	if got := readResolvers([]byte("options ndots:0\n")); len(got) != 0 {
		t.Errorf("a file that names none gave %v", got)
	}
}

// FuzzDNSAnswer holds reading an answer to what the network can send: any bytes.
func FuzzDNSAnswer(f *testing.F) {
	s := &zoneServer{records: map[string][]string{
		"a.example.com. CNAME": {"b.example.com."}, "a.example.com. TXT": {proof1 + "|" + proof2},
		"a.example.com. NS": {"ns1.example.com."}, "a.example.com. A": {"192.0.2.7"}, "a.example.com. AAAA": {"2001:db8::1"},
	}}
	kinds := []dnsmessage.Type{dnsmessage.TypeCNAME, dnsmessage.TypeTXT, dnsmessage.TypeNS, dnsmessage.TypeA, dnsmessage.TypeAAAA}
	for i, kind := range kinds {
		m, _, _, err := question("a.example.com", kind)
		if err != nil {
			f.Fatal(err)
		}
		m[0], m[1] = 0, 7
		f.Add(byte(i), s.answer(m, true)[0])
	}
	f.Fuzz(func(t *testing.T, which byte, message []byte) {
		if len(message) > 65535 {
			return
		}
		_, _, q, err := question("a.example.com", kinds[int(which)%len(kinds)])
		if err != nil {
			t.Fatal(err)
		}
		a, cut, ok := read(message, 7, q)
		if !ok && (len(a.names)+len(a.addresses)+len(a.values) > 0 || cut) || cut && len(a.names)+len(a.addresses)+len(a.values) > 0 {
			t.Error("an answer that is not one, or was cut, still said something")
		}
		if ok && binary.BigEndian.Uint16(message) != 7 {
			t.Error("an answer to another question was read")
		}
		// A record takes 11 bytes at least.
		if n := len(a.names) + len(a.addresses) + len(a.values); n > len(message)/11 {
			t.Errorf("%d records came out of %d bytes", n, len(message))
		}
	})
}
