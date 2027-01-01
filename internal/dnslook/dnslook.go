// Package dnslook asks the DNS the four things a renewal has to know (ADR 0135):
// where the record that proves a name leads, which zone holds it, which servers hold
// that zone, and whether each of them shows the proof yet.
//
// Go's own resolver answers none of them well: it does not tell a CNAME whose
// target has no records from no CNAME, and that is what the first look at a name
// finds. So the questions are asked here, and the messages are read by the Go
// team's own reader.
//
// Nothing here decides anything on the word of an answer alone: a false one can
// make a proof fail, and the DNS key still writes nowhere but where it may.
package dnslook

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/netpolicy"
)

const (
	// maxResolvers is how many of the server's resolvers are asked, as many as
	// /etc/resolv.conf can name for every other program.
	maxResolvers = 3
	// maxLinks is how many CNAMEs are followed.
	maxLinks = 8
	// maxServers and maxAddresses bound the name servers of a zone that are asked,
	// and the addresses of each. No zone has more servers: 13 is what an answer held
	// when the DNS was made.
	maxServers   = 13
	maxAddresses = 4
	// maxTold is the size of an answer over UDP a question allows: what no path
	// has to cut (DNS Flag Day 2020).
	maxTold = 1232
	// oneQuestion bounds one question to one server.
	oneQuestion = 3 * time.Second
	// resolvConf names the server's resolvers.
	resolvConf    = "/etc/resolv.conf"
	maxResolvConf = 64 << 10
)

var (
	// ErrNoResolver is a server that names no resolver.
	ErrNoResolver = errors.New("dnslook: the server names no resolver")
	// ErrNoAnswer is a question nobody answered in a way that can be used.
	ErrNoAnswer = errors.New("dnslook: the DNS did not answer")
	// ErrLinks is a name whose CNAMEs go in a circle, are too many, or lead to a
	// name that cannot hold a record.
	ErrLinks = errors.New("dnslook: the CNAMEs of the name lead nowhere")
	// ErrNoZone is a name that no zone holds: nobody has registered it.
	ErrNoZone = errors.New("dnslook: no zone holds the name")
	// ErrInput is a name that is not asked for.
	ErrInput = errors.New("dnslook: invalid name")
)

// Asker asks the resolvers of the server Rootwell runs on, and name servers.
type Asker struct {
	resolvers []netip.AddrPort
	// port is where name servers answer: 53, and another in tests.
	port uint16
	// patience bounds one question to one server.
	patience time.Duration
	// reachable says which addresses of name servers are asked.
	reachable func(netip.Addr) bool
}

// New returns an Asker of the resolvers in /etc/resolv.conf. The file is read
// each time, since a server may move to another network.
func New() (*Asker, error) {
	f, err := os.Open(resolvConf)
	if err != nil {
		return nil, ErrNoResolver
	}
	defer f.Close()
	content, err := io.ReadAll(io.LimitReader(f, maxResolvConf))
	if err != nil {
		return nil, ErrNoResolver
	}
	resolvers := readResolvers(content)
	if len(resolvers) == 0 {
		return nil, ErrNoResolver
	}
	return &Asker{resolvers: resolvers, port: 53, patience: oneQuestion, reachable: public}, nil
}

// NewAt returns an Asker of one server, which stands for every resolver and name
// server. Tests alone use it; internal/architecture holds the program to New.
func NewAt(server netip.AddrPort) *Asker {
	return &Asker{resolvers: []netip.AddrPort{server}, port: server.Port(), patience: oneQuestion, reachable: func(netip.Addr) bool { return true }}
}

// readResolvers reads the resolvers a resolv.conf names.
func readResolvers(content []byte) []netip.AddrPort {
	var found []netip.AddrPort
	for line := range bytes.Lines(content) {
		fields := strings.Fields(string(line))
		if len(fields) < 2 || fields[0] != "nameserver" || len(found) == maxResolvers {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil || addr.IsUnspecified() || addr.IsMulticast() {
			continue
		}
		found = append(found, netip.AddrPortFrom(addr.Unmap(), 53))
	}
	return found
}

// shared is the range providers use between themselves and their customers.
var shared = netip.MustParsePrefix("100.64.0.0/10")

// public reports whether a is an address of the internet. A name server elsewhere
// is not one Let's Encrypt asks, and an answer must not lead a question into the
// network Rootwell stands in.
func public(a netip.Addr) bool {
	a = a.Unmap()
	return netpolicy.Reachable(a) && !a.IsPrivate() && !shared.Contains(a)
}

// answer is what an answer says of the question: its code, and the records of the
// name and type asked for.
type answer struct {
	code      dnsmessage.RCode
	names     []string // CNAME or NS, in small letters, without the last dot
	addresses []netip.Addr
	values    []string // TXT, the parts of each record joined
}

// question builds a question with an ID nobody outside can guess.
func question(name string, kind dnsmessage.Type) ([]byte, uint16, dnsmessage.Question, error) {
	fail := func() ([]byte, uint16, dnsmessage.Question, error) { return nil, 0, dnsmessage.Question{}, ErrInput }
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return fail()
	}
	q := dnsmessage.Question{Name: n, Type: kind, Class: dnsmessage.ClassINET}
	var raw [2]byte
	_, _ = rand.Read(raw[:]) // never fails: Go stops the program first
	id := binary.BigEndian.Uint16(raw[:])
	b := dnsmessage.NewBuilder(make([]byte, 0, 512), dnsmessage.Header{ID: id, RecursionDesired: true})
	var size dnsmessage.ResourceHeader
	if b.StartQuestions() != nil || b.Question(q) != nil || b.StartAdditionals() != nil ||
		size.SetEDNS0(maxTold, dnsmessage.RCodeSuccess, false) != nil || b.OPTResource(size, dnsmessage.OPTResource{}) != nil {
		return fail()
	}
	message, err := b.Finish()
	if err != nil {
		return fail()
	}
	return message, id, q, nil
}

// read reads the answer to q sent with id. cut says that it was too long for UDP.
// ok is false for a message that answers something else.
func read(message []byte, id uint16, q dnsmessage.Question) (a answer, cut, ok bool) {
	var p dnsmessage.Parser
	h, err := p.Start(message)
	if err != nil || h.ID != id || !h.Response || h.OpCode != 0 {
		return answer{}, false, false
	}
	asked, err := p.Question()
	if err != nil || asked.Type != q.Type || asked.Class != q.Class || plain(asked.Name) != plain(q.Name) || p.SkipAllQuestions() != nil {
		return answer{}, false, false
	}
	if h.Truncated {
		return answer{}, true, true
	}
	a.code = h.RCode
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return a, false, true
		}
		if err != nil {
			return answer{}, false, false
		}
		if rh.Type != q.Type || rh.Class != dnsmessage.ClassINET || plain(rh.Name) != plain(q.Name) {
			if p.SkipAnswer() != nil {
				return answer{}, false, false
			}
			continue
		}
		switch rh.Type {
		case dnsmessage.TypeCNAME:
			var r dnsmessage.CNAMEResource
			if r, err = p.CNAMEResource(); err == nil {
				a.names = append(a.names, plain(r.CNAME))
			}
		case dnsmessage.TypeNS:
			var r dnsmessage.NSResource
			if r, err = p.NSResource(); err == nil {
				a.names = append(a.names, plain(r.NS))
			}
		case dnsmessage.TypeA:
			var r dnsmessage.AResource
			if r, err = p.AResource(); err == nil {
				a.addresses = append(a.addresses, netip.AddrFrom4(r.A))
			}
		case dnsmessage.TypeAAAA:
			var r dnsmessage.AAAAResource
			if r, err = p.AAAAResource(); err == nil {
				a.addresses = append(a.addresses, netip.AddrFrom16(r.AAAA).Unmap())
			}
		case dnsmessage.TypeTXT:
			var r dnsmessage.TXTResource
			if r, err = p.TXTResource(); err == nil {
				a.values = append(a.values, strings.Join(r.TXT, ""))
			}
		default:
			err = p.SkipAnswer()
		}
		if err != nil {
			return answer{}, false, false
		}
	}
}

// plain is a name in small letters without its last dot.
func plain(n dnsmessage.Name) string {
	b := slices.Clone(n.Data[:n.Length])
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return strings.TrimSuffix(string(b), ".")
}

// ask asks one server, over UDP and again over TCP when the answer was cut.
func (k *Asker) ask(ctx context.Context, server netip.AddrPort, name string, kind dnsmessage.Type) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, k.patience)
	defer cancel()
	a, cut, err := askOver(ctx, "udp", server, name, kind)
	if err == nil && cut {
		a, cut, err = askOver(ctx, "tcp", server, name, kind)
	}
	if err != nil || cut {
		return answer{}, ErrNoAnswer
	}
	return a, nil
}

func askOver(ctx context.Context, network string, server netip.AddrPort, name string, kind dnsmessage.Type) (answer, bool, error) {
	message, id, q, err := question(name, kind)
	if err != nil {
		return answer{}, false, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, server.String())
	if err != nil {
		return answer{}, false, ErrNoAnswer
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if network == "tcp" {
		message = append(binary.BigEndian.AppendUint16(nil, uint16(len(message))), message...) // #nosec G115 -- a question is a few hundred bytes.
	}
	if _, err := conn.Write(message); err != nil {
		return answer{}, false, ErrNoAnswer
	}
	buf := make([]byte, 65535)
	for {
		var n int
		if network == "tcp" {
			var size [2]byte
			if _, err = io.ReadFull(conn, size[:]); err == nil {
				n = int(binary.BigEndian.Uint16(size[:]))
				_, err = io.ReadFull(conn, buf[:n])
			}
		} else {
			// The socket is tied to this server, so nobody else's answer comes in
			// but one that carries its address.
			n, err = conn.Read(buf)
		}
		if err != nil {
			return answer{}, false, ErrNoAnswer
		}
		if a, cut, ok := read(buf[:n], id, q); ok {
			return a, cut, nil
		}
		if network == "tcp" {
			return answer{}, false, ErrNoAnswer
		}
	}
}

// settled reports whether a says what there is, or that there is nothing, and not
// that the server cannot tell.
func settled(a answer) bool {
	return a.code == dnsmessage.RCodeSuccess || a.code == dnsmessage.RCodeNameError
}

// resolve asks the resolvers in turn, until one says what there is or that there
// is nothing.
func (k *Asker) resolve(ctx context.Context, name string, kind dnsmessage.Type) (answer, error) {
	for _, server := range k.resolvers {
		a, err := k.ask(ctx, server, name, kind)
		if ctx.Err() != nil {
			return answer{}, ctx.Err()
		}
		if err == nil && settled(a) {
			return a, nil
		}
	}
	return answer{}, ErrNoAnswer
}

// Follow returns where the CNAMEs of name lead, or name itself when it has none.
func (k *Asker) Follow(ctx context.Context, name string) (string, error) {
	if !dnsname.Record(name) {
		return "", ErrInput
	}
	for range maxLinks + 1 {
		a, err := k.resolve(ctx, name, dnsmessage.TypeCNAME)
		switch {
		case err != nil:
			return "", err
		case len(a.names) == 0:
			return name, nil
		case len(a.names) > 1 || !dnsname.Record(a.names[0]):
			return "", ErrLinks
		}
		name = a.names[0]
	}
	return "", ErrLinks // too many, or a circle
}

// Zone returns the zone that holds name, and the names of the servers it is at. What
// is only a zone of other people's names, such as com, is none.
func (k *Asker) Zone(ctx context.Context, name string) (string, []string, error) {
	if !dnsname.Record(name) {
		return "", nil, ErrInput
	}
	for zone := name; strings.Contains(zone, "."); _, zone, _ = strings.Cut(zone, ".") {
		a, err := k.resolve(ctx, zone, dnsmessage.TypeNS)
		if err != nil {
			return "", nil, err
		}
		servers := slices.DeleteFunc(dnsname.Sorted(a.names), func(s string) bool { return !dnsname.Record(s) })
		if len(servers) > 0 {
			return zone, servers[:min(len(servers), maxServers)], nil
		}
	}
	return "", nil, ErrNoZone
}

// Servers returns the addresses of each name server of zone. One that has none that can
// be asked is there without any: it is a server all the same, and nobody knows what it
// shows.
func (k *Asker) Servers(ctx context.Context, zone string) ([][]netip.AddrPort, error) {
	if !dnsname.Record(zone) {
		return nil, ErrInput
	}
	a, err := k.resolve(ctx, zone, dnsmessage.TypeNS)
	if err != nil {
		return nil, err
	}
	var servers [][]netip.AddrPort
	found := false
	for _, name := range dnsname.Sorted(a.names) {
		if len(servers) == maxServers {
			break
		}
		var addresses []netip.AddrPort
		for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			if !dnsname.Record(name) {
				break
			}
			got, err := k.resolve(ctx, name, kind)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if err != nil {
				continue
			}
			for _, address := range got.addresses {
				if k.reachable(address) && len(addresses) < maxAddresses {
					addresses = append(addresses, netip.AddrPortFrom(address, k.port))
				}
			}
		}
		servers = append(servers, addresses)
		found = found || len(addresses) > 0
	}
	if !found {
		return nil, ErrNoAnswer
	}
	return servers, nil
}

// Shown is what one look at a zone's name servers found.
type Shown struct {
	Servers  int // how many there are
	Answered int // how many said what they hold, at one of their addresses at least
	Shows    int // how many show the value there
}

// Everywhere reports whether every name server shows the value.
func (s Shown) Everywhere() bool { return s.Servers > 0 && s.Shows == s.Servers }

// Look asks each of servers, as Servers returned them, once whether it shows value
// at record. A server that nothing can be sent to, as where port 53 is closed to
// the outside, counts as one that did not answer.
func (k *Asker) Look(ctx context.Context, servers [][]netip.AddrPort, record, value string) (Shown, error) {
	if !dnsname.Record(record) || !dnsname.Proof(value) {
		return Shown{}, ErrInput
	}
	type found struct{ answered, shows bool }
	results := make(chan found, len(servers))
	for _, addresses := range servers {
		go func() {
			var f found
			for _, address := range addresses {
				a, err := k.ask(ctx, address, record, dnsmessage.TypeTXT)
				if err != nil || !settled(a) {
					continue
				}
				f.answered = true
				if f.shows = slices.Contains(a.values, value); f.shows {
					break
				}
			}
			results <- f
		}()
	}
	s := Shown{Servers: len(servers)}
	for range servers {
		f := <-results
		if f.answered {
			s.Answered++
		}
		if f.shows {
			s.Shows++
		}
	}
	return s, ctx.Err()
}
