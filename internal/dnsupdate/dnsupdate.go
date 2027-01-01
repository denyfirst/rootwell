// Package dnsupdate writes the records that prove a name at a DNS server of one's
// own, by dynamic updates (RFC 2136) signed with a key that the server lets do
// nothing else (ADR 0135).
//
// A server such as BIND or Knot DNS can limit a key to TXT records at names of its
// own choice. What a key may do cannot be asked, so internal/dnsplace finds out: the
// server looks at the rights of the key even when there is nothing to delete.
//
// Every message is signed with the key (TSIG, RFC 8945), and a change is made only when
// the answer says so and is signed too: whoever stands between can stop an update, and
// not make one or say that it was made. The key itself is never sent.
//
// Knot DNS says the same, unsigned, of a key it does not know and of one without a
// right. So a key is first asked to change nothing at all, which every key that the
// server knows may do, and which is answered with a signature.
package dnsupdate

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"hash"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/dnsplace"
	"github.com/denyfirst/rootwell/internal/netpolicy"
)

// Port is where a DNS server answers.
const Port = 53

const (
	// ttl is the time to live of a new record, so a proof that is gone is soon
	// forgotten.
	ttl = 60
	// fudge is how far two clocks may be apart, in seconds (RFC 8945, section 10).
	fudge = 300
	// maxAddresses bounds the addresses a server's name may have.
	maxAddresses = 16
)

// algorithms are those a key may be for. The older ones, with MD5 and SHA-1, are
// refused.
var algorithms = map[string]func() hash.Hash{"hmac-sha256": sha256.New, "hmac-sha384": sha512.New384, "hmac-sha512": sha512.New}

// Zone is a zone at a DNS server of one's own, and the key for it. It holds no secret.
type Zone struct {
	Server    string `json:"server"` // its name or address
	Name      string `json:"name"`
	Key       string `json:"key"`       // the key's name
	Algorithm string `json:"algorithm"` // the key's, such as hmac-sha256
}

// Valid reports whether z can be asked for.
func (z Zone) Valid() bool {
	return validServer(z.Server) && dnsname.Record(z.Name) && dnsname.Record(z.Key+".key") && algorithms[z.Algorithm] != nil
}

func validServer(server string) bool {
	if ip, err := netip.ParseAddr(server); err == nil {
		return netpolicy.Reachable(ip)
	}
	return dnsname.Certificate(server) && server[0] != '*'
}

// Inside reports whether server is an address Rootwell does not go to.
func Inside(server string) bool {
	ip, err := netip.ParseAddr(server)
	return err == nil && !netpolicy.Reachable(ip)
}

// readSecret reads a key's secret as every DNS server writes it, in base64.
func readSecret(secret string) ([]byte, error) {
	if len(secret) > 256 {
		return nil, dnsplace.ErrInput
	}
	raw, err := base64.StdEncoding.DecodeString(secret)
	if err != nil || len(raw) < 16 || len(raw) > 128 {
		return nil, dnsplace.ErrInput
	}
	return raw, nil
}

type client struct {
	at     Zone
	secret []byte
	known  bool // the server signed an answer for the key
	now    func() time.Time
	// patience bounds one update, from the first step to its answer.
	patience time.Duration
	// connect opens a connection to the server.
	connect func(ctx context.Context, server string) (net.Conn, error)
}

// New returns the place z, opened with the key's secret.
func New(z Zone, secret string) (*dnsplace.Place, error) { return NewAt(Port, z, secret, reach) }

// NewAt returns the place z of a server that answers at port and is reached by
// connect. Tests alone use it, for a server of their own; internal/architecture holds
// the program to New.
func NewAt(port uint16, z Zone, secret string, connect func(ctx context.Context, server string, port uint16) (net.Conn, error)) (*dnsplace.Place, error) {
	c, err := newClient(port, z, secret, connect)
	if err != nil {
		return nil, err
	}
	return dnsplace.Hold(c), nil
}

func newClient(port uint16, z Zone, secret string, connect func(ctx context.Context, server string, port uint16) (net.Conn, error)) (*client, error) {
	raw, err := readSecret(secret)
	if err != nil || !z.Valid() {
		return nil, dnsplace.ErrInput
	}
	return &client{at: z, secret: raw, now: time.Now, patience: 20 * time.Second, connect: func(ctx context.Context, server string) (net.Conn, error) {
		return connect(ctx, server, port)
	}}, nil
}

// reach connects to server.
func reach(ctx context.Context, server string, port uint16) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second} // so a dead address leaves time for the next
	return reachBy(ctx, server, port, net.DefaultResolver.LookupNetIP, d.DialContext)
}

// reachBy connects to server, which may stand in the network Rootwell is in, but not
// on this machine or where a cloud keeps its secrets, whatever its name leads to.
func reachBy(ctx context.Context, server string, port uint16, lookup func(context.Context, string, string) ([]netip.Addr, error),
	dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	var addresses []netip.Addr
	if ip, err := netip.ParseAddr(server); err == nil {
		addresses = []netip.Addr{ip}
	} else if addresses, err = lookup(ctx, "ip", server); err != nil || len(addresses) > maxAddresses {
		return nil, dnsplace.ErrDown
	}
	for _, ip := range addresses {
		if !netpolicy.Reachable(ip) {
			return nil, dnsplace.ErrAddress
		}
	}
	for _, ip := range addresses {
		if conn, err := dial(ctx, "tcp", netip.AddrPortFrom(ip.Unmap(), port).String()); err == nil {
			return conn, nil
		}
	}
	return nil, dnsplace.ErrDown
}

// Name is the zone's name, which the person gave.
func (c *client) Name(context.Context) (string, error) { return c.at.Name, nil }

// May asks to delete a record that is not there.
func (c *client) May(ctx context.Context, name, kind string) (bool, error) {
	if !c.known {
		if code, err := c.update(ctx, nil); err != nil || code != done {
			return false, c.failure(code, err)
		}
	}
	r := record{name: name, kind: typeA, class: classNone, data: []byte{192, 0, 2, 1}} // it belongs to nobody (RFC 5737)
	if kind == "TXT" {
		r.kind, r.data = typeTXT, text(dnsplace.Nobodys())
	}
	code, err := c.update(ctx, []record{r})
	if err == nil && (code == refused || code == badKey) {
		return false, nil
	}
	return err == nil && code == done, c.failure(code, err)
}

// Change sends all of it in one update, of which the server makes all or nothing. It
// names single values, so every other one stays.
func (c *client) Change(ctx context.Context, sets []dnsplace.Set, add bool) error {
	var all []record
	for _, s := range sets {
		for _, v := range s.Values {
			r := record{name: s.Record, kind: typeTXT, class: classNone, data: text(v)}
			if add {
				r.class, r.ttl = classIN, ttl
			}
			all = append(all, r)
		}
	}
	return c.failure(c.update(ctx, all))
}

// Codes of an answer (RFC 1035, RFC 2136, RFC 8945).
const (
	done    = 0
	failed  = 2
	refused = 5
	notAuth = 9
	notZone = 10
	badSig  = 16
	badKey  = 17
	badTime = 18
)

// failure names what the code of an answer means, when there is one.
func (c *client) failure(code int, err error) error {
	switch {
	case err != nil:
		return err
	case code == done:
		return nil
	case !c.known && (code == refused || code == badKey):
		return dnsplace.ErrKey // nothing says that the server knows it
	case code == refused, code == badKey, code == notZone:
		return dnsplace.ErrElsewhere
	case code == notAuth:
		return dnsplace.ErrNoZone
	case code == failed:
		return dnsplace.ErrDown
	}
	return dnsplace.ErrRefused // it takes no updates, or not this one
}

// update sends changes in one signed message and returns the code of the answer. It is
// done only when the answer was signed.
func (c *client) update(ctx context.Context, changes []record) (int, error) {
	asked := ctx
	ctx, cancel := context.WithTimeout(ctx, c.patience)
	defer cancel()
	var id [2]byte
	_, _ = rand.Read(id[:]) // never fails: Go stops the program first
	k := key{name: c.at.Key, algorithm: c.at.Algorithm, secret: c.secret}
	message, mac := k.sign(build(binary.BigEndian.Uint16(id[:]), c.at.Name, changes), c.now())

	conn, err := c.connect(ctx, c.at.Server)
	if err != nil {
		return 0, cmp.Or(asked.Err(), err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	answer, err := exchange(conn, message)
	if err != nil {
		return 0, cmp.Or(asked.Err(), dnsplace.ErrDown)
	}
	code, signed, err := k.read(answer, id, mac, c.now())
	c.known = c.known || signed
	return code, err
}

// exchange sends message over TCP and reads one answer.
func exchange(conn net.Conn, message []byte) ([]byte, error) {
	size := uint16(len(message)) // #nosec G115 -- a certificate has at most 25 names, of 300 bytes with their proof.
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, size), message...)); err != nil {
		return nil, err
	}
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return nil, err
	}
	answer := make([]byte, binary.BigEndian.Uint16(head[:]))
	_, err := io.ReadFull(conn, answer)
	return answer, err
}
