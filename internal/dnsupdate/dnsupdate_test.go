package dnsupdate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/dnsplace"
)

func TestUpdateKeyIsHeldToProofs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for what, c := range map[string]struct {
		may          func(string, dnsmessage.Type) bool
		grants, zone error
	}{
		"proofs at the record": {proofsAt(shop), nil, nil},
		"another record":       {proofsAt("_acme-challenge.www.example.com"), nil, dnsplace.ErrElsewhere},
		"every text":           {func(_ string, kind dnsmessage.Type) bool { return kind == dnsmessage.TypeTXT }, dnsplace.ErrWide, dnsplace.ErrWide},
		"every address":        {func(_ string, kind dnsmessage.Type) bool { return kind == dnsmessage.TypeA }, dnsplace.ErrWide, dnsplace.ErrWide},
		"the whole record":     {func(name string, _ dnsmessage.Type) bool { return name == shop }, nil, dnsplace.ErrWide},
		"everything":           {func(string, dnsmessage.Type) bool { return true }, dnsplace.ErrWide, dnsplace.ErrWide},
		"nothing":              {proofsAt(), nil, dnsplace.ErrElsewhere},
	} {
		for _, knot := range []bool{false, true} {
			s, client := start(t, c.may)
			s.knot, s.records[shop+" TypeTXT"] = knot, []string{others}
			p := dnsplace.Hold(client)
			if grants, err := p.Grants(ctx); !errors.Is(err, c.grants) || err == nil && !slices.Equal(grants, []dnsplace.Grant{{Zone: zone}}) {
				t.Errorf("a key for %s (Knot: %v): %v %v", what, knot, grants, err)
			}
			if got, err := p.Zone(ctx, shop); !errors.Is(err, c.zone) || err == nil && got != zone {
				t.Errorf("a key for %s (Knot: %v) at the record: %q %v", what, knot, got, err)
			}
			if !slices.Equal(s.shown(shop), []string{others}) {
				t.Errorf("a key for %s: asking changed something: %q", what, s.shown(shop))
			}
		}
	}
}

func TestUpdatesChangeOnlyTheirOwnValues(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const second = "_acme-challenge.www.example.com"
	s, client := start(t, proofsAt(shop, second))
	s.records[shop+" TypeTXT"] = []string{others}
	p := dnsplace.Hold(client)
	for _, step := range []struct {
		do            func(context.Context, string, []dnsplace.Proof) error
		proofs        []dnsplace.Proof
		first, second []string
	}{
		{p.Add, []dnsplace.Proof{proof(shop, proof1), proof(second, proof1), proof(shop, proof2)}, []string{others, proof1, proof2}, []string{proof1}},
		{p.Add, []dnsplace.Proof{proof(shop, proof2)}, []string{others, proof1, proof2}, []string{proof1}},
		{p.Remove, []dnsplace.Proof{proof(shop, proof1), proof(second, proof2)}, []string{others, proof2}, []string{proof1}},
		{p.Remove, []dnsplace.Proof{proof(shop, proof1), proof(shop, proof2), proof(second, proof1)}, []string{others}, nil},
	} {
		before := s.updates
		if err := step.do(ctx, zone, step.proofs); err != nil {
			t.Fatal(err)
		}
		// The first asks what the key may do too, and there is one update for all of them.
		if n := s.updates - before; n != 1 && before != 0 {
			t.Errorf("%d updates for %v", n, step.proofs)
		}
		if first, second := s.shown(shop), s.shown(second); !slices.Equal(first, step.first) || !slices.Equal(second, step.second) {
			t.Errorf("after %v there is %q and %q", step.proofs, first, second)
		}
	}
	var many []dnsplace.Set
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63)
	for i := range dnsname.MaxNames {
		many = append(many, dnsplace.Set{Record: fmt.Sprintf("_acme-challenge.n%d.%s.example.com", i, long), Values: []string{proof1}})
	}
	s.may = func(string, dnsmessage.Type) bool { return true }
	if err := client.Change(ctx, many, true); err != nil || len(s.shown(many[24].Record)) != 1 {
		t.Errorf("the longest names a certificate can have: %v", err)
	}
	if name, err := client.Name(ctx); name != zone || err != nil {
		t.Errorf("the zone: %q %v", name, err)
	}
}

// Whoever stands between the two may stop an answer, and not make one: whatever they
// change, it does not say that something was done.
func TestAnAnswerNobodySignedSaysNothing(t *testing.T) {
	t.Parallel()
	ctx, now := context.Background(), time.Unix(1_800_000_000, 0)
	sets := []dnsplace.Set{{Record: shop, Values: []string{proof1}}}
	s, client := start(t, proofsAt(shop))
	s.now, client.now = func() time.Time { return now }, func() time.Time { return now }
	var length int
	s.on(func(b []byte) []byte { length = len(b); return b })
	if err := client.Change(ctx, sets, true); err != nil || !client.known {
		t.Fatal(err)
	}
	for at := range length {
		for name, f := range map[string]func([]byte) []byte{
			"a bit":     func(b []byte) []byte { b[at] ^= 1; return b },
			"high bits": func(b []byte) []byte { b[at] ^= 0xc0; return b },
			"an end":    func(b []byte) []byte { return b[:at] },
		} {
			s.on(f)
			client.known = false
			if err := client.Change(ctx, sets, true); err == nil || client.known {
				t.Errorf("%s of the answer was changed at %d, and it counts", name, at)
			}
		}
	}
	k := key{name: good.Key, algorithm: good.Algorithm, secret: shared}
	id := [2]byte{7, 9}
	base := slices.Concat(id[:], []byte{0xa8, 0, 0, 1, 0, 0, 0, 0, 0, 0}, wire(zone), []byte{0, 6, 0, 1})
	mac, stamp := []byte("the signature of the question"), uint64(now.Unix())
	head := func(b []byte, flags uint16) []byte {
		b = bytes.Clone(b)
		binary.BigEndian.PutUint16(b[2:], flags)
		return b
	}
	sealed := func(b []byte, at uint64, code uint16) []byte {
		return seal(b, tsig(mac, b, at, 300, code, nil), id[:], at, 300, code, nil)
	}
	count := func(b []byte, section int, n byte) []byte { b = bytes.Clone(b); b[4+2*section+1] = n; return b }
	extra := slices.Concat(wire("a.example.com"), []byte{0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1})
	for what, c := range map[string]struct {
		answer []byte
		want   string
	}{
		"done":                            {sealed(base, stamp, 0), "0 true <nil>"},
		"refused":                         {sealed(head(base, 0xa805), stamp, 0), "5 true <nil>"},
		"done, with a record beside it":   {sealed(append(count(base, 3, 1), extra...), stamp, 0), "0 true <nil>"},
		"done, five minutes ago":          {sealed(base, stamp-300, 0), "0 true <nil>"},
		"done, longer ago":                {sealed(base, stamp-301, 0), "0 false " + dnsplace.ErrClock.Error()},
		"done, later than now":            {sealed(base, stamp+301, 0), "0 false " + dnsplace.ErrClock.Error()},
		"a time that is none":             {sealed(base, 1<<48-1, 0), "0 false " + dnsplace.ErrClock.Error()},
		"another clock":                   {sealed(head(base, 0xa809), stamp, 18), "0 false " + dnsplace.ErrClock.Error()},
		"signed, and yet a fault of it":   {sealed(head(base, 0xa809), stamp, 22), "0 false " + dnsplace.ErrKey.Error()},
		"done, unsigned":                  {base, "0 false " + dnsplace.ErrAnswer.Error()},
		"done, with an empty signature":   {seal(base, nil, id[:], stamp, 300, 0, nil), "0 false " + dnsplace.ErrAnswer.Error()},
		"refused, unsigned":               {head(base, 0xa805), "5 false <nil>"},
		"not here, unsigned":              {head(base, 0xa809), "9 false <nil>"},
		"a fault, unsigned":               {head(base, 0xa802), "0 false " + dnsplace.ErrAnswer.Error()},
		"an unknown key":                  {seal(head(base, 0xa809), nil, id[:], stamp, 300, 17, nil), "17 false <nil>"},
		"a wrong secret":                  {seal(head(base, 0xa809), nil, id[:], stamp, 300, 16, nil), "0 false " + dnsplace.ErrKey.Error()},
		"an unknown key, and yet done":    {seal(base, nil, id[:], stamp, 300, 17, nil), "0 false " + dnsplace.ErrAnswer.Error()},
		"a clock, unsigned":               {seal(head(base, 0xa809), nil, id[:], stamp, 300, 18, nil), "0 false " + dnsplace.ErrAnswer.Error()},
		"no answer but a question":        {sealed(head(base, 0x2800), stamp, 0), "0 false " + dnsplace.ErrAnswer.Error()},
		"an answer to another question":   {sealed(head(base, 0x8000), stamp, 0), "0 false " + dnsplace.ErrAnswer.Error()},
		"another number":                  {sealed(append([]byte{7, 8}, base[2:]...), stamp, 0), "0 false " + dnsplace.ErrAnswer.Error()},
		"another number in the signature": {seal(base, tsig(mac, base, stamp, 300, 0, nil), []byte{7, 8}, stamp, 300, 0, nil), "0 false " + dnsplace.ErrAnswer.Error()},
		"signed for another question":     {seal(base, tsig([]byte("another"), base, stamp, 300, 0, nil), id[:], stamp, 300, 0, nil), "0 false " + dnsplace.ErrAnswer.Error()},
		"a signature that is cut":         {seal(base, tsig(mac, base, stamp, 300, 0, nil)[:16], id[:], stamp, 300, 0, nil), "0 false " + dnsplace.ErrAnswer.Error()},
		"something after it":              {append(sealed(base, stamp, 0), 0), "0 false " + dnsplace.ErrAnswer.Error()},
		"a record after the signature":    {count(append(sealed(base, stamp, 0), extra...), 3, 2), "0 false " + dnsplace.ErrAnswer.Error()},
		"a signature among the answers":   {count(count(sealed(base, stamp, 0), 3, 0), 1, 1), "0 false " + dnsplace.ErrAnswer.Error()},
		"more records than there are":     {count(sealed(base, stamp, 0), 1, 200), "0 false " + dnsplace.ErrAnswer.Error()},
		"more zones than there are":       {count(sealed(base, stamp, 0), 0, 200), "0 false " + dnsplace.ErrAnswer.Error()},
		"nothing":                         {nil, "0 false " + dnsplace.ErrAnswer.Error()},
	} {
		code, signed, err := k.read(c.answer, id, mac, now)
		if got := reads(t, code, signed, err); got != c.want {
			t.Errorf("%s: %s, not %s", what, got, c.want)
		}
	}
}

func TestUpdateNamesAreReadAndEnd(t *testing.T) {
	t.Parallel()
	b := slices.Concat([]byte("0123"), wire("ns1.example.com"), []byte{3, 'W', 'w', 'W', 0xc0, 8}, []byte{0xc0, 21}, []byte{0xc0, 29}, []byte{0x40, 'a', 0},
		[]byte{63}, bytes.Repeat([]byte{'a'}, 62), bytes.Repeat(append([]byte{63}, bytes.Repeat([]byte{'a'}, 63)...), 4), []byte{0})
	for at, want := range map[int]struct {
		name string
		next int
	}{
		4: {"ns1.example.com", 21}, 8: {"example.com", 21}, 20: {"", 21},
		21: {"www.example.com", 27}, 27: {"www.example.com", 29}, // it goes on further back, and then further back again
	} {
		w := walk{b: b, at: at}
		if got := w.name(); got != want.name || w.at != want.next || w.bad {
			t.Errorf("at %d: %q, then %d, %v", at, got, w.at, w.bad)
		}
	}
	for what, c := range map[string]struct {
		b  []byte
		at int
	}{
		"itself":             {b, 29},
		"further on":         {[]byte{0xc0, 2, 0}, 0},
		"a kind there is no": {b, 31},
		"too long":           {b, 34 + 63},
		"cut":                {[]byte{3, 'a'}, 0},
		"cut before it":      {[]byte{0xc0}, 0},
		"no end":             {[]byte{1, 'a'}, 0},
		"past the end":       {b, len(b)},
	} {
		w := walk{b: c.b, at: c.at}
		if got := w.name(); got != "" || !w.bad {
			t.Errorf("%s: %q", what, got)
		}
		if w.uint16() != 0 || w.take(0) != nil {
			t.Errorf("%s: read on", what)
		}
	}
	// 253 letters and dots are a name, and one more is none.
	for n, ok := range map[int]bool{61: true, 62: false} {
		long := strings.Join([]string{strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", n)}, ".")
		w := walk{b: wire(long)}
		if got := w.name(); (got == long) != ok || w.bad == ok {
			t.Errorf("a name of %d: %v", len(long), w.bad)
		}
	}
}

func TestUpdateRefusalsAndFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	sets := []dnsplace.Set{{Record: shop, Values: []string{proof1}}}
	// A key that is wrong, a clock, and a zone that is not here.
	for _, knot := range []bool{false, true} {
		s, client := start(t, proofsAt(shop))
		s.knot, client.secret = knot, []byte("another secret of thirty-two byte")
		if _, err := client.May(ctx, shop, "TXT"); !errors.Is(err, dnsplace.ErrKey) {
			t.Errorf("a wrong secret (Knot: %v): %v", knot, err)
		}
		// An unknown key is not one without a right, though Knot DNS says the same of both.
		client.secret, s.strange = shared, true
		if may, err := client.May(ctx, shop, "TXT"); may || !errors.Is(err, dnsplace.ErrKey) {
			t.Errorf("an unknown key (Knot: %v): %v %v", knot, may, err)
		}
		if _, err := dnsplace.Hold(client).Grants(ctx); !errors.Is(err, dnsplace.ErrKey) {
			t.Errorf("an unknown key (Knot: %v) is kept: %v", knot, err)
		}
		s.strange, client.now = false, func() time.Time { return time.Now().Add(-301 * time.Second) }
		if _, err := client.May(ctx, shop, "TXT"); !errors.Is(err, dnsplace.ErrClock) {
			t.Errorf("a clock that is late (Knot: %v): %v", knot, err)
		}
		client.now, s.zone = time.Now, "example.org"
		if _, err := client.May(ctx, shop, "TXT"); !errors.Is(err, dnsplace.ErrNoZone) {
			t.Errorf("another zone (Knot: %v): %v", knot, err)
		}
	}
	// The same words of a server mean something else once it signed an answer: then it
	// knows the key.
	for _, c := range []struct {
		code       int
		err        error
		known, not error
	}{
		{done, nil, nil, nil},
		{refused, nil, dnsplace.ErrElsewhere, dnsplace.ErrKey},
		{badKey, nil, dnsplace.ErrElsewhere, dnsplace.ErrKey},
		{notZone, nil, dnsplace.ErrElsewhere, dnsplace.ErrElsewhere},
		{notAuth, nil, dnsplace.ErrNoZone, dnsplace.ErrNoZone},
		{failed, nil, dnsplace.ErrDown, dnsplace.ErrDown},
		{4, nil, dnsplace.ErrRefused, dnsplace.ErrRefused},
		{0, dnsplace.ErrDown, dnsplace.ErrDown, dnsplace.ErrDown},
	} {
		if err := (&client{known: true}).failure(c.code, c.err); !errors.Is(err, c.known) {
			t.Errorf("%d to a key it knows: %v", c.code, err)
		}
		if err := (&client{}).failure(c.code, c.err); !errors.Is(err, c.not) {
			t.Errorf("%d to a key nobody spoke for: %v", c.code, err)
		}
	}
	// A server that refuses without a signature, once it signed one.
	s, client := start(t, proofsAt(shop))
	s.knot = true
	if may, err := client.May(ctx, "www.example.com", "TXT"); may || err != nil {
		t.Errorf("no right: %v %v", may, err)
	}
	if err := client.Change(ctx, []dnsplace.Set{{Record: "www.example.com", Values: []string{proof1}}}, true); !errors.Is(err, dnsplace.ErrElsewhere) {
		t.Errorf("no right: %v", err)
	}
	s.on(func(b []byte) []byte { return nil })
	if may, err := client.May(ctx, shop, "TXT"); may || !errors.Is(err, dnsplace.ErrAnswer) {
		t.Errorf("an answer of nothing: %v %v", may, err)
	}

	// Out of reach, silent, cut, and stopped.
	connect := func(f func(net.Conn)) func(context.Context, string) (net.Conn, error) {
		return func(context.Context, string) (net.Conn, error) {
			ours, theirs := net.Pipe()
			go f(ours)
			return theirs, nil
		}
	}
	client.patience = 50 * time.Millisecond
	for what, f := range map[string]func(net.Conn){
		"silent":      func(c net.Conn) { _, _ = io.Copy(io.Discard, c) },
		"not reading": func(net.Conn) {},
		"gone":        func(c net.Conn) { _ = c.Close() },
		"cut":         func(c net.Conn) { _, _ = c.Read(make([]byte, 1<<16)); _, _ = c.Write([]byte{0, 9, 1}); _ = c.Close() },
		"half and half": func(c net.Conn) {
			_, _ = c.Read(make([]byte, 1<<16))
			_, _ = c.Write([]byte{0, 9, 1})
			_, _ = io.Copy(io.Discard, c)
		},
	} {
		client.connect = connect(f)
		if err := client.Change(ctx, sets, true); !errors.Is(err, dnsplace.ErrDown) {
			t.Errorf("a server that is %s: %v", what, err)
		}
	}
	client.patience = time.Minute
	stopped, stop := context.WithCancel(ctx)
	client.connect = connect(func(c net.Conn) { _, _ = c.Read(make([]byte, 1<<16)); stop() })
	if err := client.Change(stopped, sets, true); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped on the way: %v", err)
	}
	client.connect = func(context.Context, string) (net.Conn, error) { return nil, dnsplace.ErrDown }
	if err := client.Change(stopped, sets, true); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped before: %v", err)
	}
	if err := client.Change(ctx, sets, true); !errors.Is(err, dnsplace.ErrDown) {
		t.Errorf("out of reach: %v", err)
	}
}

func TestUpdatesGoToServersOneMayReach(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	addresses := func(all ...string) []netip.Addr {
		var out []netip.Addr
		for _, a := range all {
			out = append(out, netip.MustParseAddr(a))
		}
		return out
	}
	many := slices.Repeat(addresses("10.0.0.1"), maxAddresses)
	for what, c := range map[string]struct {
		server string
		found  []netip.Addr
		err    error
		dead   string // an address that does not answer
		tried  []string
		want   error
	}{
		"an address":                 {"10.0.0.53", nil, nil, "", []string{"10.0.0.53:53"}, nil},
		"an address of the new kind": {"2001:4860:4860::8888", nil, nil, "", []string{"[2001:4860:4860::8888]:53"}, nil},
		"a name":                     {"ns1.example.com", addresses("192.168.1.53", "8.8.8.8"), nil, "", []string{"192.168.1.53:53"}, nil},
		"the first is dead":          {"ns1.example.com", addresses("192.168.1.53", "8.8.8.8"), nil, "192.168.1.53:53", []string{"192.168.1.53:53", "8.8.8.8:53"}, nil},
		"all are dead":               {"ns1.example.com", addresses("192.168.1.53"), nil, "192.168.1.53:53", []string{"192.168.1.53:53"}, dnsplace.ErrDown},
		"in the old in the new":      {"ns1.example.com", addresses("::ffff:192.168.1.53"), nil, "", []string{"192.168.1.53:53"}, nil},
		"this machine":               {"127.0.0.1", nil, nil, "", nil, dnsplace.ErrAddress},
		"a name for this machine":    {"ns1.example.com", addresses("127.0.0.1"), nil, "", nil, dnsplace.ErrAddress},
		"also this machine":          {"ns1.example.com", addresses("8.8.8.8", "::1"), nil, "", nil, dnsplace.ErrAddress},
		"where a cloud has secrets":  {"ns1.example.com", addresses("169.254.169.254"), nil, "", nil, dnsplace.ErrAddress},
		"no such name":               {"ns1.example.com", nil, errors.New("no such host"), "", nil, dnsplace.ErrDown},
		"no address":                 {"ns1.example.com", nil, nil, "", nil, dnsplace.ErrDown},
		"as many as may be":          {"ns1.example.com", many, nil, "", []string{"10.0.0.1:53"}, nil},
		"too many":                   {"ns1.example.com", append(many, many[0]), nil, "", nil, dnsplace.ErrDown},
	} {
		var tried []string
		conn, err := reachBy(ctx, c.server, Port, func(_ context.Context, network, name string) ([]netip.Addr, error) {
			if network != "ip" || name != c.server {
				t.Errorf("%s: asked was for %s %s", what, network, name)
			}
			return c.found, c.err
		}, func(_ context.Context, network, address string) (net.Conn, error) {
			tried = append(tried, address)
			if network != "tcp" || address == c.dead {
				return nil, errors.New("dead")
			}
			one, _ := net.Pipe()
			return one, nil
		})
		if !errors.Is(err, c.want) || (conn == nil) != (err != nil) || !slices.Equal(tried, c.tried) {
			t.Errorf("%s: %v after %q", what, err, tried)
		}
	}
	if _, err := reach(ctx, "127.0.0.1", Port); !errors.Is(err, dnsplace.ErrAddress) {
		t.Errorf("this machine: %v", err)
	}
	for server, want := range map[string]bool{"127.0.0.1": true, "::1": true, "169.254.169.254": true, "10.0.0.53": false, "8.8.8.8": false, "ns1.example.com": false} {
		if Inside(server) != want {
			t.Errorf("%s: %v", server, !want)
		}
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if _, err := reach(stopped, "10.0.0.53", Port); !errors.Is(err, dnsplace.ErrDown) {
		t.Errorf("after the stop: %v", err)
	}
}

func TestUpdatesTakeOnlyWhatTheyCanSend(t *testing.T) {
	t.Parallel()
	with := func(change func(*Zone)) Zone { z := good; change(&z); return z }
	for what, c := range map[string]struct {
		zone   Zone
		secret string
	}{
		"no server":             {with(func(z *Zone) { z.Server = "" }), secret},
		"a name of one word":    {with(func(z *Zone) { z.Server = "localhost" }), secret},
		"this machine":          {with(func(z *Zone) { z.Server = "127.0.0.1" }), secret},
		"this machine, anew":    {with(func(z *Zone) { z.Server = "::1" }), secret},
		"where a cloud answers": {with(func(z *Zone) { z.Server = "169.254.169.254" }), secret},
		"a way out":             {with(func(z *Zone) { z.Server = "fe80::1%eth0" }), secret},
		"a port":                {with(func(z *Zone) { z.Server = "ns1.example.com:53" }), secret},
		"a wildcard":            {with(func(z *Zone) { z.Server = "*.example.com" }), secret},
		"capitals":              {with(func(z *Zone) { z.Server = "NS1.example.com" }), secret},
		"no zone":               {with(func(z *Zone) { z.Name = "" }), secret},
		"a zone with a dot":     {with(func(z *Zone) { z.Name = "example.com." }), secret},
		"no key":                {with(func(z *Zone) { z.Key = "" }), secret},
		"a key with a space":    {with(func(z *Zone) { z.Key = "root well" }), secret},
		"a key too long":        {with(func(z *Zone) { z.Key = strings.Repeat("a", 64) }), secret},
		"no algorithm":          {with(func(z *Zone) { z.Algorithm = "" }), secret},
		"an old algorithm":      {with(func(z *Zone) { z.Algorithm = "hmac-md5.sig-alg.reg.int" }), secret},
		"one that is old too":   {with(func(z *Zone) { z.Algorithm = "hmac-sha1" }), secret},
		"no secret":             {good, ""},
		"no base64":             {good, "not a secret at all, but words"},
		"a short secret":        {good, base64.StdEncoding.EncodeToString(shared[:15])},
		"a long secret":         {good, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("a"), 129))},
		"a very long secret":    {good, strings.Repeat("aaaa", 100)},
	} {
		if p, err := New(c.zone, c.secret); !errors.Is(err, dnsplace.ErrInput) || p != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	for _, z := range []Zone{good, with(func(z *Zone) { z.Key = "one-word" }), with(func(z *Zone) { z.Server = "10.0.0.53" }), with(func(z *Zone) { z.Server = "2001:4860:4860::8888" }),
		with(func(z *Zone) { z.Algorithm = "hmac-sha384" }), with(func(z *Zone) { z.Algorithm = "hmac-sha512" })} {
		if p, err := New(z, secret); err != nil || p == nil {
			t.Errorf("%+v: %v", z, err)
		}
	}
	// Each algorithm signs with its own length.
	for algorithm, size := range map[string]int{"hmac-sha256": 32, "hmac-sha384": 48, "hmac-sha512": 64} {
		k := key{name: "a", algorithm: algorithm, secret: shared}
		message, mac := k.sign(build(1, zone, nil), time.Now())
		if len(mac) != size || !bytes.Contains(message, mac) || !bytes.Contains(message, wire(algorithm)) || bytes.Contains(message, shared) {
			t.Errorf("%s: a signature of %d bytes", algorithm, len(mac))
		}
	}
}

func FuzzUpdateAnswer(f *testing.F) {
	id, mac, now := [2]byte{7, 9}, []byte("the signature of the question"), time.Unix(1_800_000_000, 0)
	base := slices.Concat(id[:], []byte{0xa8, 0, 0, 1, 0, 0, 0, 0, 0, 0}, wire(zone), []byte{0, 6, 0, 1})
	f.Add(base)
	f.Add(seal(base, tsig(mac, base, uint64(now.Unix()), 300, 0, nil), id[:], uint64(now.Unix()), 300, 0, nil))
	f.Add(append(slices.Clone(base[:len(base)-4]), 0xc0, 12, 0, 6, 0, 1))
	// The key that is asked for is not the one of the seeds, so nothing here is signed.
	k := key{name: good.Key, algorithm: good.Algorithm, secret: []byte("another secret of thirty-two byte")}
	f.Fuzz(func(t *testing.T, answer []byte) {
		if code, signed, err := k.read(answer, id, mac, now); signed || err == nil && code != refused && code != notAuth && code != badKey {
			t.Errorf("%d %v %v", code, signed, err)
		}
	})
}
