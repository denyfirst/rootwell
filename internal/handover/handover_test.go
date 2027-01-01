package handover

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

var fingerprint = strings.Repeat("AB:", 31) + "AB"

func good() Request {
	return Request{Version: Version, Do: Put, Place: "shop.example.com", Chain: [][]byte{{1}, {2}}, Key: []byte{3}, Was: []string{fingerprint}}
}

func shop() Place {
	return Place{Name: "shop.example.com", Names: []string{"*.example.com", "shop.example.com"}, Files: []string{"/etc/ssl/a.pem", "/etc/ssl/a.key"}, Program: "nginx", Looks: true,
		Certificate: fingerprint, Ends: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)}
}

func TestWhatIsSaidIsUnderstood(t *testing.T) {
	for _, q := range []Request{good(), {Version: Version, Do: List}} {
		var b bytes.Buffer
		if err := write(&b, q); err != nil {
			t.Fatal(err)
		}
		if got, err := ReadRequest(&b); err != nil || !reflect.DeepEqual(got, q) {
			t.Errorf("%+v is read as %+v, %v", q, got, err)
		}
	}
	for name, change := range map[string]func(*Request){
		"another version":      func(q *Request) { q.Version = 2 },
		"another wish":         func(q *Request) { q.Do = "remove" },
		"no wish":              func(q *Request) { q.Do = "" },
		"a list of a place":    func(q *Request) { q.Do = List },
		"no place":             func(q *Request) { q.Place = "" },
		"a path":               func(q *Request) { q.Place = "../../etc/shadow" },
		"no certificate":       func(q *Request) { q.Chain = nil },
		"an empty certificate": func(q *Request) { q.Chain = [][]byte{{1}, {}} },
		"too many certificates": func(q *Request) {
			q.Chain = make([][]byte, MaxChain+1)
			for i := range q.Chain {
				q.Chain[i] = []byte{1}
			}
		},
		"no key":                     func(q *Request) { q.Key = nil },
		"one before that is none":    func(q *Request) { q.Was = []string{"AB"} },
		"too many before":            func(q *Request) { q.Was = slices.Repeat(q.Was, MaxWas+1) },
		"a list after a certificate": func(q *Request) { *q = Request{Version: Version, Do: List, Was: q.Was} },
		"a list at a place":          func(q *Request) { *q = Request{Version: Version, Do: List, Place: q.Place} },
		"a list with a certificate":  func(q *Request) { *q = Request{Version: Version, Do: List, Chain: q.Chain} },
		"a list with a key":          func(q *Request) { *q = Request{Version: Version, Do: List, Key: q.Key} },
		"too much":                   func(q *Request) { q.Key = make([]byte, MaxRequest) },
	} {
		q := good()
		change(&q)
		var b bytes.Buffer
		if err := write(&b, q); err != nil {
			t.Fatal(err)
		}
		if got, err := ReadRequest(&b); !errors.Is(err, ErrMalformed) || !reflect.DeepEqual(got, Request{}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if _, err := Call(t.Context(), "/nowhere", q); name != "another version" && name != "too much" && !errors.Is(err, ErrMalformed) {
			t.Errorf("%s was asked for: %v", name, err)
		}
	}
	for _, said := range []string{"", "{}", "null", `{"version":1,"do":"list"} x`, `{"version":1,"do":"list","run":"id"}`, `[{"version":1,"do":"list"}]`, `{"version":1,"do":"list"`} {
		if _, err := ReadRequest(strings.NewReader(said)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: %v", said, err)
		}
	}
	if _, err := ReadRequest(strings.NewReader(`{"version":1,"do":"list"}` + "\n ")); err != nil {
		t.Errorf("a line after it: %v", err)
	}
}

// answering is a server that says what it says to every request.
func answering(t *testing.T, say func(net.Conn)) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("a unix socket there does not always say that the other side has said all; both sides run on Linux")
	}
	dir, err := os.MkdirTemp("", "h") // the path of a socket has to be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	at := filepath.Join(dir, "s")
	l, err := net.Listen("unix", at)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = ReadRequest(conn)
			say(conn)
			_ = conn.Close()
		}
	}()
	return at
}

func TestWhatComesBackIsHeldToItsForm(t *testing.T) {
	answer := func(change func(*Answer)) string {
		a := Answer{Version: Version, Result: Listed, Places: []Place{shop()}}
		change(&a)
		var b bytes.Buffer
		if err := write(&b, a); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	place := func(change func(*Place)) string { return answer(func(a *Answer) { change(&a.Places[0]) }) }
	for name, c := range map[string]struct {
		said string
		do   string
		good bool
	}{
		"places":                       {answer(func(*Answer) {}), List, true},
		"no places":                    {answer(func(a *Answer) { a.Places = nil }), List, true},
		"files that cannot be used":    {place(func(p *Place) { p.Certificate, p.Ends = "", time.Time{} }), List, true},
		"no program":                   {place(func(p *Place) { p.Program = "" }), List, true},
		"it was put there":             {answer(func(a *Answer) { a.Result, a.Places = Shown, nil }), Put, true},
		"it is not understood":         {answer(func(a *Answer) { a.Result, a.Places = Misunderstood, nil }), List, true},
		"places nobody asked for":      {answer(func(*Answer) {}), Put, false},
		"places beside a result":       {answer(func(a *Answer) { a.Result = Shown }), Put, false},
		"another version":              {answer(func(a *Answer) { a.Version = 2 }), List, false},
		"a result nobody knows":        {answer(func(a *Answer) { a.Result, a.Places = "fine", nil }), Put, false},
		"the same place twice":         {answer(func(a *Answer) { a.Places = append(a.Places, shop()) }), List, false},
		"too many places":              {answer(func(a *Answer) { a.Places = make([]Place, MaxPlaces+1) }), List, false},
		"a place without a name":       {place(func(p *Place) { p.Name = "" }), List, false},
		"a name of a website, no":      {place(func(p *Place) { p.Names = []string{"<b>"} }), List, false},
		"no names":                     {place(func(p *Place) { p.Names = nil }), List, false},
		"too many names":               {place(func(p *Place) { p.Names = strings.Split(strings.Repeat("a,", MaxNames)+"a", ",") }), List, false},
		"no files":                     {place(func(p *Place) { p.Files = nil }), List, false},
		"three files":                  {place(func(p *Place) { p.Files = []string{"a", "b", "c"} }), List, false},
		"a file with a line in it":     {place(func(p *Place) { p.Files = []string{"/etc/a\nb"} }), List, false},
		"a program that is no name":    {place(func(p *Place) { p.Program = "nginx\u202e" }), List, false},
		"a long name of a program":     {place(func(p *Place) { p.Program = strings.Repeat("a", 513) }), List, false},
		"a certificate without an end": {place(func(p *Place) { p.Ends = time.Time{} }), List, false},
		"an end without a certificate": {place(func(p *Place) { p.Certificate = "" }), List, false},
		"no fingerprint":               {place(func(p *Place) { p.Certificate = "AB" }), List, false},
		"no JSON":                      {"HTTP/1.1 400 Bad Request", List, false},
		"something more":               {`{"version":1,"result":"shown","key":"AAAA"}`, Put, false},
		"too much":                     {`{"version":1,"result":"shown"}` + strings.Repeat(" ", MaxAnswer), Put, false},
	} {
		at := answering(t, func(conn net.Conn) { _, _ = io.WriteString(conn, c.said) })
		q := good()
		if c.do == List {
			q = Request{Do: List}
		}
		a, err := Call(t.Context(), at, q)
		if c.good != (err == nil) || err != nil && (!errors.Is(err, ErrMalformed) || !reflect.DeepEqual(a, Answer{})) {
			t.Errorf("%s: %+v, %v", name, a, err)
		}
	}
}

func TestNobodyAnswers(t *testing.T) {
	if _, err := Call(t.Context(), filepath.Join(t.TempDir(), "socket"), good()); !errors.Is(err, ErrNobody) {
		t.Errorf("no socket: %v", err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Call(t.Context(), file, good()); !errors.Is(err, ErrNobody) {
		t.Errorf("a file: %v", err)
	}
	at := answering(t, func(net.Conn) {})
	for _, q := range []Request{good(), {Do: List}} {
		if a, err := Call(t.Context(), at, q); !errors.Is(err, ErrNoAnswer) || !reflect.DeepEqual(a, Answer{}) {
			t.Errorf("one that says nothing: %v, %v", a, err)
		}
	}
	stop := make(chan struct{})
	at = answering(t, func(net.Conn) { <-stop })
	defer close(stop)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, err := Call(ctx, at, good()); !errors.Is(err, context.DeadlineExceeded) || time.Since(began) > 10*time.Second {
		t.Errorf("one that never answers: %v after %v", err, time.Since(began))
	}
	cancel()
	if _, err := Call(ctx, at, good()); err == nil || errors.Is(err, ErrNobody) {
		t.Errorf("one who gave up: %v", err)
	}
}

func TestNames(t *testing.T) {
	for name, want := range map[string]bool{"a": true, "shop.example.com": true, "all.example.com-2": true, "0": true, strings.Repeat("a", 100): true,
		"": false, ".": false, "..": false, "a..b": false, ".a": false, "-a": false, "A": false, "a/b": false, `a\b`: false, "a b": false, "a_b": false, "ə": false, strings.Repeat("a", 101): false} {
		if ValidName(name) != want {
			t.Errorf("%q as a place: not %v", name, want)
		}
	}
	for name, want := range map[string]bool{"a": true, "shop.example.com": true, "*.example.com": true, "_a.example.com": true, "xn--a.com": true, strings.Repeat("a", 63) + ".com": true,
		"": false, "*": false, "*.": false, "*.*.com": false, "a.*.com": false, "A.com": false, "a..com": false, ".com": false, "com.": false, "-a.com": false, "a-.com": false, "a b": false,
		"a.com:443": false, "a/b": false, strings.Repeat("a", 64) + ".com": false, strings.Repeat("a.", 127) + "aa": false} {
		if ValidHost(name) != want {
			t.Errorf("%q as a website: not %v", name, want)
		}
	}
	c := &x509.Certificate{DNSNames: []string{"B.example.com", "a.example.com", "b.example.com", "not a name"}}
	if got := Names(c); !reflect.DeepEqual(got, []string{"a.example.com", "b.example.com"}) {
		t.Errorf("its names are %q", got)
	}
}

func FuzzRequest(f *testing.F) {
	f.Add([]byte(`{"version":1,"do":"put","place":"shop.example.com","chain":["AAAA"],"key":"AAAA"}`))
	f.Add([]byte(`{"version":1,"do":"list"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		q, err := ReadRequest(bytes.NewReader(data))
		if err != nil {
			return
		}
		var b bytes.Buffer
		if err := write(&b, q); err != nil {
			t.Fatal(err)
		}
		again, err := ReadRequest(&b)
		if err != nil || again.Do != q.Do || again.Place != q.Place || len(again.Chain) != len(q.Chain) || !bytes.Equal(again.Key, q.Key) || q.Place != "" && !ValidName(q.Place) {
			t.Errorf("%+v is read back as %+v, %v", q, again, err)
		}
	})
}
