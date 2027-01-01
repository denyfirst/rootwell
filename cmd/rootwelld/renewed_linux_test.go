//go:build linux

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/alerts"
	"github.com/denyfirst/rootwell/internal/vault"
)

// renewed keeps next in the place of older as the renewals do: the certificate with its
// key, and the older one on the list of those that are not replaced everywhere yet.
func (l *ownLab) renewed(t *testing.T, next ownIssued, older string) {
	t.Helper()
	key, _ := pem.Decode(next.key)
	waits, err := json.Marshal(map[string]any{"certificate": older, "since": l.clock.now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.v.Update(func(tx *vault.Tx) error {
		if _, err := l.g.certificates.Renewed(tx, [][]byte{next.leaf.Raw, l.inter.Raw}, key.Bytes, older); err != nil {
			return err
		}
		return tx.Put("renewal-wait", l.v.Index("renewal-wait", older), waits)
	}); err != nil {
		t.Fatal(err)
	}
	l.generation++
}

// Rootwell shows its own renewed certificate by itself, and nobody is asked to install
// that one.
func TestLinuxRootwellsOwnCertificateRenewsWithNobody(t *testing.T) {
	l := newOwnLab(t)
	e := l.g.renewals
	first := l.issueEC(t, 30, ownName)
	l.save(t, first, first.key, "")
	l.mustChoose(t, ownName, first.fingerprint)
	server := l.issueEC(t, 20, "shop.example.com", "www.shop.example.com")
	l.save(t, server, server.key, "")
	replaced := l.issueEC(t, 50, "shop.example.com", "www.shop.example.com")
	l.save(t, replaced, replaced.key, server.fingerprint)

	about := func() map[string]alerts.Certificate {
		t.Helper()
		all, err := e.Alerts()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]alerts.Certificate{}
		for _, c := range all {
			out[c.Fingerprint] = c
		}
		return out
	}
	// Without a renewal alerts hear of every certificate nothing replaced, and of the one
	// Rootwell shows.
	by := func(a, b alerts.Certificate) int { return cmp.Compare(a.Fingerprint, b.Fingerprint) }
	records, _, err := l.g.certificates.List()
	if err != nil {
		t.Fatal(err)
	}
	var today []alerts.Certificate
	for _, r := range records {
		if c, ok := alerts.About(r); ok && (r.ReplacedBy == "" || l.g.showsOwn(r.Fingerprint)) {
			today = append(today, c)
		}
	}
	theirs, err := e.Alerts()
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(today, by)
	slices.SortFunc(theirs, by)
	a, _ := json.Marshal(today)
	b, _ := json.Marshal(theirs)
	if len(today) != 2 || string(a) != string(b) {
		t.Fatalf("alerts hear of\n%s\nand today of\n%s", b, a)
	}

	// Rootwell stopped between the write and its look: the old one is still shown.
	next := l.issueEC(t, 90, ownName)
	l.renewed(t, next, first.fingerprint)
	l.shows(t, ownName, first.leaf)
	if c := about()[first.fingerprint]; c.Automatic == nil || c.Automatic.Newer == nil || c.Automatic.Newer.Fingerprint != next.fingerprint || c.Automatic.Newer.Shown {
		t.Fatalf("before it looked: %+v", c.Automatic)
	}
	l.g.renewOwn(io.Discard)
	l.shows(t, ownName, next.leaf)
	if all := about(); len(all) != 2 || all[next.fingerprint].Automatic != nil {
		t.Fatalf("after it: %+v", all)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); e.Run(ctx, io.Discard) }()
	for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		s, err := e.State()
		if err != nil {
			t.Fatal(err)
		}
		if len(s.Waiting) == 0 {
			break
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("it waits: %+v", s.Waiting)
		}
	}
	stop()
	<-done

	// One with a name of something else as well has to be installed there.
	both := l.issueEC(t, 120, ownName, "files.example.com")
	l.save(t, both, both.key, next.fingerprint)
	last := l.issueEC(t, 150, ownName, "files.example.com")
	l.renewed(t, last, both.fingerprint)
	l.g.renewOwn(io.Discard)
	l.shows(t, ownName, last.leaf)
	c := about()[both.fingerprint]
	if c.Automatic == nil || c.Automatic.Newer == nil || c.Automatic.Newer.Fingerprint != last.fingerprint || !c.Automatic.Newer.Shown {
		t.Fatalf("a certificate for another name too: %+v", c.Automatic)
	}
	due := alerts.Due([]alerts.Certificate{c}, alerts.Sent{}, l.clock.now().Add(time.Hour))
	if _, text := alerts.Compose(due, alertLink(l.g.linkHost())); !strings.Contains(text, "Now it has to be installed on every other server that uses it: Rootwell's own pages show it already.\n") {
		t.Fatalf("the message:\n%s", text)
	}
}
