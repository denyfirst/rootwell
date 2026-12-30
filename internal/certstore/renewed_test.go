package certstore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/certificatepair"
	"github.com/denyfirst/rootwell/internal/publicinventory"
	"github.com/denyfirst/rootwell/internal/vault"
)

// got is a certificate as the engine has it: the chain and the key in DER.
type got struct {
	chain [][]byte
	key   []byte
	print string
}

func gotten(t *testing.T, life time.Duration, names ...string) got {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	c := issueKey(t, key.Public(), der, life, names...)
	out := got{key: der, print: c.fingerprint}
	for rest := c.certificate; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return out
		}
		out.chain = append(out.chain, b.Bytes)
	}
}

func renew(s *Store, v *vault.Store, g got, older string) (f string, err error) {
	err = v.Update(func(t *vault.Tx) error {
		f, err = s.Renewed(t, g.chain, slices.Clone(g.key), older)
		return err
	})
	return f, err
}

func TestACertificateRootwellGotTakesTheOldOnesPlace(t *testing.T) {
	s, v := newStore(t)
	old := issue(t, "shop.example.com")
	_, first, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	_, generation, err := s.Save(first, old.certificate, old.key, nil, "Ada", "web-1", old.fingerprint, false, "")
	if err != nil {
		t.Fatal(err)
	}
	next := gotten(t, 90*24*time.Hour, "shop.example.com")
	f, err := renew(s, v, next, old.fingerprint)
	if err != nil || f != next.print {
		t.Fatalf("%s %v", f, err)
	}
	all, now, err := s.List()
	was, is := find(all, old.fingerprint), find(all, f)
	if err != nil || was.ReplacedBy != f || is.Replaces != old.fingerprint || is.Owner != "Ada" || !slices.Equal(is.Locations, []string{"web-1"}) ||
		!is.HasPrivateKey || is.KeyStatus != "matched" || len(is.IssuerDER) != 1 || now != generation+1 {
		t.Errorf("the new one: %+v, the old one: %+v, %d %v", is, was, now, err)
	}
	if err := s.WithCertificate(now, f, func(_ publicinventory.Record, key []byte) error {
		if !slices.Equal(key, next.key) {
			t.Error("the key that was kept is another")
		}
		return nil
	}); err != nil {
		t.Error(err)
	}

	// The same one again, one whose place a person took, and one that is gone.
	if _, err := renew(s, v, next, f); !errors.Is(err, publicinventory.ErrDuplicate) {
		t.Errorf("twice: %v", err)
	}
	other := gotten(t, 90*24*time.Hour, "shop.example.com")
	if _, err := renew(s, v, other, old.fingerprint); !errors.Is(err, ErrReplaced) {
		t.Errorf("in the place of one that was replaced: %v", err)
	}
	if _, err := renew(s, v, other, other.print); !errors.Is(err, ErrReplaced) {
		t.Errorf("in the place of one that is gone: %v", err)
	}
	// Not without its own key, and not without a certificate.
	wrong := got{chain: other.chain, key: next.key}
	if _, err := renew(s, v, wrong, f); !errors.Is(err, certificatepair.ErrInvalid) {
		t.Errorf("with another one's key: %v", err)
	}
	if _, err := renew(s, v, got{key: other.key}, f); !errors.Is(err, certificatepair.ErrInvalid) {
		t.Errorf("no certificate: %v", err)
	}
	if _, err := renew(s, v, got{chain: other.chain}, f); !errors.Is(err, certificatepair.ErrInvalid) {
		t.Errorf("no key: %v", err)
	}
	if left, still, _ := s.List(); len(left) != 2 || still != now {
		t.Errorf("a refused one left %d certificates", len(left))
	}
	// A new one takes nobody's place.
	alone, err := renew(s, v, other, "")
	all, _, _ = s.List()
	if r := find(all, alone); err != nil || r.Replaces != "" || r.Owner != "" || !r.HasPrivateKey {
		t.Errorf("a first one: %+v %v", r, err)
	}
}

func TestOnlyWhatRootwellGotAndReplacedIsForgotten(t *testing.T) {
	s, v := newStore(t)
	day := 24 * time.Hour
	never := func(string) bool { return false }
	// A person's own, then four that Rootwell got: a chain of five.
	own := issue(t, "shop.example.com")
	_, first, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Save(first, own.certificate, own.key, nil, "", "", own.fingerprint, false, ""); err != nil {
		t.Fatal(err)
	}
	at := own.fingerprint
	var chain []string
	for i := range 4 {
		f, err := renew(s, v, gotten(t, time.Duration(i+1)*day, "shop.example.com"), at)
		if err != nil {
			t.Fatal(err)
		}
		chain, at = append(chain, f), f
	}
	there := func(want ...string) {
		t.Helper()
		all, _, err := s.List()
		if err != nil || len(all) != len(want) {
			t.Fatalf("%d are left, not %d: %v", len(all), len(want), err)
		}
		for i, f := range want {
			r := find(all, f)
			next := ""
			if i+1 < len(want) {
				next = want[i+1]
			}
			if r.Fingerprint != f || r.ReplacedBy != next {
				t.Errorf("%d leads to %q, not %q", i, r.ReplacedBy, next)
			}
		}
	}
	generation := func() uint64 {
		_, g, err := s.List()
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	before := generation()
	if n, err := s.ForgetEnded(time.Now(), never); n != 0 || err != nil || generation() != before {
		t.Errorf("nothing ended, and %d went: %v", n, err)
	}
	// Two in the middle ended, and the first of them stays because it is in use.
	inUse := func(f string) bool { return f == chain[0] }
	if n, err := s.ForgetEnded(time.Now().Add(day*5/2), inUse); n != 1 || err != nil || generation() != before+1 {
		t.Errorf("%d went: %v", n, err)
	}
	there(own.fingerprint, chain[0], chain[2], chain[3])
	if n, err := s.ForgetEnded(time.Now().Add(day*7/2), never); n != 2 || err != nil {
		t.Errorf("%d went: %v", n, err)
	}
	there(own.fingerprint, chain[3])
	// Neither a person's, nor the newest, however long ago it ended.
	if n, err := s.ForgetEnded(time.Now().Add(9999*day), never); n != 0 || err != nil {
		t.Errorf("%d went: %v", n, err)
	}
	there(own.fingerprint, chain[3])
	ids := 0
	if err := v.View(func(t *vault.Tx) error {
		all, err := t.IDs(kindKey)
		ids = len(all)
		return err
	}); err != nil || ids != 2 {
		t.Errorf("%d keys are left: %v", ids, err)
	}
}
