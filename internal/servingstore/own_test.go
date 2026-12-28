package servingstore

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/vault"
)

func TestTheChoiceOfACertificateIsKeptApartFromTheAuthority(t *testing.T) {
	v, _ := newVault(t)
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	first, _, err := Ensure(v, now)
	if err != nil {
		t.Fatal(err)
	}
	if own, ok, err := LoadOwn(v); err != nil || ok || own != (Own{}) {
		t.Fatalf("a new installation: %+v %v %v", own, ok, err)
	}
	if err := RemoveOwn(v); err != nil {
		t.Fatalf("removing nothing: %v", err)
	}
	fingerprint := strings.Repeat("AB:", 31) + "AB"
	for _, bad := range []Own{{}, {Name: "rootwell.example.com"}, {Fingerprint: fingerprint}, {Name: "localhost", Fingerprint: fingerprint},
		{Name: "Rootwell.example.com", Fingerprint: fingerprint}, {Name: "192.0.2.10", Fingerprint: fingerprint}, {Name: "rootwell.example.com", Fingerprint: "AB"}} {
		if err := SaveOwn(v, bad); !errors.Is(err, ErrRefused) {
			t.Errorf("%+v was kept: %v", bad, err)
		}
	}
	want := Own{Name: "rootwell.example.com", Fingerprint: fingerprint}
	if err := SaveOwn(v, want); err != nil {
		t.Fatal(err)
	}
	if own, ok, err := LoadOwn(v); err != nil || !ok || own != want {
		t.Fatalf("read back: %+v %v %v", own, ok, err)
	}
	// Neither touches the other.
	if s, err := Load(v); err != nil || s.Fingerprint() != first.Fingerprint() {
		t.Fatalf("the authority changed: %v", err)
	}
	if _, err := SetNames(v, []string{"rootwell.lan"}, now); err != nil {
		t.Fatal(err)
	}
	if own, ok, err := LoadOwn(v); err != nil || !ok || own != want {
		t.Fatalf("after new names: %+v %v %v", own, ok, err)
	}
	// Each name has one certificate: that one is refused, however it is written,
	// and the authority stays as it was.
	before, err := Load(v)
	if err != nil {
		t.Fatal(err)
	}
	for _, names := range [][]string{{"rootwell.example.com"}, {"rootwell.lan", "Rootwell.Example.com."}} {
		if _, err := SetNames(v, names, now); !errors.Is(err, ErrOwnThere) {
			t.Fatalf("%q: %v", names, err)
		}
	}
	if s, err := Load(v); err != nil || s.Fingerprint() != before.Fingerprint() {
		t.Fatalf("a refused name changed the authority: %v", err)
	}
	if _, err := SetNames(v, []string{"rootwell.lan", "other.example.com"}, now); err != nil {
		t.Fatalf("another name: %v", err)
	}
	if err := RemoveOwn(v); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := LoadOwn(v); err != nil || ok {
		t.Fatalf("after removing: %v %v", ok, err)
	}
	// A record that is not one is an error, never "no choice".
	for _, damaged := range []string{`{}`, `null`, `{"name":"rootwell.example.com"}`, `{"name":"localhost","fingerprint":"` + fingerprint + `"}`,
		`{"name":"rootwell.example.com","fingerprint":"` + fingerprint + `","key":"x"}`, `{"name":"rootwell.example.com","fingerprint":"` + fingerprint + `"}{}`} {
		if err := v.Update(func(tx *vault.Tx) error { return tx.Put(kindOwn, v.Index(kindOwn, "own"), []byte(damaged)) }); err != nil {
			t.Fatal(err)
		}
		if own, ok, err := LoadOwn(v); !errors.Is(err, ErrUnavailable) || ok || own != (Own{}) {
			t.Errorf("%s was read: %+v %v %v", damaged, own, ok, err)
		}
	}
}
