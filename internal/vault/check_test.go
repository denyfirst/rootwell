package vault

import (
	"bytes"
	"errors"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func TestCheckOpensEveryRecordAndRefusesWhatRootwellNeverWrites(t *testing.T) {
	key := testKey(t)
	fill := func(t *testing.T) (*Store, string) {
		t.Helper()
		s, dir := newTestVault(t, key)
		put(t, s, "certificate", "a", "certificate-a")
		put(t, s, "note", "a", "note-a")
		put(t, s, "note", "b", "note-b")
		put(t, s, "note", "gone", "removed again")
		if err := s.Update(func(tx *Tx) error { return tx.Delete("note", "gone") }); err != nil {
			t.Fatal(err)
		}
		return s, dir
	}
	s, _ := fill(t)
	if err := s.Check(); err != nil {
		t.Fatalf("a whole vault: %v", err)
	}
	_ = s.Close()
	empty, _ := newTestVault(t, key)
	if err := empty.Check(); err != nil {
		t.Fatalf("an empty vault: %v", err)
	}
	_ = empty.Close()

	notes := []byte("records/note")
	for _, c := range []struct {
		name string
		edit func(tx *bolt.Tx) error
	}{
		{"one byte of one record changed", func(tx *bolt.Tx) error {
			b := tx.Bucket(notes)
			v := bytes.Clone(b.Get([]byte("b")))
			v[len(v)-10] ^= 0x01
			return b.Put([]byte("b"), v)
		}},
		{"a record moved to another ID", func(tx *bolt.Tx) error {
			b := tx.Bucket(notes)
			return b.Put([]byte("b"), bytes.Clone(b.Get([]byte("a"))))
		}},
		{"a record moved to another kind", func(tx *bolt.Tx) error {
			return tx.Bucket([]byte("records/certificate")).Put([]byte("b"), bytes.Clone(tx.Bucket(notes).Get([]byte("a"))))
		}},
		{"a record that is not sealed", func(tx *bolt.Tx) error {
			return tx.Bucket(notes).Put([]byte("c"), []byte(`{"v":1,"r":1}`))
		}},
		{"a record ID Rootwell never makes", func(tx *bolt.Tx) error {
			b := tx.Bucket(notes)
			return b.Put([]byte("../a"), bytes.Clone(b.Get([]byte("a"))))
		}},
		{"a kind Rootwell never names", func(tx *bolt.Tx) error {
			b, err := tx.CreateBucket([]byte("records/Note"))
			if err != nil {
				return err
			}
			return b.Put([]byte("a"), bytes.Clone(tx.Bucket(notes).Get([]byte("a"))))
		}},
		{"a bucket that is not the vault's", func(tx *bolt.Tx) error {
			_, err := tx.CreateBucket([]byte("extra"))
			return err
		}},
		{"a bucket inside a kind", func(tx *bolt.Tx) error {
			_, err := tx.Bucket(notes).CreateBucket([]byte("inner"))
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, dir := fill(t)
			_ = s.Close()
			s = rawEdit(t, dir, key, c.edit)
			defer s.Close()
			if err := s.Check(); !errors.Is(err, ErrRefused) {
				t.Fatalf("checked clean: %v", err)
			}
			// Check only looks: the records it did not refuse still open.
			if value, _, err := get(s, "certificate", "a"); err != nil || value != "certificate-a" {
				t.Fatalf("an untouched record: %q %v", value, err)
			}
		})
	}
}
