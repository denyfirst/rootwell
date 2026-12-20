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
	// A kind whose last record was deleted keeps its empty bucket.
	last, _ := newTestVault(t, key)
	put(t, last, "note", "a", "the only one")
	if err := last.Update(func(tx *Tx) error { return tx.Delete("note", "a") }); err != nil {
		t.Fatal(err)
	}
	if err := last.Check(); err != nil {
		t.Fatalf("a vault whose last note is deleted: %v", err)
	}
	_ = last.Close()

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
		{"something beside the meta record", func(tx *bolt.Tx) error {
			return tx.Bucket(metaBucket).Put([]byte("planted"), []byte("anything at all"))
		}},
		{"a bucket beside the meta record", func(tx *bolt.Tx) error {
			_, err := tx.Bucket(metaBucket).CreateBucket([]byte("inner"))
			return err
		}},
		{"a record of a kind Rootwell does not know, made without the key", func(tx *bolt.Tx) error {
			b, err := tx.CreateBucket([]byte("records/not-a-rootwell-kind"))
			if err != nil {
				return err
			}
			return b.Put([]byte("a"), bytes.Clone(tx.Bucket(notes).Get([]byte("a"))))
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
