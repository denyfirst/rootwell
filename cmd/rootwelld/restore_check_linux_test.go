//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denyfirst/rootwell/internal/vault"
	bolt "go.etcd.io/bbolt"
)

func TestLinuxRestoreChecksEveryRecordAndSaysWhatComesBack(t *testing.T) {
	data, keyFile, _ := installed(t)
	id := withRecord(t, data, keyFile)
	key, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(data, key)
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "rootwell-backup.db")
	f, err := os.Create(backup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Backup(f); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	_ = v.Close()
	whole, err := os.ReadFile(backup)
	if err != nil {
		t.Fatal(err)
	}
	restore := func(from string) (string, string, error) {
		dir := filepath.Join(t.TempDir(), "restored")
		var out bytes.Buffer
		err := runOfflineCommand([]string{"restore", from, dir, keyFile}, ceremonySecrets(t), &out)
		return dir, out.String(), err
	}

	// The whole backup comes back, and the person is told what comes back
	// with it.
	dir, out, err := restore(backup)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := readRecord(t, dir, key, id); err != nil || got != "still here" {
		t.Fatalf("restored: %q %v", got, err)
	}
	if !strings.Contains(out, "Recovery codes used since then, and the phone of that time, work again") {
		t.Fatalf("the restore did not say what comes back: %q", out)
	}

	// One changed byte in one record: the vault opens with the key, but the
	// record does not, so nothing is kept.
	damaged := filepath.Join(t.TempDir(), "damaged.db")
	if err := os.WriteFile(damaged, whole, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := bolt.Open(damaged, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("records/note"))
		value := bytes.Clone(b.Get([]byte(id)))
		value[len(value)-10] ^= 0x01
		return b.Put([]byte(id), value)
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	dir, out, err = restore(damaged)
	if err == nil || !strings.Contains(err.Error(), "not every record in it does") {
		t.Fatalf("a backup with a damaged record: %v", err)
	}
	if out != "" {
		t.Fatalf("a refused restore printed %q", out)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("a refused restore left %d files", len(entries))
	}
}
