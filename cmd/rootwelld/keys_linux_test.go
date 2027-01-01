//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/denyfirst/rootwell/internal/renewal"
	"github.com/denyfirst/rootwell/internal/vault"
)

var recoveryCodeLine = regexp.MustCompile(`RW1-[A-Z2-7-]+`)

// withRecord puts one record in the installed vault, to find again later.
func withRecord(t *testing.T, data, keyFile string) string {
	t.Helper()
	key, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(data, key)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	id := v.Index("note", "kept")
	if err := v.Update(func(tx *vault.Tx) error { return tx.Put("note", id, []byte("still here")) }); err != nil {
		t.Fatal(err)
	}
	return id
}

func readRecord(t *testing.T, data string, key []byte, id string) (string, error) {
	t.Helper()
	v, err := vault.Open(data, key)
	if err != nil {
		return "", err
	}
	defer v.Close()
	var got []byte
	err = v.View(func(tx *vault.Tx) error {
		var err error
		got, _, err = tx.Get("note", id)
		return err
	})
	return string(got), err
}

func TestLinuxKeyExportPrintsTheCodeOfTheKeyThatOpensTheVault(t *testing.T) {
	data, keyFile, _ := installed(t)
	key, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runOfflineCommand([]string{"key-export", data, keyFile}, ceremonySecrets(t), &out); err != nil {
		t.Fatal(err)
	}
	printed, err := vault.ParseRecoveryCode(recoveryCodeLine.FindString(out.String()))
	if err != nil || !bytes.Equal(printed, key) {
		t.Fatalf("key-export printed another key: %v", err)
	}
	v, err := vault.Open(data, key)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	out.Reset()
	if err := runOfflineCommand([]string{"key-export", data, keyFile}, ceremonySecrets(t), &out); err == nil || out.Len() != 0 {
		t.Fatalf("key-export beside a running rootwelld: %v %q", err, out.String())
	}
}

func TestLinuxKeyRotationNeedsSAVEDAndLeavesOnlyTheNewKey(t *testing.T) {
	data, keyFile, _ := installed(t)
	id := withRecord(t, data, keyFile)
	oldKey, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	asked := 0
	refusing := func(string) (string, error) {
		if asked++; asked < 3 {
			return "later", nil
		}
		return "", errors.New("the terminal is gone")
	}
	if err := runOfflineCommand([]string{"key-rotate", data, keyFile}, refusing, &out); err == nil || asked != 3 {
		t.Fatalf("a rotation went ahead without SAVED, or did not ask again: %v after %d", err, asked)
	}
	if got, err := readRecord(t, data, oldKey, id); err != nil || got != "still here" {
		t.Fatalf("a refused rotation changed the vault: %q %v", got, err)
	}
	if _, err := os.Lstat(keyFile + ".new"); !os.IsNotExist(err) {
		t.Fatal("a refused rotation left a new key file")
	}
	out.Reset()
	if err := runOfflineCommand([]string{"key-rotate", data, keyFile}, ceremonySecrets(t, "later", "saved"), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "nothing left in its file opens with the old one") {
		t.Fatalf("the rotation did not rewrite the file: %q", out.String())
	}
	newKey, err := vault.ReadKeyFile(keyFile)
	if err != nil || bytes.Equal(newKey, oldKey) {
		t.Fatalf("the key file was not replaced: %v", err)
	}
	printed, err := vault.ParseRecoveryCode(recoveryCodeLine.FindString(out.String()))
	if err != nil || !bytes.Equal(printed, newKey) {
		t.Fatalf("the printed code is not the new key: %v", err)
	}
	if _, err := readRecord(t, data, oldKey, id); err == nil {
		t.Fatal("the old key still opens the vault")
	}
	if got, err := readRecord(t, data, newKey, id); err != nil || got != "still here" {
		t.Fatalf("after rotation: %q %v", got, err)
	}
	if _, err := os.Lstat(keyFile + ".new"); !os.IsNotExist(err) {
		t.Fatal("the rotation left its new key file behind")
	}
	// A leftover from an interrupted rotation is named, never overwritten.
	if err := os.WriteFile(keyFile+".new", []byte("leftover"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err = runOfflineCommand([]string{"key-rotate", data, keyFile}, ceremonySecrets(t, "SAVED"), &out)
	if err == nil || !strings.Contains(err.Error(), keyFile+".new") || out.Len() != 0 {
		t.Fatalf("a leftover rotation file: %v %q", err, out.String())
	}
}

func TestLinuxRestoreWritesABackupOnlyIntoAnEmptyDirectoryAndOnlyIfItOpens(t *testing.T) {
	data, keyFile, _ := installed(t)
	id := withRecord(t, data, keyFile)
	key, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	code, err := vault.RecoveryCode(key)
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
	restore := func(dir, keyFile string, secrets ...string) error {
		var out bytes.Buffer
		return runOfflineCommand([]string{"restore", backup, dir, keyFile}, ceremonySecrets(t, secrets...), &out)
	}
	// Never over an installation.
	if err := restore(data, keyFile); err == nil {
		t.Fatal("restore wrote over a data directory in use")
	}
	// Another key keeps nothing.
	other := filepath.Join(ceremonyPrivateDir(t), "other.key")
	otherKey, _ := vault.NewInstanceKey()
	if err := vault.WriteKeyFile(other, otherKey); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(t.TempDir(), "restored")
	if err := restore(empty, other); err == nil {
		t.Fatal("a backup was kept under another key")
	}
	if entries, _ := os.ReadDir(empty); len(entries) != 0 {
		t.Fatalf("a refused restore left %d files", len(entries))
	}
	// The right key file.
	if err := restore(empty, keyFile); err != nil {
		t.Fatal(err)
	}
	if got, err := readRecord(t, empty, key, id); err != nil || got != "still here" {
		t.Fatalf("restored: %q %v", got, err)
	}
	// So too without a terminal, as install.sh --back runs it: there is nothing
	// to ask. Without the key file there is, so it makes nothing.
	byScript := filepath.Join(t.TempDir(), "by-script")
	var out, errs bytes.Buffer
	if code := offline([]string{"restore", backup, byScript, keyFile}, false, ceremonySecrets(t), &out, &errs); code != 0 || errs.Len() != 0 || !strings.Contains(out.String(), "Backup restored into ") {
		t.Fatalf("restore without a terminal: %d %q %q", code, out.String(), errs.String())
	}
	if got, err := readRecord(t, byScript, key, id); err != nil || got != "still here" {
		t.Fatalf("restored without a terminal: %q %v", got, err)
	}
	if strings.Contains(out.String(), "Renewals wait") {
		t.Fatal("renewals are said to wait where there are none")
	}
	// Where something renews by itself, the restored server waits for a person: the one
	// the backup is from may still run.
	renews, err := vault.Open(data, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := renews.Update(func(tx *vault.Tx) error { return tx.Put("delivery", renews.Index("delivery", "shop"), []byte("{}")) }); err != nil {
		t.Fatal(err)
	}
	later := filepath.Join(t.TempDir(), "rootwell-later.db")
	if f, err = os.Create(later); err != nil {
		t.Fatal(err)
	}
	if _, err := renews.Backup(f); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	_ = renews.Close()
	waits := filepath.Join(t.TempDir(), "waits")
	out.Reset()
	if code := offline([]string{"restore", later, waits, keyFile}, false, ceremonySecrets(t), &out, &errs); code != 0 || !strings.Contains(out.String(), "press “Go on with renewals” on the Renewals page") {
		t.Fatalf("restored with something that renews: %d %q %q", code, out.String(), errs.String())
	}
	if renews, err = vault.Open(waits, key); err != nil {
		t.Fatal(err)
	}
	var held bool
	if err := renews.View(func(tx *vault.Tx) (err error) { held, err = renewal.Held(renews, tx); return err }); err != nil || !held {
		t.Fatalf("a restored server renews at once: %v %v", held, err)
	}
	_ = renews.Close()
	unmade := filepath.Join(t.TempDir(), "unmade")
	if code := offline([]string{"restore", backup, unmade, keyFile + ".gone"}, false, ceremonySecrets(t), &out, &errs); code != 2 {
		t.Fatalf("restore without a terminal or a key file: %d %q", code, errs.String())
	}
	if _, err := os.Lstat(unmade); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restore without a terminal or a key file made the directory: %v", err)
	}
	// No key file: the recovery code restores the vault and the key file.
	again := filepath.Join(t.TempDir(), "again")
	lostKey := filepath.Join(ceremonyPrivateDir(t), "lost.key")
	if err := restore(again, lostKey, "RW1-NOT-A-CODE"); err == nil {
		t.Fatal("a wrong recovery code was taken")
	}
	if err := restore(again, lostKey, code); err != nil {
		t.Fatal(err)
	}
	rebuilt, err := vault.ReadKeyFile(lostKey)
	if err != nil || !bytes.Equal(rebuilt, key) {
		t.Fatalf("the key file was not rebuilt from the code: %v", err)
	}
	if got, err := readRecord(t, again, key, id); err != nil || got != "still here" {
		t.Fatalf("restored with the code: %q %v", got, err)
	}
}

func TestLinuxInitShowsNoCodeForAKeyDirectoryOthersCanRead(t *testing.T) {
	data := filepath.Join(ceremonyPrivateDir(t), "data")
	loose := t.TempDir()
	if err := os.Chmod(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := initialize(data, filepath.Join(loose, "instance.key"), strings.NewReader("SAVED\n"), &out); err == nil || out.Len() != 0 {
		t.Fatalf("init with a loose key directory: %v %q", err, out.String())
	}
	if _, err := os.Lstat(filepath.Join(loose, "instance.key")); !os.IsNotExist(err) {
		t.Fatal("a key file was written into a loose directory")
	}
}

// A rotation that reports an error may have moved the vault or not. The new
// key goes only when the old one opens the vault: one that does not open now,
// as when something else holds it, may be under either.
func TestLinuxARotationThatFailedNeverLosesTheKeyInUse(t *testing.T) {
	data, keyFile, _ := installed(t)
	old, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	next, err := vault.NewInstanceKey()
	if err != nil {
		t.Fatal(err)
	}
	pending := keyFile + ".new"
	settle := func() (error, bool) {
		t.Helper()
		if err := os.Remove(pending); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err := vault.WriteKeyFile(pending, next); err != nil {
			t.Fatal(err)
		}
		err := settleRotation(data, keyFile, pending, old, next)
		_, statErr := os.Lstat(pending)
		return err, statErr == nil
	}
	if err, kept := settle(); err == nil || !strings.Contains(err.Error(), "nothing was changed") || kept {
		t.Errorf("the vault stayed under the old key: %v, new key kept %v", err, kept)
	}
	v, err := vault.Open(data, old)
	if err != nil {
		t.Fatal(err)
	}
	if err, kept := settle(); err == nil || !strings.Contains(err.Error(), "both keys were kept") || !kept {
		t.Errorf("the vault is held: %v, new key kept %v", err, kept)
	}
	if err := v.Rotate(next); err != nil {
		t.Fatal(err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if err, kept := settle(); err != nil || !kept {
		t.Errorf("the vault moved: %v, new key kept %v", err, kept)
	}
}

// A vault file cut short or overwritten in part is named as damaged by every
// command that opens it, and the key file is never blamed.
func TestLinuxADamagedVaultIsNamedAndABackupOfItIsNotKept(t *testing.T) {
	data, keyFile, _ := installed(t)
	withRecord(t, data, keyFile)
	key, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	code, err := vault.RecoveryCode(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(data, "rootwell.db")
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var pages []int
	for at := 2 * os.Getpagesize(); at+16 <= len(whole); at += os.Getpagesize() {
		if whole[at+8] == 0x02 { // a page of records
			pages = append(pages, at)
		}
	}
	if len(pages) == 0 {
		t.Fatal("no page of records in the vault file")
	}
	noType := bytes.Clone(whole)
	for _, at := range pages {
		noType[at+8] = 0x40
	}
	for name, damaged := range map[string][]byte{
		"cut short":          whole[:2*os.Getpagesize()+100],
		"empty":              {},
		"a page overwritten": noType,
		"not a vault file":   bytes.Repeat([]byte("something else\n"), 3000),
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, damaged, 0o600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			for _, args := range [][]string{
				{"key-export", data, keyFile},
				{"key-rotate", data, keyFile},
				{"setup-code", data, keyFile},
				{"serving-names", data, keyFile},
				{"authority", data, keyFile},
				{"key-restore", data, filepath.Join(ceremonyPrivateDir(t), "lost.key")},
			} {
				err := runOfflineCommand(args, ceremonySecrets(t, code), &out)
				if err == nil || !strings.Contains(err.Error(), "rootwell.db is damaged") {
					t.Errorf("%s: %v", args[0], err)
				}
			}
			if err := serve(data, keyFile, "", nil); err == nil || !strings.Contains(err.Error(), "rootwell.db is damaged") {
				t.Errorf("serve: %v", err)
			}
			dir := filepath.Join(t.TempDir(), "restored")
			err := runOfflineCommand([]string{"restore", path, dir, keyFile}, ceremonySecrets(t), &out)
			if err == nil || !strings.Contains(err.Error(), "damaged") && !strings.Contains(err.Error(), "it is empty") {
				t.Errorf("restore: %v", err)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Errorf("a refused restore left %v: %v", entries, err)
			}
			if out.Len() != 0 {
				t.Errorf("printed %q", out.String())
			}
			if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, damaged) {
				t.Errorf("the damaged file was changed: %v", err)
			}
		})
	}
}
