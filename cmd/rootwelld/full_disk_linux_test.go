//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denyfirst/rootwell/internal/vault"
)

// noRoom keeps the vault in dir from being written anew, as a full disk does:
// something that cannot be removed has the name of the new file.
func noRoom(t *testing.T, dir string) (room func()) {
	t.Helper()
	inTheWay := filepath.Join(dir, "rootwell.db.compact")
	if err := os.MkdirAll(filepath.Join(inTheWay, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.RemoveAll(inTheWay); err != nil {
			t.Fatal(err)
		}
	}
}

// recoveryCodeOf is the recovery code of the key in keyFile.
func recoveryCodeOf(t *testing.T, keyFile string) string {
	t.Helper()
	key, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	code, err := vault.RecoveryCode(key)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

const notAnew = "could not be written anew"

// A vault file that cannot be written anew on the way out takes nothing from
// what a command did. key-restore and restore used to end there without the
// key file, and key-export without the code.
func TestLinuxAFullDiskTakesNothingFromWhatACommandDid(t *testing.T) {
	data, keyFile, _ := installed(t)
	id := withRecord(t, data, keyFile)
	code := recoveryCodeOf(t, keyFile)
	key, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "backup.db")
	raw, err := os.ReadFile(filepath.Join(data, "rootwell.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backup, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	room := noRoom(t, data)

	var out bytes.Buffer
	if err := runOfflineCommand([]string{"key-export", data, keyFile}, ceremonySecrets(t), &out); err != nil || !strings.Contains(out.String(), code) || !strings.Contains(out.String(), notAnew) {
		t.Errorf("key-export: %v, code shown %v, said %v", err, strings.Contains(out.String(), code), strings.Contains(out.String(), notAnew))
	}

	out.Reset()
	lost := filepath.Join(ceremonyPrivateDir(t), "lost.key")
	if err := runOfflineCommand([]string{"key-restore", data, lost}, ceremonySecrets(t, code), &out); err != nil || !strings.Contains(out.String(), notAnew) {
		t.Errorf("key-restore: %v %q", err, out.String())
	}
	if got, err := vault.ReadKeyFile(lost); err != nil || !bytes.Equal(got, key) {
		t.Errorf("the key file from its code: %v", err)
	}

	out.Reset()
	restored, again := filepath.Join(t.TempDir(), "restored"), filepath.Join(ceremonyPrivateDir(t), "again.key")
	if err := runOfflineCommand([]string{"restore", backup, restored, again}, func(string) (string, error) {
		// The directory was seen to be empty; the disk fills up now.
		noRoom(t, restored)
		return code, nil
	}, &out); err != nil || !strings.Contains(out.String(), "Backup restored") || !strings.Contains(out.String(), notAnew) {
		t.Errorf("restore: %v %q", err, out.String())
	}
	if got, err := vault.ReadKeyFile(again); err != nil || !bytes.Equal(got, key) {
		t.Errorf("the key file after a restore: %v", err)
	}
	if _, err := readRecord(t, restored, key, id); err != nil {
		t.Errorf("the restored record: %v", err)
	}

	// With room it is written anew, and nothing is said.
	room()
	out.Reset()
	if err := runOfflineCommand([]string{"key-export", data, keyFile}, ceremonySecrets(t), &out); err != nil || strings.Contains(out.String(), notAnew) {
		t.Errorf("key-export with room: %v %v", err, strings.Contains(out.String(), notAnew))
	}
}

// A rotation is settled by which key opens the vault, not by whether the
// vault's file could be written anew after it.
func TestLinuxAFullDiskDoesNotUnsettleARotation(t *testing.T) {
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
	if err := vault.WriteKeyFile(pending, next); err != nil {
		t.Fatal(err)
	}
	room := noRoom(t, data)
	if err := settleRotation(data, keyFile, pending, old, next); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("the vault stayed under the old key: %v", err)
	}
	if _, err := os.Lstat(pending); !os.IsNotExist(err) {
		t.Errorf("the new key that opens nothing is still there: %v", err)
	}
	room()
	if err := vault.WriteKeyFile(pending, next); err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(data, old)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(v.Rotate(next), v.Close()); err != nil {
		t.Fatal(err)
	}
	noRoom(t, data)
	if err := settleRotation(data, keyFile, pending, old, next); err != nil {
		t.Errorf("the vault moved to the new key: %v", err)
	}
	if _, err := os.Lstat(pending); err != nil {
		t.Errorf("the key the vault moved to: %v", err)
	}
}

// A vault file that must be written anew before it is used, and cannot be,
// is told apart from a damaged one and from a wrong key.
func TestLinuxAFileThatMustBeWrittenAnewIsNamed(t *testing.T) {
	data, keyFile, _ := installed(t)
	id := withRecord(t, data, keyFile)
	code := recoveryCodeOf(t, keyFile)
	key, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(data, "rootwell.db")
	odd, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	changed := 0
	for at := 2 * os.Getpagesize(); at+32 <= len(odd); at += os.Getpagesize() {
		if odd[at+8] == 0x02 && odd[at+10] != 0 { // a page of records
			odd[at+16] |= 0x02 // its first record is of a kind bbolt has not
			changed++
		}
	}
	if changed == 0 {
		t.Fatal("no page of records in the vault file")
	}
	if err := os.WriteFile(path, odd, 0o600); err != nil {
		t.Fatal(err)
	}
	room := noRoom(t, data)
	var out bytes.Buffer
	for _, args := range [][]string{
		{"key-export", data, keyFile},
		{"key-rotate", data, keyFile},
		{"setup-code", data, keyFile},
		{"serving-names", data, keyFile},
		{"authority", data, keyFile},
		{"key-restore", data, filepath.Join(ceremonyPrivateDir(t), "lost.key")},
	} {
		if err := runOfflineCommand(args, ceremonySecrets(t, code), &out); err == nil || !strings.Contains(err.Error(), "make room") || strings.Contains(err.Error(), "damaged") {
			t.Errorf("%s: %v", args[0], err)
		}
	}
	if err := serve(data, keyFile, "", nil); err == nil || !strings.Contains(err.Error(), "make room") {
		t.Errorf("serve: %v", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, odd) {
		t.Errorf("the file was changed: %v", err)
	}

	backup := filepath.Join(t.TempDir(), "backup.db")
	if err := os.WriteFile(backup, odd, 0o600); err != nil {
		t.Fatal(err)
	}
	restored, lost := filepath.Join(t.TempDir(), "restored"), filepath.Join(ceremonyPrivateDir(t), "lost.key")
	var roomThere func()
	err = runOfflineCommand([]string{"restore", backup, restored, lost}, func(string) (string, error) {
		roomThere = noRoom(t, restored)
		return code, nil
	}, &out)
	if err == nil || !strings.Contains(err.Error(), "Make room") {
		t.Errorf("restore: %v", err)
	}
	roomThere()
	if entries, err := os.ReadDir(restored); err != nil || len(entries) != 0 {
		t.Errorf("a refused restore left %v: %v", entries, err)
	}
	if _, err := os.Lstat(lost); !os.IsNotExist(err) {
		t.Errorf("a refused restore wrote the key file: %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("printed %q", out.String())
	}

	// With room, both are mended by opening them.
	room()
	if _, err := readRecord(t, data, key, id); err != nil {
		t.Errorf("the vault with room: %v", err)
	}
	if err := runOfflineCommand([]string{"restore", backup, restored, lost}, ceremonySecrets(t, code), &out); err != nil {
		t.Errorf("restore with room: %v", err)
	}
	if _, err := readRecord(t, restored, key, id); err != nil {
		t.Errorf("the restored vault: %v", err)
	}
}

// Whatever a refused restore was in the middle of, the directory ends empty.
func TestLinuxARefusedRestoreLeavesNoHalfMadeCopy(t *testing.T) {
	data, keyFile, _ := installed(t)
	code := recoveryCodeOf(t, keyFile)
	raw, err := os.ReadFile(filepath.Join(data, "rootwell.db"))
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "backup.db")
	if err := os.WriteFile(backup, raw[:len(raw)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "restored")
	var out bytes.Buffer
	if err := runOfflineCommand([]string{"restore", backup, dir, filepath.Join(ceremonyPrivateDir(t), "lost.key")}, func(string) (string, error) {
		return code, os.WriteFile(filepath.Join(dir, "rootwell.db.compact"), []byte("half"), 0o600)
	}, &out); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("half a backup: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("a refused restore left %v: %v", entries, err)
	}
}

// A path that is not whole starts at the working directory, whose name comes
// from PWD: a ".." there leads as far astray as one in the path.
func TestLinuxAWorkingDirectoryThatGoesUpIsRefused(t *testing.T) {
	root := t.TempDir()
	data := dirIn(t, root, "data")
	inside := keyIn(t, data)
	outside := dirIn(t, root, "outside")
	link(t, dirIn(t, data, "inner"), filepath.Join(outside, "link"))
	whole := keyIn(t, dirIn(t, root, "key"))
	t.Chdir(data)
	t.Setenv("PWD", outside+"/link/..")
	if here, err := os.Getwd(); err != nil || !strings.HasSuffix(here, "..") {
		t.Fatalf("the working directory is %s, so this test sees nothing: %v", here, err)
	}
	for _, c := range []struct{ data, key string }{
		{data, filepath.Base(inside)},
		{".", whole},
	} {
		if err := keyOutsideData(c.data, c.key); !errors.Is(err, errUpwardPath) {
			t.Errorf("keyOutsideData(%s, %s) = %v", c.data, c.key, err)
		}
	}
	if err := keyOutsideData(data, whole); err != nil {
		t.Errorf("whole paths do not start there: %v", err)
	}
	t.Setenv("PWD", data)
	if err := keyOutsideData(".", whole); err != nil {
		t.Errorf("a working directory written out: %v", err)
	}
}
