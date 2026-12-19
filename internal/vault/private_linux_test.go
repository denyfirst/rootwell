//go:build linux

package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

func privateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestTheCheckedVaultNeedsAPrivateDirectory(t *testing.T) {
	key := testKey(t)
	loose := filepath.Join(t.TempDir(), "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(loose, key); err == nil {
		t.Fatal("a vault was created in a directory others can read")
	}
	dir := privateDir(t)
	s, err := Create(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	put(t, s, "note", "a", "kept")
	_ = s.Close()
	if info, err := os.Stat(filepath.Join(dir, dbName)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("database mode: %v %v", info.Mode(), err)
	}
	reopened, err := Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	_ = reopened.Close()
	if err := os.Chmod(filepath.Join(dir, dbName), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, key); err == nil {
		t.Fatal("a database others can read was opened")
	}
	if err := os.Chmod(filepath.Join(dir, dbName), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, key); err == nil {
		t.Fatal("a vault in a group-readable directory was opened")
	}
}

func TestTheKeyFileIsPrivateAndNeverReplaced(t *testing.T) {
	dir := privateDir(t)
	path := filepath.Join(dir, "instance.key")
	key := testKey(t)
	if err := WriteKeyFile(path, key); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", info.Mode(), err)
	}
	if err := WriteKeyFile(path, testKey(t)); err == nil {
		t.Fatal("the key file was replaced")
	}
	back, err := ReadKeyFile(path)
	if err != nil || !bytes.Equal(back, key) {
		t.Fatalf("read back: %v", err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadKeyFile(path); err == nil {
		t.Fatal("a key file others can read was accepted")
	}
	short := filepath.Join(dir, "short.key")
	long := filepath.Join(dir, "long.key")
	if err := os.WriteFile(short, key[:31], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(long, append(bytes.Clone(key), 0), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{short, long} {
		if _, err := ReadKeyFile(p); err == nil {
			t.Fatalf("%s was accepted as a key", filepath.Base(p))
		}
	}
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadKeyFile(link); err == nil {
		t.Fatal("a symlinked key file was accepted")
	}
}

// A rewrite opens its copy, and so takes bbolt's lock, before the copy
// replaces the vault: no other process opens the vault in between, and a
// second rootwelld is still refused after it. The rewritten file keeps the
// vault's mode.
func TestLinuxARewriteKeepsTheVaultLockedAndPrivate(t *testing.T) {
	key := testKey(t)
	dir := privateDir(t)
	s, err := Create(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	put(t, s, "certificate-key", "a", "a key deleted next")
	before := fileInfo(t, dir)
	if err := s.Update(func(tx *Tx) error { return tx.Delete("certificate-key", "a") }); err != nil {
		t.Fatal(err)
	}
	after := fileInfo(t, dir)
	if os.SameFile(before, after) {
		t.Fatal("the delete did not rewrite the file, so this test sees nothing")
	}
	if after.Mode().Perm() != 0o600 {
		t.Fatalf("the rewritten file's mode is %v", after.Mode())
	}
	if other, err := Open(dir, key); err == nil {
		_ = other.Close()
		t.Fatal("a second opener took the rewritten vault while it was open")
	}
	put(t, s, "certificate-key", "b", "written after the rewrite")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got, _, err := get(r, "certificate-key", "b"); err != nil || got != "written after the rewrite" {
		t.Fatalf("after a restart: %q %v", got, err)
	}
}

// waitingOpen starts an open of the vault while running holds it, and returns
// once it waits for the lock of the file that is the vault now. What it ends
// with comes through the channel.
func waitingOpen(t *testing.T, dir string, key []byte) <-chan error {
	t.Helper()
	ended := make(chan error, 1)
	path := filepath.Join(dir, dbName)
	before := openCount(t, path)
	go func() {
		s, err := Open(dir, key)
		if err == nil {
			// It got in, and so put its own copy over the vault.
			err = s.Close()
		}
		ended <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); openCount(t, path) == before; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the second open never reached the file")
		}
	}
	return ended
}

// openCount is how often this process has the file at path open.
func openCount(t *testing.T, path string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, entry := range entries {
		if to, err := os.Readlink("/proc/self/fd/" + entry.Name()); err == nil && to == path {
			n++
		}
	}
	return n
}

// The vault's file is replaced at a rewrite, and the lock goes with the file.
// An open that waits for the lock of the file then replaced gets it when that
// file is let go. It must not open it: it would put the old vault back over
// the one in use, and every write since would be lost.
func TestLinuxAnOpenWaitingThroughARewriteIsRefused(t *testing.T) {
	key := testKey(t)
	dir := privateDir(t)
	running, err := Create(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	put(t, running, "certificate-key", "gone", "deleted while the second open waits")
	ended := waitingOpen(t, dir, key)
	if err := running.Update(func(tx *Tx) error { return tx.Delete("certificate-key", "gone") }); err != nil {
		t.Fatal(err)
	}
	put(t, running, "certificate-key", "after", "written by the running store after the rewrite")
	if err := <-ended; !errors.Is(err, ErrRefused) {
		t.Errorf("an open that waited for the replaced file: %v", err)
	}
	put(t, running, "certificate-key", "later", "written after the second open ended")
	if err := running.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, id := range []string{"after", "later"} {
		if _, _, err := get(s, "certificate-key", id); err != nil {
			t.Errorf("the record %q the running store wrote is gone: %v", id, err)
		}
	}
	if _, _, err := get(s, "certificate-key", "gone"); !errors.Is(err, ErrMissing) {
		t.Errorf("the deleted record came back: %v", err)
	}
}

// An open that waits while the vault only closes, with nothing to rewrite,
// gets the same file and goes on, as a quick restart needs.
func TestLinuxAnOpenWaitingForAClosingVaultGoesOn(t *testing.T) {
	key := testKey(t)
	dir := privateDir(t)
	running, err := Create(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	put(t, running, "note", "a", "kept")
	ended := waitingOpen(t, dir, key)
	if err := running.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; err != nil {
		t.Fatalf("the waiting open: %v", err)
	}
}

// While the vault is open, the lock is on the file rootwell.db names now, and
// bbolt's own lock is the same one: opened outright, the file is refused too.
func TestLinuxTheVaultAndBboltHoldOneLock(t *testing.T) {
	key := testKey(t)
	dir := privateDir(t)
	s, err := Create(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, dbName)
	outright := func() error {
		db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 100 * time.Millisecond})
		if err == nil {
			_ = db.Close()
		}
		return err
	}
	if err := outright(); !errors.Is(err, bolterrors.ErrTimeout) {
		t.Fatalf("bbolt beside the open vault: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := outright(); err != nil {
		t.Fatalf("bbolt once the vault closed: %v", err)
	}
	// A refused file is let go too: nothing keeps its lock.
	if err := os.Truncate(path, 5000); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, key); !errors.Is(err, ErrDamaged) {
		t.Fatalf("a vault cut short: %v", err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := lockFile(f, 0); err != nil {
		t.Fatalf("a refused file stayed locked: %v", err)
	}
}

// A power cut can undo a rename whose directory was not synced, and the old
// file with the removed record would be back. So a rewrite whose sync failed
// is made again by the next write.
func TestLinuxARewriteTheDirectoryDidNotKeepIsMadeAgain(t *testing.T) {
	key := testKey(t)
	dir := privateDir(t)
	s, err := Create(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	put(t, s, "certificate-key", "a", "a key deleted next")
	put(t, s, "certificate-key", "kept", "kept")
	real := s.syncDir
	s.syncDir = func(*os.Root) error { return ErrRefused }
	if err := s.Update(func(tx *Tx) error { return tx.Delete("certificate-key", "a") }); err != nil {
		t.Fatalf("the delete was made, and said otherwise: %v", err)
	}
	if !s.owed.Load() {
		t.Error("the rewrite was taken as done")
	}
	if got, _, err := get(s, "certificate-key", "kept"); err != nil || got != "kept" {
		t.Fatalf("the vault after it: %q %v", got, err)
	}
	s.syncDir = real
	before := fileInfo(t, dir)
	put(t, s, "note", "a", "any write")
	if os.SameFile(before, fileInfo(t, dir)) || s.owed.Load() {
		t.Error("the next write did not make the rewrite again")
	}
	before = fileInfo(t, dir)
	put(t, s, "note", "b", "another")
	if !os.SameFile(before, fileInfo(t, dir)) {
		t.Error("a write that removed nothing rewrote the file")
	}
	// Close says when it could not be made.
	s.syncDir = func(*os.Root) error { return ErrRefused }
	if err := s.Update(func(tx *Tx) error { return tx.Delete("note", "b") }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err == nil {
		t.Error("Close took a rewrite that may not last as done")
	}
}
