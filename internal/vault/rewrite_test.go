package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// sealedOf is one record's wrapped data key and ciphertext as they are
// encoded on disk: with the instance key, either opens the record, so a file
// that still holds them still holds the record.
func sealedOf(t *testing.T, s *Store, kind, id string) []string {
	t.Helper()
	var out []string
	if err := s.db.View(func(tx *bolt.Tx) error {
		var r sealedRecord
		if err := json.Unmarshal(tx.Bucket([]byte("records/"+kind)).Get([]byte(id)), &r); err != nil {
			return err
		}
		out = []string{base64.StdEncoding.EncodeToString(r.Key), base64.StdEncoding.EncodeToString(r.Data)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// fileHolds reads the vault file as a copy of it would be, while the store
// may still be open, and reports whether any of the values is in it.
func fileHolds(t *testing.T, dir string, values []string) bool {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, dbName))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range values {
		if bytes.Contains(raw, []byte(value)) {
			return true
		}
	}
	return false
}

// fileInfo is the vault file's identity now. Windows reads a file's identity
// only when it is first compared, from its path; comparing it with itself
// here keeps the identity the file has at this moment.
func fileInfo(t *testing.T, dir string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(filepath.Join(dir, dbName))
	if err != nil {
		t.Fatal(err)
	}
	_ = os.SameFile(info, info)
	return info
}

// A deleted key or a replaced record is gone from the vault file when the
// write returns, while the vault is still open: a copy of the file taken
// then holds nothing that was removed (ADR 0103).
func TestWhatAWriteRemovesLeavesTheVaultFileAtOnce(t *testing.T) {
	key := testKey(t)
	s, dir := newTestVault(t, key)
	for i := range 30 {
		put(t, s, "certificate-key", s.Index("certificate-key", strconv.Itoa(i)), "private key "+strconv.Itoa(i)+" "+strings.Repeat("k", 1600))
	}
	gone := s.Index("certificate-key", "7")
	goneSealed := sealedOf(t, s, "certificate-key", gone)
	ada := s.Index("account", "ada")
	put(t, s, "account", ada, "ada with her first password")
	firstSealed := sealedOf(t, s, "account", ada)
	if !fileHolds(t, dir, goneSealed) || !fileHolds(t, dir, firstSealed) {
		t.Fatal("the file does not hold the live records, so this test sees nothing")
	}

	if err := s.Update(func(tx *Tx) error { return tx.Delete("certificate-key", gone) }); err != nil {
		t.Fatal(err)
	}
	if fileHolds(t, dir, goneSealed) {
		t.Fatal("the deleted key is still in the vault file")
	}
	put(t, s, "account", ada, "ada with her second password")
	if fileHolds(t, dir, firstSealed) {
		t.Fatal("the replaced account record is still in the vault file")
	}

	// Deleting what is not there removes nothing, so the file stays.
	before := fileInfo(t, dir)
	if err := s.Update(func(tx *Tx) error { return tx.Delete("certificate-key", gone) }); err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, fileInfo(t, dir)) {
		t.Fatal("a delete that removed nothing rewrote the file")
	}

	// The store goes on with the rewritten file: it reads, writes, backs up,
	// and what it writes is there after a restart.
	if got, _, err := get(s, "certificate-key", s.Index("certificate-key", "8")); err != nil || !strings.HasPrefix(got, "private key 8 ") {
		t.Fatalf("after the rewrite: %.20q %v", got, err)
	}
	put(t, s, "certificate-key", s.Index("certificate-key", "new"), "written after the rewrite")
	var copy bytes.Buffer
	if _, err := s.Backup(&copy); err != nil || copy.Len() == 0 {
		t.Fatalf("backup after the rewrite: %d bytes, %v", copy.Len(), err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := open(dir, key, false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got, _, err := get(r, "certificate-key", r.Index("certificate-key", "new")); err != nil || got != "written after the rewrite" {
		t.Fatalf("after a restart: %q %v", got, err)
	}
	if got, _, err := get(r, "account", ada); err != nil || got != "ada with her second password" {
		t.Fatalf("after a restart: %q %v", got, err)
	}
	if _, _, err := get(r, "certificate-key", gone); err != ErrMissing {
		t.Fatalf("the deleted key came back: %v", err)
	}
}

// A routine write, such as a scheduled check's result, leaves what it
// replaced until the next rewrite: Close makes it, and so does the next
// open of a file whose process was killed first.
func TestARoutineWriteWaitsForCloseOrTheNextOpen(t *testing.T) {
	key := testKey(t)
	s, dir := newTestVault(t, key)
	site := s.Index("watched-site", "example.org")
	put(t, s, "watched-site", site, "checked at noon")
	noon := sealedOf(t, s, "watched-site", site)
	before := fileInfo(t, dir)
	if err := s.Update(func(tx *Tx) error {
		tx.Routine()
		return tx.Put("watched-site", site, []byte("checked at six"))
	}); err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, fileInfo(t, dir)) || !fileHolds(t, dir, noon) {
		t.Fatal("a routine write rewrote the file at once")
	}

	// The process is killed now: its file is copied as it is.
	killed := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(dir, dbName))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(killed, dbName), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if fileHolds(t, dir, noon) {
		t.Fatal("Close left the replaced result in the file")
	}
	k, err := open(killed, key, false)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	if fileHolds(t, killed, noon) {
		t.Fatal("opening the file a killed process left kept the replaced result")
	}
	if got, _, err := get(k, "watched-site", site); err != nil || got != "checked at six" {
		t.Fatalf("after the open: %q %v", got, err)
	}
}

// A rewrite that cannot be made, such as on a full disk, leaves the change
// made and is tried again at the next write, routine or not.
func TestARewriteThatCouldNotBeMadeIsTriedAgain(t *testing.T) {
	key := testKey(t)
	s, dir := newTestVault(t, key)
	defer s.Close()
	gone := s.Index("certificate-key", "a")
	put(t, s, "certificate-key", gone, "a key deleted while the disk is full")
	goneSealed := sealedOf(t, s, "certificate-key", gone)
	// Something in the way of the copy stands in for the full disk.
	blocker := filepath.Join(dir, rewriteName)
	if err := os.MkdirAll(filepath.Join(blocker, "in-the-way"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.Delete("certificate-key", gone) }); err != nil {
		t.Fatalf("the delete was made but reported: %v", err)
	}
	if _, _, err := get(s, "certificate-key", gone); err != ErrMissing {
		t.Fatalf("the delete was not kept: %v", err)
	}
	if !fileHolds(t, dir, goneSealed) {
		t.Fatal("the rewrite was made although its way was blocked, so this test sees nothing")
	}
	if err := os.RemoveAll(blocker); err != nil {
		t.Fatal(err)
	}
	// The next write removes nothing itself. bbolt may reuse the freed page
	// for it, so the file's identity, not its bytes, says a rewrite was made.
	before := fileInfo(t, dir)
	if err := s.Update(func(tx *Tx) error {
		tx.Routine()
		return tx.Put("watched-site", s.Index("watched-site", "example.org"), []byte("a new site, nothing replaced"))
	}); err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, fileInfo(t, dir)) || fileHolds(t, dir, goneSealed) {
		t.Fatal("the next write did not make the rewrite that was owed")
	}
	// Once made, nothing is owed: the next routine write leaves the file.
	before = fileInfo(t, dir)
	if err := s.Update(func(tx *Tx) error {
		tx.Routine()
		return tx.Put("watched-site", s.Index("watched-site", "example.net"), []byte("another new site"))
	}); err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, fileInfo(t, dir)) {
		t.Fatal("a rewrite that was made stayed owed")
	}
}

// A copy the check does not call sound never takes the vault's place: the
// next write would go into it. The rewrite counts as one that failed.
func TestACopyThatIsNotSoundIsNotPutInPlace(t *testing.T) {
	s, dir := newTestVault(t, testKey(t))
	defer s.Close()
	gone := s.Index("certificate-key", "a")
	put(t, s, "certificate-key", gone, "a key deleted meanwhile")
	before := fileInfo(t, dir)
	s.checkFile = func(f io.ReaderAt, size int64) (bool, error) {
		_, err := checkStructure(f, size)
		return false, err
	}
	if err := s.Update(func(tx *Tx) error { return tx.Delete("certificate-key", gone) }); err != nil {
		t.Fatalf("the delete was made but reported: %v", err)
	}
	if !s.owed.Load() {
		t.Fatal("a rewrite whose copy was refused is not owed any more")
	}
	if renameOverOpen && (!os.SameFile(before, fileInfo(t, dir)) || !s.sound) {
		t.Fatal("a copy that is not sound took the vault's place")
	}
	if _, err := os.Lstat(filepath.Join(dir, rewriteName)); !os.IsNotExist(err) {
		t.Fatalf("the refused copy stayed: %v", err)
	}
	s.checkFile = checkStructure
	put(t, s, "certificate-key", s.Index("certificate-key", "b"), "another key")
	if s.owed.Load() || !s.sound || os.SameFile(before, fileInfo(t, dir)) {
		t.Fatal("the next write did not make the rewrite that was owed")
	}
}

// What a rewrite or a backup leaves beside the vault while it works is a
// whole copy of it. One a killed process left goes at the next open, and
// nothing else in the directory is touched.
func TestWhatAKilledRewriteOrBackupLeftGoesAtTheNextOpen(t *testing.T) {
	key := testKey(t)
	s, dir := newTestVault(t, key)
	put(t, s, "certificate-key", s.Index("certificate-key", "a"), "a key")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("not Rootwell's"), 0o600); err != nil {
		t.Fatal(err)
	}
	left := []string{rewriteName, dbName + ".backup-0123456789abcdef"}
	kept := []string{dbName + ".backup-0123", dbName + ".backup-89ABCDEF01234567", dbName + ".compact.old", "notes.txt"}
	for _, name := range append(append([]string{}, left...), kept...) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("a copy of the vault"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := dbName + ".backup-fedcba9876543210"
	linked := os.Symlink(outside, filepath.Join(dir, link)) == nil
	if linked {
		left = append(left, link)
	}
	r, err := open(dir, key, false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, name := range left {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s is still there: %v", name, err)
		}
	}
	for _, name := range kept {
		if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("%s was removed: %v", name, err)
		}
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "not Rootwell's" {
		t.Fatalf("the file a link pointed at was touched: %q %v", got, err)
	}
	if got, _, err := get(r, "certificate-key", r.Index("certificate-key", "a")); err != nil || got != "a key" {
		t.Fatalf("after the open: %q %v", got, err)
	}
}

// Pages keep being read and written while removals rewrite the file.
func TestReadersAndWritersGoOnWhileTheFileIsRewritten(t *testing.T) {
	key := testKey(t)
	s, _ := newTestVault(t, key)
	defer s.Close()
	kept := s.Index("account", "ada")
	put(t, s, "account", kept, "ada")
	var wg sync.WaitGroup
	stop := make(chan struct{})
	failed := make(chan string, 8)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if got, _, err := get(s, "account", kept); err != nil || got != "ada" {
					failed <- got + " " + strconv.Quote(errString(err))
					return
				}
			}
		}()
	}
	for i := range 40 {
		id := s.Index("certificate-key", strconv.Itoa(i))
		put(t, s, "certificate-key", id, "key "+strconv.Itoa(i))
		if err := s.Update(func(tx *Tx) error { return tx.Delete("certificate-key", id) }); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	select {
	case f := <-failed:
		t.Fatalf("a read during a rewrite failed: %s", f)
	default:
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// A stop can come while a delete is still in its transaction. Close waits for
// it, and must not take the vault as it was before: the file it leaves holds
// what the delete, reported done, removed no more.
func TestADeleteUnderWayWhenTheVaultClosesLeavesNoRecordBehind(t *testing.T) {
	key := testKey(t)
	s, dir := newTestVault(t, key)
	put(t, s, "certificate-key", "gone", "a key deleted as the service stops")
	gone := sealedOf(t, s, "certificate-key", "gone")
	inside, goOn := make(chan struct{}), make(chan struct{})
	deleted, closed := make(chan error, 1), make(chan error, 1)
	go func() {
		deleted <- s.Update(func(tx *Tx) error {
			close(inside)
			<-goOn
			return tx.Delete("certificate-key", "gone")
		})
	}()
	<-inside
	go func() { closed <- s.Close() }()
	// Close waits for the store's lock before the delete goes on: once a
	// writer waits, no new reader gets it.
	for s.mu.TryRLock() {
		s.mu.RUnlock()
		time.Sleep(time.Millisecond)
	}
	if !fileHolds(t, dir, gone) {
		t.Fatal("the record is not in the file yet, so this test sees nothing")
	}
	close(goOn)
	if err := <-deleted; err != nil {
		t.Fatalf("the delete: %v", err)
	}
	if err := <-closed; err != nil {
		t.Fatalf("the close: %v", err)
	}
	if fileHolds(t, dir, gone) {
		t.Fatal("the closed file still holds the deleted record")
	}
}
