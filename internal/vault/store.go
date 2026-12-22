package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
)

const (
	dbName       = "rootwell.db"
	maxPlaintext = 1 << 20
	// A sealed record is JSON, so its two ciphertexts are base64: four bytes
	// for every three, plus the key, nonces, tags and field names.
	maxSealed   = maxPlaintext/3*4 + 4096
	metaVersion = 1
	sealVersion = 1
)

var (
	metaBucket = []byte("meta")
	metaKey    = []byte("store")
	kindName   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	recordID   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	// The files a rewrite or a backup makes beside the vault while it works.
	// One left by a process that was killed is removed at the next open.
	leftover = regexp.MustCompile(`^rootwell\.db\.(compact|backup-[0-9a-f]{16})$`)
)

// rewriteName is the compacted copy a rewrite makes beside the vault.
const rewriteName = dbName + ".compact"

// Store is an open vault. Its methods are safe for concurrent use; bbolt
// serialises writers and lets readers run beside them.
//
// bbolt never overwrites a page in place: a write puts the records it
// changes on new pages and frees the old ones, which keep their bytes until
// they are reused. So a record removed or replaced would stay in the file,
// still sealed under the instance key, for anyone holding the key and a copy
// of the file. The store rewrites the file with its live records only when a
// write removed or replaced one, on every open, and on Close (ADR 0103).
type Store struct {
	mu     sync.RWMutex
	closed bool
	root   *os.Root
	db     *bolt.DB
	// sound says db's file is as bbolt writes one, so that bbolt may write
	// into it. One that is not is rewritten before the vault is used.
	sound    bool
	instance string
	wrap     cipher.AEAD
	indexKey []byte
	codeKey  []byte
	// left says a routine write freed pages since the last rewrite; owed
	// says a rewrite is due: a write removed a record and the file is not
	// rewritten yet, or a rewrite could not be made, so the next write tries
	// again. A write sets them while it still holds mu for reading, and a
	// rewrite clears them holding it for writing, so none is lost.
	left atomic.Bool
	owed atomic.Bool
	// syncDir makes a rename in the vault's directory last a power cut.
	syncDir func(*os.Root) error
	// checkFile is checkStructure: whether a file is whole, and sound.
	checkFile func(io.ReaderAt, int64) (bool, error)
}

type storeMeta struct {
	Version    int    `json:"version"`
	Instance   string `json:"instance"`
	Check      []byte `json:"check"`
	Generation uint64 `json:"generation"`
	// After a key rotation, the index and code keys are kept sealed under
	// the new wrap key, so record IDs and code digests stay as they were.
	Index []byte `json:"index,omitempty"`
	Codes []byte `json:"codes,omitempty"`
}

type sealedRecord struct {
	Version  int    `json:"v"`
	Revision uint64 `json:"r"`
	Key      []byte `json:"k"`
	Data     []byte `json:"d"`
}

// Create makes a new vault in an existing private directory. It never
// replaces a database.
func Create(dir string, key []byte) (*Store, error) {
	if privateDirectory(dir, dbName) != nil {
		return nil, ErrRefused
	}
	return open(dir, key, true)
}

// Open opens the vault in a private directory with its instance key. A key
// that is not the one the vault was made with is refused.
func Open(dir string, key []byte) (*Store, error) {
	if privateDirectory(dir, dbName) != nil {
		return nil, ErrRefused
	}
	return open(dir, key, false)
}

func open(dir string, key []byte, create bool) (*Store, error) {
	if len(key) != KeySize {
		return nil, ErrRefused
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, ErrRefused
	}
	s := &Store{root: root, syncDir: syncRoot, checkFile: checkStructure}
	var stored storeMeta
	ok := false
	defer func() {
		if !ok {
			if s.db != nil {
				_ = s.db.Close()
			}
			_ = root.Close()
		}
	}()
	before, statErr := root.Lstat(dbName)
	switch {
	case create && statErr == nil, create && !os.IsNotExist(statErr):
		return nil, ErrRefused
	case !create && (statErr != nil || !before.Mode().IsRegular()):
		return nil, ErrRefused
	}
	if s.db, s.sound, err = s.openFile(dbName, before, create); errors.Is(err, ErrDamaged) {
		return nil, ErrDamaged
	} else if err != nil {
		return nil, ErrRefused
	}
	if create {
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return nil, ErrRefused
		}
		s.instance = hex.EncodeToString(id[:])
	} else if err := s.db.View(func(tx *bolt.Tx) error {
		m, err := readMeta(tx)
		s.instance, stored = m.Instance, m
		return err
	}); err != nil {
		return nil, ErrRefused
	}
	if err := s.deriveKeys(key); err != nil {
		return nil, ErrRefused
	}
	if err := s.adoptSealedKeys(stored); err != nil {
		return nil, ErrRefused
	}
	check := s.check()
	if create {
		err = s.db.Update(func(tx *bolt.Tx) error {
			b, err := tx.CreateBucket(metaBucket)
			if err != nil {
				return err
			}
			// Creating the vault is its first committed write, so a page never
			// holds generation zero, which means "never read".
			return putMeta(b, storeMeta{Version: metaVersion, Instance: s.instance, Check: check, Generation: 1})
		})
	} else {
		err = s.verify(s.db)
	}
	if err != nil {
		return nil, ErrRefused
	}
	if !create {
		// bbolt holds the file's lock now, so no other process is working
		// beside it: what a killed rewrite or backup left goes, and the file
		// is rewritten in case the last process stopped before it could.
		s.sweep()
		s.mu.Lock()
		_ = s.rewrite()
		closed, sound := s.closed, s.sound
		s.mu.Unlock()
		if closed {
			// Only where the vault is closed to be rewritten: it did not open
			// again, and the store has already let go of it.
			ok = true
			return nil, ErrRefused
		}
		if !sound {
			return nil, ErrNotRewritten
		}
	}
	ok = true
	return s, nil
}

// lockWait is how long an open waits for the vault's lock.
const lockWait = time.Second

// openFile opens the bbolt file name in the vault's directory. The root keeps
// it inside the pinned directory. bbolt gets the file only once admit let it
// in, and admit says whether it is sound.
func (s *Store) openFile(name string, before os.FileInfo, create bool) (db *bolt.DB, sound bool, err error) {
	db, err = bolt.Open(name, 0o600, &bolt.Options{Timeout: lockWait, MaxSize: 512 << 20,
		OpenFile: func(_ string, flags int, mode os.FileMode) (*os.File, error) {
			if create {
				flags |= os.O_EXCL
			} else {
				flags &^= os.O_CREATE
			}
			f, err := s.root.OpenFile(name, flags, mode)
			if err != nil {
				return nil, err
			}
			if sound, err = s.admit(f, name, before, create); err != nil {
				_ = f.Close()
				return nil, err
			}
			return f, nil
		}})
	return db, sound, err
}

// admit takes the lock of the file f, opened as name, and only then looks at
// it: is it still the file of that name, and is it whole. A second process
// waits for the lock a second and is refused.
//
// The order matters. The process that holds the vault replaces its file at
// every rewrite. One that waited for the lock of the replaced file gets it
// when that file is let go, and holds a vault nobody else sees any more: it
// must not read it as the vault, nor put it back over the one in use.
func (s *Store) admit(f *os.File, name string, before os.FileInfo, create bool) (sound bool, err error) {
	if lockFile(f, lockWait) != nil {
		return false, ErrRefused
	}
	now, nowErr := s.root.Lstat(name)
	actual, actualErr := f.Stat()
	if nowErr != nil || actualErr != nil || !now.Mode().IsRegular() || !os.SameFile(now, actual) {
		return false, ErrRefused
	}
	if create {
		return true, nil
	}
	if !os.SameFile(before, actual) {
		return false, ErrRefused
	}
	return s.checkFile(f, actual.Size())
}

// verify checks that db is this vault and opens with its key.
func (s *Store) verify(db *bolt.DB) error {
	check := s.check()
	return db.View(func(tx *bolt.Tx) error {
		m, err := readMeta(tx)
		if err != nil || m.Instance != s.instance || !hmac.Equal(m.Check, check) {
			return ErrRefused
		}
		return nil
	})
}

// sweep removes what a rewrite or a backup left beside the vault when its
// process was killed: each is a whole copy of the vault.
func (s *Store) sweep() {
	dir, err := s.root.Open(".")
	if err != nil {
		return
	}
	entries, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		return
	}
	for _, entry := range entries {
		if leftover.MatchString(entry.Name()) {
			_ = s.root.Remove(entry.Name())
		}
	}
}

// deriveKeys makes each purpose's key from the instance key, salted by the
// instance ID, so two vaults never share a derived key.
func (s *Store) deriveKeys(key []byte) error {
	salt, err := hex.DecodeString(s.instance)
	if err != nil || len(salt) != 16 {
		return ErrRefused
	}
	wrapKey, err := hkdf.Key(sha256.New, key, salt, "rootwell/vault/v1/wrap", 32)
	if err != nil {
		return ErrRefused
	}
	defer clear(wrapKey)
	if s.wrap, err = randomGCM(wrapKey); err != nil {
		return ErrRefused
	}
	if s.indexKey, err = hkdf.Key(sha256.New, key, salt, "rootwell/vault/v1/index", 32); err != nil {
		return ErrRefused
	}
	if s.codeKey, err = hkdf.Key(sha256.New, key, salt, "rootwell/vault/v1/codes", 32); err != nil {
		return ErrRefused
	}
	return nil
}

// CodeKey is the key one-time codes are digested under: recovery codes and
// setup codes. It is derived apart from every other key, and a copy is
// returned for the caller to clear.
func (s *Store) CodeKey() []byte { return bytes.Clone(s.codeKey) }

// check is the vault's proof that a key is the one it was made with.
func (s *Store) check() []byte {
	h := hmac.New(sha256.New, s.indexKey)
	_, _ = h.Write([]byte("rootwell/vault/v1/check/" + s.instance))
	return h.Sum(nil)
}

func randomGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrRefused
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func readMeta(tx *bolt.Tx) (storeMeta, error) {
	var m storeMeta
	b := tx.Bucket(metaBucket)
	if b == nil || strictDecode(b.Get(metaKey), &m, 2048) != nil || m.Version != metaVersion ||
		len(m.Instance) != 32 || len(m.Check) != sha256.Size {
		return storeMeta{}, ErrRefused
	}
	if _, err := hex.DecodeString(m.Instance); err != nil {
		return storeMeta{}, ErrRefused
	}
	return m, nil
}

func putMeta(b *bolt.Bucket, m storeMeta) error {
	data, err := json.Marshal(m)
	if err != nil {
		return ErrRefused
	}
	return b.Put(metaKey, data)
}

func strictDecode(data []byte, v any, limit int) error {
	if len(data) == 0 || len(data) > limit {
		return ErrRefused
	}
	if err := json.Unmarshal(data, v); err != nil {
		return ErrRefused
	}
	return nil
}

// Close closes the database; later calls refuse. If a write since the last
// rewrite freed pages, the file is rewritten first, so a copy of the closed
// vault holds its live records only; Close reports a rewrite that failed as
// ErrNotRewritten, and the vault is closed either way.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	var err error
	if (s.left.Load() || s.owed.Load()) && s.rewrite() != nil {
		err = ErrNotRewritten
	}
	if s.closed {
		// Only where the vault is closed to be rewritten: it did not open again.
		return ErrRefused
	}
	s.closed = true
	if closeErr := errors.Join(s.db.Close(), s.root.Close()); closeErr != nil {
		return closeErr
	}
	return err
}

// Index turns a name, such as a certificate fingerprint, into a record ID
// that reveals nothing without the instance key (audit RW-12).
func (s *Store) Index(kind, name string) string {
	h := hmac.New(sha256.New, s.indexKey)
	_, _ = h.Write([]byte(kind))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(name))
	return hex.EncodeToString(h.Sum(nil))
}

// Tx is one transaction. Records opened in it are copies the caller owns.
type Tx struct {
	s        *Store
	tx       *bolt.Tx
	writable bool
	// removed says the transaction deleted or replaced a record; routine
	// says what it replaced may wait for a later rewrite.
	removed bool
	routine bool
}

// Routine marks a write whose replaced records hold nothing that must leave
// the file at once, such as the result of a scheduled check: they are taken
// out at the next rewrite instead, at the latest when the vault closes or
// opens. Every other write that deletes or replaces a record has the file
// rewritten before Update returns.
func (t *Tx) Routine() { t.routine = true }

// View runs fn in a read-only transaction.
func (s *Store) View(fn func(*Tx) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrRefused
	}
	return s.db.View(func(tx *bolt.Tx) error { return fn(&Tx{s: s, tx: tx}) })
}

// Update runs fn in one write transaction and counts one generation. Nothing
// fn wrote is kept unless it returns nil.
//
// When fn deleted or replaced a record, and did not call Routine, the file
// is rewritten with its live records only before Update returns, so what
// was removed is gone from it. If the rewrite cannot be made, such as on a
// full disk, the change stays made and the next write, Close or open tries
// again.
func (s *Store) Update(fn func(*Tx) error) error {
	if err := s.update(fn); err != nil {
		return err
	}
	if !s.owed.Load() {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Another write's rewrite, or Close, may have made it meanwhile. One that
	// cannot be made stays owed.
	if !s.closed && s.owed.Load() {
		_ = s.rewrite()
	}
	return nil
}

// update makes the write, and says what rewrite it leaves due before it lets
// go of mu: a Close waiting for it must find that out.
func (s *Store) update(fn func(*Tx) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrRefused
	}
	t := &Tx{s: s, writable: true}
	err := s.db.Update(func(tx *bolt.Tx) error {
		m, err := readMeta(tx)
		if err != nil {
			return err
		}
		*t = Tx{s: s, tx: tx, writable: true}
		if err := fn(t); err != nil {
			return err
		}
		m.Generation++
		return putMeta(tx.Bucket(metaBucket), m)
	})
	if err == nil && t.removed {
		if t.routine {
			s.left.Store(true)
		} else {
			s.owed.Store(true)
		}
	}
	return err
}

// Generation counts the write transactions the vault has committed.
func (t *Tx) Generation() (uint64, error) {
	m, err := readMeta(t.tx)
	return m.Generation, err
}

func (t *Tx) aad(kind, id string, revision uint64) []byte {
	return fmt.Appendf(nil, "rootwell/vault/v1/%s/%s/%s/%d", t.s.instance, kind, id, revision)
}

// Put seals plaintext as the next revision of the record.
func (t *Tx) Put(kind, id string, plaintext []byte) error {
	if !t.writable || !kindName.MatchString(kind) || !recordID.MatchString(id) || len(plaintext) > maxPlaintext {
		return ErrRefused
	}
	b, err := t.tx.CreateBucketIfNotExists([]byte("records/" + kind))
	if err != nil {
		return ErrRefused
	}
	revision := uint64(1)
	if existing := b.Get([]byte(id)); existing != nil {
		var r sealedRecord
		if strictDecode(existing, &r, maxSealed) != nil || r.Revision == 0 || r.Revision == ^uint64(0) {
			return ErrRefused
		}
		revision = r.Revision + 1
		t.removed = true
	}
	var dataKey [32]byte
	if _, err := rand.Read(dataKey[:]); err != nil {
		return ErrRefused
	}
	defer clear(dataKey[:])
	aead, err := randomGCM(dataKey[:])
	if err != nil {
		return ErrRefused
	}
	aad := t.aad(kind, id, revision)
	// Both AEADs come from NewGCMWithRandomNonce, whose API takes a nil nonce
	// and generates and prefixes a random one itself.
	record := sealedRecord{
		Version:  sealVersion,
		Revision: revision,
		Key:      t.s.wrap.Seal(nil, nil, dataKey[:], append([]byte("wrap/"), aad...)), // #nosec G407 -- random-nonce GCM API, never a fixed IV.
		Data:     aead.Seal(nil, nil, plaintext, append([]byte("data/"), aad...)),      // #nosec G407 -- random-nonce GCM API, never a fixed IV.
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return ErrRefused
	}
	return b.Put([]byte(id), encoded)
}

// ErrMissing says a record does not exist, which callers may tell apart from
// a refusal.
var ErrMissing = errors.New("vault record does not exist")

// Get opens a record and returns its plaintext and revision.
func (t *Tx) Get(kind, id string) ([]byte, uint64, error) {
	if !kindName.MatchString(kind) || !recordID.MatchString(id) {
		return nil, 0, ErrRefused
	}
	b := t.tx.Bucket([]byte("records/" + kind))
	if b == nil {
		return nil, 0, ErrMissing
	}
	encoded := b.Get([]byte(id))
	if encoded == nil {
		return nil, 0, ErrMissing
	}
	var r sealedRecord
	if strictDecode(encoded, &r, maxSealed) != nil || r.Version != sealVersion || r.Revision == 0 ||
		len(r.Key) != 12+32+16 || len(r.Data) < 12+16 {
		return nil, 0, ErrRefused
	}
	aad := t.aad(kind, id, r.Revision)
	dataKey, err := t.s.wrap.Open(nil, nil, r.Key, append([]byte("wrap/"), aad...))
	if err != nil {
		return nil, 0, ErrRefused
	}
	defer clear(dataKey)
	aead, err := randomGCM(dataKey)
	if err != nil {
		return nil, 0, ErrRefused
	}
	plaintext, err := aead.Open(nil, nil, r.Data, append([]byte("data/"), aad...))
	if err != nil {
		return nil, 0, ErrRefused
	}
	return plaintext, r.Revision, nil
}

// Delete removes a record. A missing record is not an error.
func (t *Tx) Delete(kind, id string) error {
	if !t.writable || !kindName.MatchString(kind) || !recordID.MatchString(id) {
		return ErrRefused
	}
	b := t.tx.Bucket([]byte("records/" + kind))
	if b == nil || b.Get([]byte(id)) == nil {
		return nil
	}
	if err := b.Delete([]byte(id)); err != nil {
		return err
	}
	t.removed = true
	return nil
}

// IDs lists a kind's record IDs in byte order.
func (t *Tx) IDs(kind string) ([]string, error) {
	if !kindName.MatchString(kind) {
		return nil, ErrRefused
	}
	b := t.tx.Bucket([]byte("records/" + kind))
	if b == nil {
		return nil, nil
	}
	var ids []string
	err := b.ForEach(func(k, _ []byte) error {
		ids = append(ids, string(k))
		return nil
	})
	return ids, err
}

// Check opens every record, so a file damaged or changed without the key
// shows at once, not when a page first reads the record. Rootwell's file
// holds one meta record and buckets of sealed records only; anything else in
// it is refused too. A record opens only under the kind and ID it was sealed
// with, so without the key nobody can add one, of a kind Rootwell knows or
// not; an empty bucket with the name of a kind holds nothing and passes.
// Check changes nothing.
func (s *Store) Check() error {
	return s.View(func(t *Tx) error {
		return t.tx.ForEach(func(name []byte, b *bolt.Bucket) error {
			if bytes.Equal(name, metaBucket) {
				return b.ForEach(func(key, value []byte) error {
					if value == nil || !bytes.Equal(key, metaKey) {
						return ErrRefused
					}
					return nil
				})
			}
			kind, ok := strings.CutPrefix(string(name), "records/")
			if !ok || !kindName.MatchString(kind) {
				return ErrRefused
			}
			return b.ForEach(func(id, value []byte) error {
				if value == nil {
					return ErrRefused
				}
				plaintext, _, err := t.Get(kind, string(id))
				clear(plaintext)
				return err
			})
		})
	})
}

func (s *Store) metaAAD(name string) []byte {
	return []byte("rootwell/vault/v1/" + s.instance + "/meta/" + name)
}

// adoptSealedKeys takes the index and code keys from a vault that has had
// its instance key rotated: they are sealed in the meta record under the
// current wrap key. A vault never rotated derives them from its key.
func (s *Store) adoptSealedKeys(m storeMeta) error {
	if len(m.Index) == 0 && len(m.Codes) == 0 {
		return nil
	}
	index, err := s.wrap.Open(nil, nil, m.Index, s.metaAAD("index"))
	if err != nil || len(index) != 32 {
		return ErrRefused
	}
	codes, err := s.wrap.Open(nil, nil, m.Codes, s.metaAAD("codes"))
	if err != nil || len(codes) != 32 {
		clear(index)
		return ErrRefused
	}
	clear(s.indexKey)
	clear(s.codeKey)
	s.indexKey, s.codeKey = index, codes
	return nil
}

// Rotate moves the vault to a new instance key in one transaction: every
// record's data key is wrapped again under the new key, and the index and
// code keys are sealed under it, so records keep their IDs and one-time codes
// their digests. After it commits, the old key opens nothing in this file; a
// copy made before still opens with the old key only (audit RW-04).
//
// Every record gets a new data key, not only a new wrapping. The pages the
// transaction freed held every record under the old key, so the file is
// rewritten with its live records only right after; if that fails, Close
// and the next open try again, and Compact reports it.
func (s *Store) Rotate(newKey []byte) error {
	if len(newKey) != KeySize {
		return ErrRefused
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrRefused
	}
	salt, err := hex.DecodeString(s.instance)
	if err != nil {
		return ErrRefused
	}
	wrapKey, err := hkdf.Key(sha256.New, newKey, salt, "rootwell/vault/v1/wrap", 32)
	if err != nil {
		return ErrRefused
	}
	defer clear(wrapKey)
	next, err := randomGCM(wrapKey)
	if err != nil {
		return ErrRefused
	}
	err = s.db.Update(func(tx *bolt.Tx) error {
		m, err := readMeta(tx)
		if err != nil {
			return err
		}
		err = tx.ForEach(func(name []byte, b *bolt.Bucket) error {
			kind, ok := strings.CutPrefix(string(name), "records/")
			if !ok {
				return nil
			}
			type entry struct{ id, value []byte }
			var entries []entry
			if err := b.ForEach(func(k, v []byte) error {
				entries = append(entries, entry{bytes.Clone(k), bytes.Clone(v)})
				return nil
			}); err != nil {
				return err
			}
			for _, e := range entries {
				var r sealedRecord
				if strictDecode(e.value, &r, maxSealed) != nil || r.Version != sealVersion || r.Revision == 0 {
					return ErrRefused
				}
				if err := reseal(&r, s.wrap, next, kind, e.id, s.instance); err != nil {
					return err
				}
				encoded, err := json.Marshal(r)
				if err != nil {
					return ErrRefused
				}
				if err := b.Put(e.id, encoded); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		m.Index = next.Seal(nil, nil, s.indexKey, s.metaAAD("index")) // #nosec G407 -- random-nonce GCM API, never a fixed IV.
		m.Codes = next.Seal(nil, nil, s.codeKey, s.metaAAD("codes"))  // #nosec G407 -- random-nonce GCM API, never a fixed IV.
		m.Generation++
		return putMeta(tx.Bucket(metaBucket), m)
	})
	if err != nil {
		return ErrRefused
	}
	s.wrap = next
	_ = s.rewrite()
	return nil
}

// Backup writes a consistent copy of the whole vault to w, in one read
// transaction, while the service keeps running. The copy holds no instance
// key: it opens only with the key the vault had when it was made. It is
// built as a compacted file beside the vault, then streamed and removed.
func (s *Store) Backup(w io.Writer) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0, ErrRefused
	}
	// A compacted copy holds the live records only: no freed page, so neither
	// a deleted key nor a record under an earlier key goes out with it.
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return 0, ErrRefused
	}
	name := dbName + ".backup-" + hex.EncodeToString(suffix[:])
	defer func() { _ = s.root.Remove(name) }()
	if err := s.compactInto(name); err != nil {
		return 0, err
	}
	f, err := s.root.Open(name)
	if err != nil {
		return 0, ErrRefused
	}
	defer f.Close()
	return io.Copy(w, f)
}

// reseal opens a sealed record with the old wrap key and seals its data again
// under a new data key, wrapped by next.
func reseal(r *sealedRecord, old, next cipher.AEAD, kind string, id []byte, instance string) error {
	aad := fmt.Appendf(nil, "rootwell/vault/v1/%s/%s/%s/%d", instance, kind, id, r.Revision)
	wrapAAD, dataAAD := append([]byte("wrap/"), aad...), append([]byte("data/"), aad...)
	oldKey, err := old.Open(nil, nil, r.Key, wrapAAD)
	if err != nil {
		return ErrRefused
	}
	defer clear(oldKey)
	oldData, err := randomGCM(oldKey)
	if err != nil {
		return ErrRefused
	}
	plaintext, err := oldData.Open(nil, nil, r.Data, dataAAD)
	if err != nil {
		return ErrRefused
	}
	defer clear(plaintext)
	var newKey [32]byte
	if _, err := rand.Read(newKey[:]); err != nil {
		return ErrRefused
	}
	defer clear(newKey[:])
	newData, err := randomGCM(newKey[:])
	if err != nil {
		return ErrRefused
	}
	r.Data = newData.Seal(nil, nil, plaintext, dataAAD) // #nosec G407 -- random-nonce GCM API, never a fixed IV.
	r.Key = next.Seal(nil, nil, newKey[:], wrapAAD)     // #nosec G407 -- random-nonce GCM API, never a fixed IV.
	return nil
}

// compactInto writes the live records of s into a new bbolt file name in the
// vault's directory, leaving out every freed page.
func (s *Store) compactInto(name string) error {
	_ = s.root.Remove(name)
	dst, err := bolt.Open(name, 0o600, &bolt.Options{Timeout: time.Second,
		OpenFile: func(_ string, flags int, mode os.FileMode) (*os.File, error) {
			return s.root.OpenFile(name, flags|os.O_EXCL, mode)
		}})
	if err != nil {
		return ErrRefused
	}
	if err := bolt.Compact(dst, s.db, 0); err != nil {
		_ = dst.Close()
		_ = s.root.Remove(name)
		return ErrRefused
	}
	if err := dst.Close(); err != nil {
		_ = s.root.Remove(name)
		return ErrRefused
	}
	return nil
}

// rewrite replaces the vault file with a compacted copy of its live records,
// so no page of it keeps a record that was removed or replaced. s.mu must be
// held for writing. If the copy cannot be made, the vault stays as it was. If
// the copy took the vault's place but the directory could not be synced, a
// power cut could bring the old file back, so that too is reported. After
// either the rewrite stays owed, so the next write, Close or open tries again.
//
// On Linux the copy is opened, so it holds bbolt's lock, before it is renamed
// over the vault: no other process can open the vault in between, and the
// old file goes when its last handle closes. Elsewhere a file in use cannot
// be renamed over, so the vault is closed first and opened again.
func (s *Store) rewrite() error {
	s.owed.Store(true)
	if err := s.compactInto(rewriteName); err != nil {
		return err
	}
	if !renameOverOpen {
		return s.reopenRewritten()
	}
	before, err := s.root.Lstat(rewriteName)
	var next *bolt.DB
	var sound bool
	if err == nil {
		next, sound, err = s.openFile(rewriteName, before, false)
	}
	if err == nil {
		if err = s.verify(next); err == nil && !sound {
			// bbolt has just written it, so this does not happen; but the next
			// write would go into it, and the file it replaces is good.
			err = ErrRefused
		}
		if err == nil {
			err = s.root.Rename(rewriteName, dbName)
		}
		if err != nil {
			_ = next.Close()
		}
	}
	if err != nil {
		_ = s.root.Remove(rewriteName)
		return ErrRefused
	}
	syncErr := s.syncDir(s.root)
	_ = s.db.Close()
	s.db, s.sound = next, sound
	if syncErr != nil {
		return ErrRefused
	}
	s.left.Store(false)
	s.owed.Store(false)
	return nil
}

// reopenRewritten puts the compacted copy in place where an open file cannot
// be renamed over. If the vault does not open again, the store closes.
func (s *Store) reopenRewritten() error {
	closeErr := s.db.Close()
	renameErr := s.root.Rename(rewriteName, dbName)
	_ = s.root.Remove(rewriteName)
	before, err := s.root.Lstat(dbName)
	var db *bolt.DB
	var sound bool
	if err == nil {
		db, sound, err = s.openFile(dbName, before, false)
	}
	if err == nil {
		if err = s.verify(db); err != nil {
			_ = db.Close()
		}
	}
	if err != nil {
		s.closed = true
		_ = s.root.Close()
		return ErrRefused
	}
	s.db, s.sound = db, sound
	if closeErr != nil || renameErr != nil || !sound {
		return ErrRefused
	}
	s.left.Store(false)
	s.owed.Store(false)
	return nil
}

// compact rewrites the vault file with its live records only, and closes the
// store: freed pages, such as those a rotation or a delete left, are gone.
func (s *Store) compact() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrRefused
	}
	err := s.rewrite()
	s.mu.Unlock()
	if closeErr := s.Close(); err == nil {
		err = closeErr
	}
	return err
}

// Compact rewrites the vault in dir with its live records only, with the
// service stopped, and reports whether it could. Open already tries the same
// rewrite; after a rotation, this is how the command learns that no page
// holding a record under the old key is left.
func Compact(dir string, key []byte) error {
	s, err := Open(dir, key)
	if err != nil {
		return err
	}
	return s.compact()
}
