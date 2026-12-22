package vault

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// An element of a page made by hand: a record, a bucket or a way down.
type element struct {
	flags uint32
	child uint64
	key   []byte
	value []byte
}

// madePage is the page id with the elements laid out as bbolt lays them.
func madePage(pageSize, id int, kind uint16, elements ...element) []byte {
	order := binary.NativeEndian
	data := make([]byte, headerSize+len(elements)*elementSize)
	for i, e := range elements {
		at := headerSize + i*elementSize
		pos := uint32(len(data) - at)
		if kind == branchPage {
			order.PutUint32(data[at:], pos)
			order.PutUint32(data[at+4:], uint32(len(e.key)))
			order.PutUint64(data[at+8:], e.child)
		} else {
			order.PutUint32(data[at:], e.flags)
			order.PutUint32(data[at+4:], pos)
			order.PutUint32(data[at+8:], uint32(len(e.key)))
			order.PutUint32(data[at+12:], uint32(len(e.value)))
		}
		data = append(append(data, e.key...), e.value...)
	}
	more := (len(data) - 1) / pageSize
	data = append(data, make([]byte, (more+1)*pageSize-len(data))...)
	order.PutUint64(data, uint64(id))
	order.PutUint16(data[8:], kind)
	order.PutUint16(data[10:], uint16(len(elements)))
	order.PutUint32(data[12:], uint32(more))
	return data
}

// madeFile is a file whose page 3 holds one bucket, which starts at page 4.
// Page 2 is an empty list of free pages, and pages come from page 4 on.
func madeFile(pageSize int, pages ...[]byte) []byte {
	order := binary.NativeEndian
	bucket := make([]byte, bucketHeader)
	order.PutUint64(bucket, 4)
	raw := make([]byte, 2*pageSize)
	for _, p := range append([][]byte{madePage(pageSize, 2, freelistPage), madePage(pageSize, 3, leafPage, element{flags: bucketEntry, key: []byte("b"), value: bucket})}, pages...) {
		raw = append(raw, p...)
	}
	for i := range 2 {
		order.PutUint64(raw[i*pageSize:], uint64(i))
		order.PutUint16(raw[i*pageSize+8:], 0x04)
		meta := raw[i*pageSize+headerSize:]
		order.PutUint32(meta, boltMagic)
		order.PutUint32(meta[4:], boltVersion)
		order.PutUint32(meta[8:], uint32(pageSize))
		order.PutUint64(meta[16:], 3)
		order.PutUint64(meta[32:], 2)
		order.PutUint64(meta[40:], uint64(len(raw)/pageSize))
		order.PutUint64(meta[48:], uint64(i))
		sealMeta(meta)
	}
	return raw
}

// countedWrites is the file with its newer meta saying it is write n.
func countedWrites(raw []byte, pageSize int, n uint64) []byte {
	meta := raw[pageSize+headerSize:]
	binary.NativeEndian.PutUint64(meta[48:], n)
	sealMeta(meta)
	return raw
}

func leafOf(pageSize, id int, keys ...string) []byte {
	var elements []element
	for _, key := range keys {
		elements = append(elements, element{key: []byte(key), value: []byte("value of " + key)})
	}
	return madePage(pageSize, id, leafPage, elements...)
}

func branchOf(pageSize, id int, ways ...any) []byte {
	var elements []element
	for i := 0; i < len(ways); i += 2 {
		elements = append(elements, element{key: []byte(ways[i].(string)), child: uint64(ways[i+1].(int))})
	}
	return madePage(pageSize, id, branchPage, elements...)
}

// Each rule on its own: one file keeps them all, and each other breaks one
// alone, so that no other rule can refuse it. A file that is only odd can be
// read, but is not written into.
func TestEachRuleOfTheStructureCheckStandsAlone(t *testing.T) {
	const size = 1024
	tree := func(low string, second, third []byte) []byte {
		// Two branches under one, so the last page of the first has its upper
		// bound from the page above.
		return madeFile(size, branchOf(size, 4, "b", 5, "m", 6), branchOf(size, 5, "b", 7, low, 8), branchOf(size, 6, "m", 9, "r", 10),
			leafOf(size, 7, "b", "c", "d"), second, third, leafOf(size, 10, "r", "s"))
	}
	second, third := leafOf(size, 8, "f", "g", "h"), leafOf(size, 9, "m", "n")
	// n branches, each the one way of the branch before.
	chain := func(n int) []byte {
		var pages [][]byte
		for i := range n {
			pages = append(pages, branchOf(size, 4+i, "b", 5+i))
		}
		return madeFile(size, append(pages, leafOf(size, 4+n, "b", "c"))...)
	}
	nested := func(n int) []byte {
		return boltFile(t, size, func(tx *bolt.Tx) error {
			b, err := tx.CreateBucket([]byte("a"))
			for range n - 1 {
				if err != nil {
					return err
				}
				b, err = b.CreateBucket([]byte("a"))
			}
			return err
		})
	}
	bent := func(raw []byte, at int, value uint32) []byte {
		binary.NativeEndian.PutUint32(raw[at:], value)
		return raw
	}
	firstElement := 4*size + headerSize
	shared := func(count, more int) []byte {
		// Every record starts where its key lies and runs to the page's end.
		var elements []element
		for i := range count {
			elements = append(elements, element{key: fmt.Appendf(nil, "%04d", i)})
		}
		elements[count-1].value = make([]byte, more)
		page := madePage(size, 4, leafPage, elements...)
		for i := range count {
			at := headerSize + i*elementSize
			end := headerSize + count*(elementSize+4) + more
			from := headerSize + count*elementSize + 4*i + 4
			binary.NativeEndian.PutUint32(page[at+12:], uint32(end-from))
		}
		return madeFile(size, page)
	}
	sharedKeys := func(ways, more int) []byte {
		// Each key starts where it lies and runs to the end of the last.
		var data []byte
		for i := range ways {
			data = append(data, byte(i+1))
		}
		data = append(data, bytes.Repeat([]byte("z"), more)...)
		var elements []element
		for i := range ways {
			elements = append(elements, element{key: data[i : i+1], child: uint64(5 + i)})
		}
		elements[ways-1].key = data[ways-1:]
		pages := [][]byte{madePage(size, 4, branchPage, elements...)}
		for i := range ways {
			binary.NativeEndian.PutUint32(pages[0][headerSize+i*elementSize+4:], uint32(len(data)-i))
			pages = append(pages, madePage(size, 5+i, leafPage, element{key: data[i:], value: []byte("v")}))
		}
		return madeFile(size, pages...)
	}
	const (
		sound = iota
		odd
		damaged
	)
	for _, c := range []struct {
		name string
		file []byte
		want int
	}{
		{"every rule kept", tree("f", second, third), sound},
		{"two keys of a page in each other's place", tree("f", leafOf(size, 8, "f", "h", "g"), third), damaged},
		{"a key twice", tree("f", leafOf(size, 8, "f", "g", "g"), third), damaged},
		{"a page that starts below its place", tree("f", leafOf(size, 8, "e", "g"), third), damaged},
		{"a page that starts above its place", tree("e", second, third), odd},
		{"a page that ends in the next one's place", tree("d", second, third), damaged},
		{"a last page that ends past the branch above", tree("f", leafOf(size, 8, "f", "m"), third), damaged},
		{"a page of nothing", tree("f", leafOf(size, 8), third), odd},
		{"a branch with one way", madeFile(size, branchOf(size, 4, "b", 5), leafOf(size, 5, "b", "c")), odd},
		{"a leaf beside a branch", madeFile(size, branchOf(size, 4, "b", 5, "m", 6), branchOf(size, 5, "b", 7, "f", 8),
			leafOf(size, 6, "m", "n"), leafOf(size, 7, "b", "c"), leafOf(size, 8, "f", "g")), odd},
		{"more writes than can be counted on", countedWrites(madeFile(size, leafOf(size, 4, "b")), size, 1<<62+1), odd},
		{"as many writes as can be counted on", countedWrites(madeFile(size, leafOf(size, 4, "b")), size, 1<<62-100), sound},
		{"a record without a key", madeFile(size, madePage(size, 4, leafPage, element{value: []byte("v")})), damaged},
		{"a record of no known kind", bent(madeFile(size, leafOf(size, 4, "b")), firstElement, 2), odd},
		{"a gap before a record", bent(madeFile(size, leafOf(size, 4, "b")), firstElement+4, elementSize+3), odd},
		{"a branch as deep as may be", chain(maxTreeDepth - 1), odd},
		{"a branch too deep", chain(maxTreeDepth), damaged},
		{"buckets as deep as may be", nested(maxTreeDepth - 1), sound},
		{"buckets too deep", nested(maxTreeDepth), damaged},
		{"records that share their bytes", shared(50, 9000), damaged},
		{"one record that runs to the page's end", shared(1, 9000), sound},
		{"ways whose keys share their bytes", sharedKeys(10, 800), damaged},
		{"two ways whose keys share a few bytes", sharedKeys(2, 300), odd},
	} {
		got := damaged
		isSound, err := checkStructure(bytes.NewReader(c.file), int64(len(c.file)))
		if isSound {
			got = sound
		} else if err == nil {
			got = odd
		} else if !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", c.name, err)
		}
		if got != c.want {
			t.Errorf("%s: %s, want %s", c.name, [...]string{"sound", "odd", "damaged"}[got], [...]string{"sound", "odd", "damaged"}[c.want])
		}
		if got != damaged {
			asTheVaultReads(t)(t, c.file)
		}
		if got == sound {
			if err := writtenInto(t, c.file); err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
		}
	}
}

// writtenInto has bbolt replace, remove and add records everywhere in the
// file, and says what became of it. The file must stay sound.
func writtenInto(t testing.TB, raw []byte) (err error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file.db")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{NoSync: true, NoGrowSync: true})
	if err != nil {
		return err
	}
	// A read outside the file is a fault, told here as a panic.
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if p := recover(); p != nil {
			// bbolt still holds its locks, so the file cannot be closed.
			err = fmt.Errorf("bbolt panics as it writes: %v", p)
		}
	}()
	for round := range 3 {
		if err := db.Update(func(tx *bolt.Tx) error {
			return tx.ForEach(func(_ []byte, b *bolt.Bucket) error {
				var keys [][]byte
				_ = b.ForEach(func(k, v []byte) error {
					if v != nil {
						keys = append(keys, bytes.Clone(k))
					}
					return nil
				})
				for i, key := range keys {
					var err error
					switch (i + round) % 3 {
					case 0:
						err = b.Put(key, bytes.Repeat([]byte("n"), 200))
					case 1:
						err = b.Delete(key)
					case 2:
						err = b.Put(append(key, 'x'), []byte("more"))
					}
					if err != nil {
						return err
					}
				}
				return nil
			})
		}); err != nil {
			return err
		}
	}
	if err := db.Close(); err != nil {
		return err
	}
	after, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if sound, err := checkStructure(bytes.NewReader(after), int64(len(after))); err != nil || !sound {
		return fmt.Errorf("after bbolt wrote into it the file is sound %v: %v", sound, err)
	}
	return nil
}

// Every byte that says how a file holds together is changed in turn. Where
// the check still calls the file sound, bbolt writes into it without harm.
func TestIntoWhatIsSoundBboltWrites(t *testing.T) {
	raw := boltFile(t, 1024, records("meta", 1, 100), records("records/account", 2, 60),
		records("records/certificate", 40, 200), records("records/note", 3, 10))
	m, used := inTree(t, raw)
	sound, odd := 0, 0
	try := func(at int, value byte) {
		if raw[at] == value {
			return
		}
		changed := bytes.Clone(raw)
		changed[at] = value
		isSound, err := checkStructure(bytes.NewReader(changed), int64(len(changed)))
		if err != nil {
			return
		}
		if !isSound {
			odd++
			return
		}
		sound++
		// Slow where the vault is not kept; every eighth is enough there.
		if runtime.GOOS != "linux" && sound%8 != 0 {
			return
		}
		if err := writtenInto(t, changed); err != nil {
			t.Errorf("byte %d of page %d from %#x to %#x: %v", at%int(m.pageSize), at/int(m.pageSize), raw[at], value, err)
		}
	}
	for id := 2; id < int(m.pages); id++ {
		if !used[id] {
			continue
		}
		start := id * int(m.pageSize)
		kind, count := binary.NativeEndian.Uint16(raw[start+8:]), int(binary.NativeEndian.Uint16(raw[start+10:]))
		reach := min(headerSize+count*elementSize, headerSize+4*elementSize)
		if kind == branchPage {
			// Its keys too: each says where a page is found.
			reach = headerSize + count*(elementSize+6)
		}
		for at := start; at < start+reach; at++ {
			for _, value := range []byte{0, raw[at] ^ 1, raw[at] + 1, raw[at] - 1, 0xFF} {
				try(at, value)
			}
		}
	}
	t.Logf("%d changed files are sound, %d odd", sound, odd)
	if sound < 20 || odd < 20 {
		t.Fatal("this test sees too little")
	}
}

// oddVault is a closed vault's file with one letter of a branch key lowered,
// so that the page below starts above its place.
func oddVault(t *testing.T, key []byte) []byte {
	t.Helper()
	raw := vaultFile(t, key)
	m, err := newestMeta(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	at := findPage(t, raw, branchPage)*int(m.pageSize) + headerSize + elementSize
	order := binary.NativeEndian
	raw[at+int(order.Uint32(raw[at:]))+int(order.Uint32(raw[at+4:]))-1]--
	if sound, err := checkStructure(bytes.NewReader(raw), int64(len(raw))); sound || err != nil {
		t.Fatalf("the changed file is sound %v: %v", sound, err)
	}
	return raw
}

// block keeps the vault in dir from being rewritten, as a full disk does.
func block(t *testing.T, dir string) (unblock func()) {
	t.Helper()
	inTheWay := filepath.Join(dir, rewriteName)
	if err := os.MkdirAll(filepath.Join(inTheWay, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.RemoveAll(inTheWay); err != nil {
			t.Fatal(err)
		}
	}
}

// A file bbolt must not write into is written anew at open, or the vault does
// not open. It used to be written into where that failed, and then lost.
func TestAnOddFileIsRewrittenOrTheVaultStaysShut(t *testing.T) {
	key := testKey(t)
	raw := oddVault(t, key)
	dir := t.TempDir()
	path := filepath.Join(dir, dbName)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	unblock := block(t, dir)
	if s, err := open(dir, key, false); !errors.Is(err, ErrNotRewritten) || errors.Is(err, ErrDamaged) || !errors.Is(err, ErrRefused) {
		if err == nil {
			_ = s.Close()
		}
		t.Fatalf("an odd file that cannot be rewritten: %v", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, raw) {
		t.Fatalf("the file was changed: %v", err)
	}
	unblock()
	s, err := open(dir, key, false)
	if err != nil {
		t.Fatalf("an odd file with room to rewrite it: %v", err)
	}
	var ids []string
	if err := s.View(func(tx *Tx) (err error) { ids, err = tx.IDs("certificate-key"); return err }); err != nil || len(ids) != 40 {
		t.Fatalf("%d records: %v", len(ids), err)
	}
	for _, id := range ids {
		if err := s.Update(func(tx *Tx) error { return tx.Put("certificate-key", id, []byte("new")) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(s.Check(), s.Close()); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if sound, err := checkStructure(bytes.NewReader(after), int64(len(after))); err != nil || !sound {
		t.Fatalf("the rewritten file is sound %v: %v", sound, err)
	}
}

// A sound file opens and takes writes also where it cannot be rewritten, and
// Close then says that, and nothing else.
func TestCloseTellsAFileThatCouldNotBeRewritten(t *testing.T) {
	key := testKey(t)
	dir := t.TempDir()
	path := filepath.Join(dir, dbName)
	if err := os.WriteFile(path, vaultFile(t, key), 0o600); err != nil {
		t.Fatal(err)
	}
	unblock := block(t, dir)
	s, err := open(dir, key, false)
	if err != nil {
		t.Fatalf("a sound file that cannot be rewritten: %v", err)
	}
	if err := s.Update(func(tx *Tx) error { return tx.Put("account", "second", []byte("a")) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); !errors.Is(err, ErrNotRewritten) {
		t.Fatalf("Close: %v", err)
	}
	unblock()
	if s, err = open(dir, key, false); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error { _, _, err := tx.Get("account", "second"); return err }); err != nil {
		t.Fatalf("what was written: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("with room again: %v", err)
	}
}

// Whatever bbolt writes, in whatever order, it may write into again. An open
// on a full disk goes by that: a whole vault called odd would stay shut.
func TestWhateverBboltWroteIsSound(t *testing.T) {
	const files = 40
	for seed := range uint64(files) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(seed, 1))
			pageSize := []int{1024, 4096, 16384}[r.IntN(3)]
			keySize, valueSize := []int{8, 40, 600}[r.IntN(3)], []int{30, 400, 3000, 40000}[r.IntN(4)]
			path := filepath.Join(t.TempDir(), "file.db")
			db, err := bolt.Open(path, 0o600, &bolt.Options{PageSize: pageSize, NoSync: true, NoGrowSync: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			// Few enough keys that they meet again.
			key := func() []byte {
				n := r.IntN(1500)
				return append(fmt.Appendf(nil, "%05d", n), bytes.Repeat([]byte{'k'}, n%keySize)...)
			}
			for write := range 25 {
				if err := db.Update(func(tx *bolt.Tx) error {
					name := fmt.Appendf(nil, "records/%d", r.IntN(3))
					b, err := tx.CreateBucketIfNotExists(name)
					if err != nil {
						return err
					}
					b.FillPercent = []float64{0.1, 0.5, 0.9, 1}[seed%4]
					switch r.IntN(6) {
					case 0, 1, 2:
						for range r.IntN(300) {
							if err := b.Put(key(), make([]byte, r.IntN(valueSize))); err != nil {
								return err
							}
						}
					case 3, 4:
						var keys [][]byte
						share, from := r.IntN(4), key()
						for c, k := b.Cursor(), []byte(nil); ; {
							if k == nil {
								k, _ = c.Seek(from)
							} else {
								k, _ = c.Next()
							}
							if k == nil {
								break
							}
							if share == 0 || r.IntN(share+1) != 0 {
								keys = append(keys, bytes.Clone(k))
							}
						}
						for _, k := range keys {
							if err := b.Delete(k); err != nil {
								return err
							}
						}
					case 5:
						return tx.DeleteBucket(name)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if sound, err := checkStructure(bytes.NewReader(raw), int64(len(raw))); err != nil || !sound {
					t.Fatalf("write %d, pages of %d: sound %v, %v", write, pageSize, sound, err)
				}
			}
		})
	}
}
