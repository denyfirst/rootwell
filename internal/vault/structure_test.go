package vault

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// boltFile makes a bbolt file with the page size, runs the writes in it one
// transaction each, and returns its bytes.
func boltFile(t testing.TB, pageSize int, writes ...func(*bolt.Tx) error) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file.db")
	db, err := bolt.Open(path, 0o600, &bolt.Options{PageSize: pageSize, NoSync: true, NoGrowSync: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, write := range writes {
		if err := db.Update(write); err != nil {
			t.Fatal(err)
		}
	}
	// bbolt's own checker agrees that the file is whole.
	if err := db.View(func(tx *bolt.Tx) error {
		for err := range tx.Check() {
			t.Errorf("bbolt's check: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// records writes n values of size bytes into the bucket.
func records(bucket string, n, size int) func(*bolt.Tx) error {
	return func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(bucket))
		if err != nil {
			return err
		}
		for i := range n {
			if err := b.Put(fmt.Appendf(nil, "%06d", i), bytes.Repeat([]byte{'v'}, size)); err != nil {
				return err
			}
		}
		return nil
	}
}

// Whatever bbolt writes passes: a whole vault must never be refused.
func TestWhatBboltWritesPassesTheStructureCheck(t *testing.T) {
	drop := func(bucket string, from, to int) func(*bolt.Tx) error {
		return func(tx *bolt.Tx) error {
			for i := from; i < to; i++ {
				if err := tx.Bucket([]byte(bucket)).Delete(fmt.Appendf(nil, "%06d", i)); err != nil {
					return err
				}
			}
			return nil
		}
	}
	nothing := func(*bolt.Tx) error { return nil }
	for _, c := range []struct {
		name   string
		writes []func(*bolt.Tx) error
	}{
		{"a new file", nil},
		{"empty writes", []func(*bolt.Tx) error{nothing, nothing, nothing}},
		{"an empty bucket", []func(*bolt.Tx) error{records("a", 0, 0)}},
		{"a small bucket", []func(*bolt.Tx) error{records("a", 3, 20)}},
		{"empty values", []func(*bolt.Tx) error{records("a", 500, 0)}},
		{"many records", []func(*bolt.Tx) error{records("a", 5000, 60), records("b", 10, 60)}},
		{"records larger than a page", []func(*bolt.Tx) error{records("a", 3, 70000), records("b", 1, 1<<20)}},
		{"deleted records", []func(*bolt.Tx) error{records("a", 3000, 200), drop("a", 10, 2900), records("b", 5, 9000)}},
		{"everything deleted", []func(*bolt.Tx) error{records("a", 3000, 200), drop("a", 0, 3000)}},
		{"a bucket removed", []func(*bolt.Tx) error{records("a", 900, 200), records("b", 2, 20), func(tx *bolt.Tx) error { return tx.DeleteBucket([]byte("a")) }}},
		{"buckets in buckets", []func(*bolt.Tx) error{func(tx *bolt.Tx) error {
			b, err := tx.CreateBucket([]byte("a"))
			if err != nil {
				return err
			}
			for i := range 300 {
				in, err := b.CreateBucket(fmt.Appendf(nil, "in-%04d", i))
				if err != nil {
					return err
				}
				if err := in.Put([]byte("key"), bytes.Repeat([]byte{'v'}, i*5)); err != nil {
					return err
				}
			}
			return nil
		}}},
	} {
		for _, pageSize := range []int{1024, 4096, 16384, 65536} {
			t.Run(fmt.Sprintf("%s/%d", c.name, pageSize), func(t *testing.T) {
				t.Parallel()
				raw := boltFile(t, pageSize, c.writes...)
				if sound, err := checkStructure(bytes.NewReader(raw), int64(len(raw))); err != nil || !sound {
					t.Fatalf("a whole file is sound %v: %v", sound, err)
				}
			})
		}
	}
}

// A write ends with its meta, in the one of the two places the write before
// did not use. The newer one counts, and the other when it is half written,
// exactly as for bbolt: a check of another state of the file proves nothing.
func TestTheNewestWholeMetaCounts(t *testing.T) {
	order := binary.NativeEndian
	for _, pageSize := range []int{1024, 4096, 65536} {
		// One write later the newer meta is in the other place.
		for _, raw := range [][]byte{boltFile(t, pageSize, records("a", 3, 20)), boltFile(t, pageSize, records("a", 3, 20), records("b", 3, 20))} {
			meta := func(file []byte, i int) []byte { return file[i*pageSize+headerSize:] }
			tx := [2]uint64{order.Uint64(meta(raw, 0)[48:]), order.Uint64(meta(raw, 1)[48:])}
			last, before := 0, 1
			if tx[1] > tx[0] {
				last, before = 1, 0
			}
			read := func(change func(file []byte)) (boltMeta, error) {
				file := bytes.Clone(raw)
				change(file)
				return newestMeta(bytes.NewReader(file), int64(len(file)))
			}
			if m, err := read(func([]byte) {}); err != nil || m.tx != tx[last] || m.pageSize != int64(pageSize) {
				t.Errorf("%d: read write %d, want %d: %v", pageSize, m.tx, tx[last], err)
			}
			if m, err := read(func(file []byte) { meta(file, last)[20] ^= 1 }); err != nil || m.tx != tx[before] {
				t.Errorf("%d: with the last meta torn read write %d, want %d: %v", pageSize, m.tx, tx[before], err)
			}
			if m, err := read(func(file []byte) { meta(file, before)[20] ^= 1 }); err != nil || m.tx != tx[last] {
				t.Errorf("%d: with the earlier meta torn read write %d, want %d: %v", pageSize, m.tx, tx[last], err)
			}
			// bbolt goes by the first whole meta for the page size of both.
			if m, err := read(func(file []byte) {
				order.PutUint32(meta(file, 1)[8:], uint32(2*pageSize))
				order.PutUint64(meta(file, 1)[48:], 1000)
				sealMeta(meta(file, 1))
			}); !errors.Is(err, ErrDamaged) {
				t.Errorf("%d: the last meta with another page size: %+v %v", pageSize, m, err)
			}
		}
	}
}

// A freelist of more than 65,534 pages keeps its length in its first entry.
func TestAVeryLongFreelistPassesTheStructureCheck(t *testing.T) {
	// The list fills its pages to the last byte.
	const listPages = 520
	const pageSize = 1024
	const free = (listPages*pageSize - headerSize - 8) / 8
	if free <= 0xFFFF {
		t.Fatalf("%d free pages still fit the header", free)
	}
	pages := 2 + 1 + listPages + free
	raw := make([]byte, pages*pageSize)
	order := binary.NativeEndian
	for i := range 2 {
		meta := raw[i*pageSize+headerSize:]
		order.PutUint32(meta, boltMagic)
		order.PutUint32(meta[4:], boltVersion)
		order.PutUint32(meta[8:], pageSize)
		order.PutUint64(meta[16:], 2)
		order.PutUint64(meta[32:], 3)
		order.PutUint64(meta[40:], uint64(pages))
		order.PutUint64(meta[48:], uint64(i))
		sealMeta(meta)
	}
	putHeader := func(id, kind, count, more int) []byte {
		page := raw[id*pageSize:]
		order.PutUint64(page, uint64(id))
		order.PutUint16(page[8:], uint16(kind))
		order.PutUint16(page[10:], uint16(count))
		order.PutUint32(page[12:], uint32(more))
		return page[headerSize:]
	}
	putHeader(2, leafPage, 0, 0)
	list := putHeader(3, freelistPage, 0xFFFF, listPages-1)
	order.PutUint64(list, free)
	for i := range free {
		order.PutUint64(list[8+8*i:], uint64(3+listPages+i))
	}
	if sound, err := checkStructure(bytes.NewReader(raw), int64(len(raw))); err != nil || !sound {
		t.Fatalf("a whole file is sound %v: %v", sound, err)
	}
	// bbolt reads this file as whole too, so the one above is no invention.
	path := filepath.Join(t.TempDir(), "long.db")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	if n := db.Stats().FreePageN; n != free {
		t.Errorf("bbolt reads %d free pages, want %d", n, free)
	}
	_ = db.Close()
	order.PutUint64(list, free+1)
	if _, err := checkStructure(bytes.NewReader(raw), int64(len(raw))); !errors.Is(err, ErrDamaged) {
		t.Fatalf("a freelist longer than its pages: %v", err)
	}
}

func sealMeta(meta []byte) {
	sum := fnv.New64a()
	_, _ = sum.Write(meta[:56])
	binary.NativeEndian.PutUint64(meta[56:], sum.Sum64())
}

// vaultFile is a closed vault's file with records of every size in it.
func vaultFile(t testing.TB, key []byte) []byte {
	t.Helper()
	dir := t.TempDir()
	s, err := open(dir, key, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 40 {
		if err := s.Update(func(tx *Tx) error {
			return tx.Put("certificate-key", s.Index("certificate-key", fmt.Sprint(i)), bytes.Repeat([]byte{'k'}, 1500))
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Update(func(tx *Tx) error { return tx.Put("account", "owner", bytes.Repeat([]byte{'a'}, 30000)) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, dbName))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// inTree says which pages the file's records are in. A page bbolt freed keeps
// what was in it, so its looks do not tell.
func inTree(t testing.TB, raw []byte) (boltMeta, []bool) {
	t.Helper()
	m, err := newestMeta(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	c := &fileCheck{f: bytes.NewReader(raw), pageSize: m.pageSize, seen: make([]bool, m.pages)}
	if err := c.tree(m.root, place{top: true}); err != nil {
		t.Fatal(err)
	}
	return m, c.seen
}

// findPage returns the number of the first page of the kind records are in,
// below the top one, which holds the buckets.
func findPage(t testing.TB, raw []byte, kind uint16) int {
	t.Helper()
	m, used := inTree(t, raw)
	for id := 2; id < int(m.pages); id++ {
		page := raw[id*int(m.pageSize):]
		if used[id] && uint64(id) != m.root && binary.NativeEndian.Uint16(page[8:]) == kind {
			return id
		}
	}
	t.Fatalf("no page of kind %#x", kind)
	return 0
}

// A vault file that is cut short or overwritten in part opens as nothing: it
// is refused as damaged before bbolt reads it, never a panic, and stays as it
// is with nothing beside it.
func TestADamagedVaultFileIsRefusedAndLeftAlone(t *testing.T) {
	key := testKey(t)
	raw := vaultFile(t, key)
	m, err := newestMeta(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	size := int(m.pageSize)
	order := binary.NativeEndian
	leaf, branch, list := findPage(t, raw, leafPage), findPage(t, raw, branchPage), int(m.freelist)
	// bothMetas changes the metas and makes them whole again.
	bothMetas := func(file []byte, change func(meta []byte)) {
		for i := range 2 {
			meta := file[i*size+headerSize:]
			change(meta)
			sealMeta(meta)
		}
	}
	for _, c := range []struct {
		name   string
		damage func(file []byte) []byte
	}{
		{"an empty file", func([]byte) []byte { return nil }},
		{"another kind of file", func([]byte) []byte { return bytes.Repeat([]byte("not a vault\n"), 2000) }},
		{"only the metas left", func(file []byte) []byte { return file[:2*size] }},
		{"cut in half", func(file []byte) []byte { return file[:len(file)/2] }},
		{"its last page in use cut off", func(file []byte) []byte { return file[:(int(m.pages)-1)*size] }},
		{"its last page in use cut short", func(file []byte) []byte { return file[:int(m.pages)*size-1] }},
		{"both metas torn", func(file []byte) []byte {
			file[headerSize+20] ^= 1
			file[size+headerSize+20] ^= 1
			return file
		}},
		{"a page of no type", func(file []byte) []byte { order.PutUint16(file[leaf*size+8:], 0x40); return file }},
		{"a page that says it is another", func(file []byte) []byte { order.PutUint64(file[leaf*size:], uint64(leaf+1)); return file }},
		{"a page overwritten with zeros", func(file []byte) []byte { clear(file[leaf*size : (leaf+1)*size]); return file }},
		{"a page that points back at itself", func(file []byte) []byte {
			order.PutUint64(file[branch*size+headerSize+8:], uint64(branch))
			return file
		}},
		{"a page that points outside the file", func(file []byte) []byte {
			order.PutUint64(file[branch*size+headerSize+8:], 1<<40)
			return file
		}},
		{"a record that starts outside its page", func(file []byte) []byte {
			order.PutUint32(file[leaf*size+headerSize+4:], 1<<31)
			return file
		}},
		{"a record that ends outside the file", func(file []byte) []byte {
			order.PutUint32(file[leaf*size+headerSize+12:], 0xFFFFFFF0)
			return file
		}},
		{"more records than its page holds", func(file []byte) []byte { order.PutUint16(file[leaf*size+10:], 0xFFFF); return file }},
		{"more records than its page holds, with nothing in them", func(file []byte) []byte {
			// With the pages that follow as part of it, so nothing refuses sooner.
			more := int(order.Uint32(file[leaf*size+12:]))
			clear(file[leaf*size+headerSize : (leaf+1+more)*size])
			order.PutUint16(file[leaf*size+10:], 0xFFFF)
			return file
		}},
		{"a page with more pages than the file", func(file []byte) []byte { order.PutUint32(file[leaf*size+12:], 0xFFFFFFFF); return file }},
		{"a branch to nothing", func(file []byte) []byte { order.PutUint16(file[branch*size+10:], 0); return file }},
		{"a record beside the buckets", func(file []byte) []byte {
			root := int(m.root)*size + headerSize
			order.PutUint32(file[root:], 0)
			return file
		}},
		{"keys out of order", func(file []byte) []byte {
			at := branch*size + headerSize
			file[at+int(order.Uint32(file[at:]))] = 0xFF
			return file
		}},
		{"a freelist that is a record page", func(file []byte) []byte { order.PutUint16(file[list*size+8:], leafPage); return file }},
		{"a freelist that names a page in use", func(file []byte) []byte {
			order.PutUint16(file[list*size+10:], 1)
			order.PutUint64(file[list*size+headerSize:], uint64(leaf))
			return file
		}},
		{"no freelist", func(file []byte) []byte {
			bothMetas(file, func(meta []byte) { order.PutUint64(meta[32:], ^uint64(0)) })
			return file
		}},
		{"a root that is a meta", func(file []byte) []byte {
			bothMetas(file, func(meta []byte) { order.PutUint64(meta[16:], 0) })
			return file
		}},
		{"a page size of nothing", func(file []byte) []byte {
			bothMetas(file, func(meta []byte) { order.PutUint32(meta[8:], 0) })
			return file
		}},
		{"a page size that is not its own", func(file []byte) []byte {
			bothMetas(file, func(meta []byte) { order.PutUint32(meta[8:], uint32(2*size)) })
			return file
		}},
		{"a page count past any file", func(file []byte) []byte {
			bothMetas(file, func(meta []byte) { order.PutUint64(meta[40:], 1<<62) })
			return file
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, dbName)
			damaged := c.damage(bytes.Clone(raw))
			if err := os.WriteFile(path, damaged, 0o600); err != nil {
				t.Fatal(err)
			}
			if s, err := open(dir, key, false); !errors.Is(err, ErrDamaged) || !errors.Is(err, ErrRefused) {
				if err == nil {
					_ = s.Close()
				}
				t.Fatalf("opened: %v", err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, damaged) {
				t.Fatalf("the refused file was changed: %v", err)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Fatalf("a refused open left %v: %v", entries, err)
			}
		})
	}
	// The same file undamaged, and the wrong key, are told apart from it.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, dbName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := open(dir, testKey(t), false); !errors.Is(err, ErrRefused) || errors.Is(err, ErrDamaged) {
		t.Fatalf("a whole vault with another key: %v", err)
	}
	s, err := open(dir, key, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Check(); err != nil {
		t.Fatal(err)
	}
}

// smallFile is a file of small pages with every kind of page in it, so a
// change of any byte is tried quickly.
func smallFile(t testing.TB) []byte {
	return boltFile(t, 1024, records("meta", 1, 100), records("records/account", 2, 60),
		records("records/certificate", 12, 400), records("records/certificate-key", 1, 3000), records("records/note", 3, 10))
}

// asTheVaultReads returns a function that does with a file that passed the
// structure check what opening the vault does: bbolt opens it and copies
// every record out.
func asTheVaultReads(t testing.TB) func(t testing.TB, raw []byte) {
	t.Helper()
	dir := t.TempDir()
	copied, err := bolt.Open(filepath.Join(dir, "copy.db"), 0o600, &bolt.Options{NoSync: true, NoGrowSync: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = copied.Close() })
	return func(t testing.TB, raw []byte) {
		t.Helper()
		path := filepath.Join(dir, "file.db")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		db, err := bolt.Open(path, 0o600, &bolt.Options{NoSync: true, NoGrowSync: true})
		if err != nil {
			t.Fatalf("a file that passed does not open: %v", err)
		}
		defer db.Close()
		_ = bolt.Compact(copied, db, 0)
		if err := copied.Update(func(tx *bolt.Tx) error {
			var names [][]byte
			if err := tx.ForEach(func(name []byte, _ *bolt.Bucket) error {
				names = append(names, bytes.Clone(name))
				return nil
			}); err != nil {
				return err
			}
			for _, name := range names {
				if err := tx.DeleteBucket(name); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// Every byte that says how the file holds together is changed in turn. What
// the check lets through, bbolt must read to the end without a panic.
func TestWhatPassesTheStructureCheckBboltReads(t *testing.T) {
	raw := smallFile(t)
	read := asTheVaultReads(t)
	m, used := inTree(t, raw)
	used[m.freelist] = true
	refused, passed := 0, 0
	try := func(at int, value byte) {
		if raw[at] == value {
			return
		}
		changed := bytes.Clone(raw)
		changed[at] = value
		if _, err := checkStructure(bytes.NewReader(changed), int64(len(changed))); err != nil {
			refused++
			return
		}
		passed++
		// The vault is kept on Linux only; elsewhere opening a file so often
		// is slow, and every eighth is enough.
		if runtime.GOOS == "linux" || passed%8 == 0 {
			read(t, changed)
		}
	}
	for id := range int(m.pages) {
		// A page no record uses says nothing, whatever is in it.
		if id > 1 && !used[id] {
			continue
		}
		start := id * int(m.pageSize)
		// The header and the first elements, and the bucket entries: a value
		// byte further on says nothing of the structure.
		for at := start; at < start+headerSize+3*elementSize; at++ {
			try(at, 0)
			try(at, raw[at]^1)
			try(at, 0xFF)
		}
	}
	t.Logf("%d changes refused, %d let through", refused, passed)
	if refused < 200 || passed < 50 {
		t.Fatal("this test sees too little")
	}
}

// FuzzCheckStructure changes a whole file in two places. The check must
// refuse it, or bbolt must read it, and write into it where the check calls it
// sound; nothing may panic or run on.
func FuzzCheckStructure(f *testing.F) {
	raw := smallFile(f)
	read := asTheVaultReads(f)
	f.Add(uint32(0), []byte{}, uint32(0), []byte{})
	f.Add(uint32(2*1024+8), []byte{0x40}, uint32(3*1024+12), []byte{1})
	f.Add(uint32(16+8), []byte{0, 8}, uint32(1024+16+8), []byte{0, 8})
	f.Add(uint32(len(raw)-1), []byte(strings.Repeat("x", 40)), uint32(4*1024+16), []byte{0xFF, 0xFF, 0xFF, 0xFF})
	f.Fuzz(func(t *testing.T, at uint32, change []byte, at2 uint32, change2 []byte) {
		file := bytes.Clone(raw)
		copy(file[int(at)%len(file):], change)
		copy(file[int(at2)%len(file):], change2)
		// The metas are made whole again, so a change to them is reached too.
		sealMeta(file[headerSize:])
		sealMeta(file[1024+headerSize:])
		sound, err := checkStructure(bytes.NewReader(file), int64(len(file)))
		if err != nil {
			return
		}
		read(t, file)
		if sound {
			if err := writtenInto(t, file); err != nil {
				t.Errorf("a file called sound: %v", err)
			}
		}
	})
}
