package vault

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
)

// ErrDamaged says the vault file is not a whole bbolt file: cut short,
// overwritten in part, or never one. No key opens it.
var ErrDamaged = fmt.Errorf("%w: the file is damaged", ErrRefused)

// The bbolt file format, version 2: numbers are in the machine's byte order.
// Every page starts with a header of its number (8 bytes), type (2), count of
// elements (2) and count of pages that follow as part of it (4). The first
// two pages hold a meta each, and the newer one that is whole counts.
const (
	boltMagic   = 0xED0CDAED
	boltVersion = 2

	metaReach    = 16 + 64
	headerSize   = 16
	elementSize  = 16
	bucketHeader = 16

	branchPage   = 0x01
	leafPage     = 0x02
	freelistPage = 0x10
	bucketEntry  = 0x01

	minPageSize = 1 << 10
	maxPageSize = 1 << 24
	// A bbolt page points at two pages or more, so a vault's tree is never
	// near this deep.
	maxTreeDepth = 64
)

// checkStructure reads the bbolt file f of size bytes and refuses one whose
// pages do not hold together. bbolt trusts its file: a damaged page makes it
// panic, read past the file or walk in a circle, and a backup comes from
// elsewhere. So the file is checked before bbolt reads it.
//
// Every page in use must say it is the page asked for, be of the type its
// place needs, keep its elements inside itself and its keys in order, and be
// reached once. bbolt keeps these rules in every file it writes, so a whole
// vault passes.
func checkStructure(f io.ReaderAt, size int64) error {
	m, err := newestMeta(f, size)
	if err != nil {
		return err
	}
	if m.pages > uint64(size/m.pageSize) { // #nosec G115 -- a file's size is never negative.
		return ErrDamaged
	}
	c := &fileCheck{f: f, pageSize: m.pageSize, seen: make([]bool, m.pages)}
	if err := c.tree(m.root, place{top: true}); err != nil {
		return err
	}
	return c.freelist(m.freelist)
}

type boltMeta struct {
	pageSize              int64
	root, freelist, pages uint64
	tx                    uint64
}

// metaAt reads the meta of the page that starts at offset.
func metaAt(f io.ReaderAt, offset int64) (boltMeta, bool) {
	var page [metaReach]byte
	if _, err := f.ReadAt(page[:], offset); err != nil && !errors.Is(err, io.EOF) {
		return boltMeta{}, false
	}
	b, order := page[headerSize:], binary.NativeEndian
	sum := fnv.New64a()
	_, _ = sum.Write(b[:56])
	m := boltMeta{
		pageSize: int64(order.Uint32(b[8:])),
		root:     order.Uint64(b[16:]),
		freelist: order.Uint64(b[32:]),
		pages:    order.Uint64(b[40:]),
		tx:       order.Uint64(b[48:]),
	}
	return m, order.Uint32(b) == boltMagic && order.Uint32(b[4:]) == boltVersion && order.Uint64(b[56:]) == sum.Sum64()
}

// newestMeta finds the meta bbolt goes by. It looks for the page size the way
// bbolt does, in the first page or else in the first whole meta after it, and
// refuses a size bbolt would then not find its pages with.
func newestMeta(f io.ReaderAt, size int64) (boltMeta, error) {
	first, firstOK := metaAt(f, 0)
	pageSize := first.pageSize
	if !firstOK {
		pageSize = 0
		for at := int64(minPageSize); at <= maxPageSize && at < size-minPageSize; at <<= 1 {
			if m, ok := metaAt(f, at); ok {
				if m.pageSize != at {
					return boltMeta{}, ErrDamaged
				}
				pageSize = at
				break
			}
		}
	}
	if pageSize < minPageSize || pageSize > maxPageSize || pageSize&(pageSize-1) != 0 {
		return boltMeta{}, ErrDamaged
	}
	second, secondOK := metaAt(f, pageSize)
	m := first
	if !firstOK || secondOK && second.tx > first.tx {
		m = second
	}
	if m.pageSize != pageSize {
		return boltMeta{}, ErrDamaged
	}
	return m, nil
}

type fileCheck struct {
	f        io.ReaderAt
	pageSize int64
	// seen has one entry for each page in use, set once something is known
	// to own the page.
	seen []bool
}

// claim marks count pages from id on as owned, and refuses one outside the
// file or owned already: the two metas, and what a tree, the freelist or a
// free page took.
func (c *fileCheck) claim(id, count uint64) error {
	pages := uint64(len(c.seen))
	if id < 2 || id >= pages || count > pages-id {
		return ErrDamaged
	}
	for i := id; i < id+count; i++ {
		if c.seen[i] {
			return ErrDamaged
		}
		c.seen[i] = true
	}
	return nil
}

type page struct {
	kind, count uint16
	data        []byte // the whole page, its header included
}

func pageOf(data []byte) page {
	return page{
		kind:  binary.NativeEndian.Uint16(data[8:]),
		count: binary.NativeEndian.Uint16(data[10:]),
		data:  data,
	}
}

// read claims the page id with the pages that follow as part of it, and reads
// them. Each page is claimed once, so all of it stays within the file's size.
func (c *fileCheck) read(id uint64) (page, error) {
	if id < 2 || id >= uint64(len(c.seen)) {
		return page{}, ErrDamaged
	}
	var header [headerSize]byte
	at := int64(id) * c.pageSize // #nosec G115 -- id is below the file's page count.
	if _, err := c.f.ReadAt(header[:], at); err != nil {
		return page{}, ErrDamaged
	}
	count := 1 + uint64(binary.NativeEndian.Uint32(header[12:]))
	if binary.NativeEndian.Uint64(header[:]) != id || c.claim(id, count) != nil {
		return page{}, ErrDamaged
	}
	data := make([]byte, int64(count)*c.pageSize) // #nosec G115 -- claim holds count within the file's pages.
	if _, err := c.f.ReadAt(data, at); err != nil {
		return page{}, ErrDamaged
	}
	return pageOf(data), nil
}

// place says where in the file a page was reached: how deep, whether it is
// the top tree's, which holds buckets only, and the keys around it. Its own
// keys are at least low and below high, where those are given.
type place struct {
	depth     int
	top       bool
	low, high []byte
}

// tree checks the bucket page id and everything below it.
func (c *fileCheck) tree(id uint64, in place) error {
	p, err := c.read(id)
	if err != nil {
		return err
	}
	switch p.kind {
	case branchPage:
		return c.branch(p, in)
	case leafPage:
		return c.leaf(p, in)
	default:
		return ErrDamaged
	}
}

func (c *fileCheck) branch(p page, in place) error {
	if p.count == 0 || in.depth >= maxTreeDepth {
		return ErrDamaged
	}
	keys := make([][]byte, p.count)
	below := make([]uint64, p.count)
	for i := range keys {
		at, err := p.element(i)
		if err != nil {
			return err
		}
		if keys[i], err = p.cut(at, binary.NativeEndian.Uint32(p.data[at:]), 0, binary.NativeEndian.Uint32(p.data[at+4:])); err != nil {
			return err
		}
		below[i] = binary.NativeEndian.Uint64(p.data[at+8:])
	}
	if !ordered(keys, in) {
		return ErrDamaged
	}
	for i, id := range below {
		child := place{depth: in.depth + 1, top: in.top, low: keys[i], high: in.high}
		if i+1 < len(keys) {
			child.high = keys[i+1]
		}
		if err := c.tree(id, child); err != nil {
			return err
		}
	}
	return nil
}

func (c *fileCheck) leaf(p page, in place) error {
	keys := make([][]byte, p.count)
	for i := range keys {
		at, err := p.element(i)
		if err != nil {
			return err
		}
		pos, keySize := binary.NativeEndian.Uint32(p.data[at+4:]), binary.NativeEndian.Uint32(p.data[at+8:])
		if keys[i], err = p.cut(at, pos, 0, keySize); err != nil {
			return err
		}
		value, err := p.cut(at, pos, keySize, binary.NativeEndian.Uint32(p.data[at+12:]))
		if err != nil {
			return err
		}
		if binary.NativeEndian.Uint32(p.data[at:])&bucketEntry != 0 {
			if err := c.bucket(value, in.depth+1); err != nil {
				return err
			}
		} else if in.top {
			return ErrDamaged
		}
	}
	if !ordered(keys, in) {
		return ErrDamaged
	}
	return nil
}

// bucket checks what a bucket's entry holds: the page its records start at,
// or, for a small bucket, a leaf page of its own right there.
func (c *fileCheck) bucket(value []byte, depth int) error {
	if len(value) < bucketHeader || depth >= maxTreeDepth {
		return ErrDamaged
	}
	if root := binary.NativeEndian.Uint64(value); root != 0 {
		return c.tree(root, place{depth: depth})
	}
	if len(value) < bucketHeader+headerSize {
		return ErrDamaged
	}
	p := pageOf(value[bucketHeader:])
	if p.kind != leafPage {
		return ErrDamaged
	}
	return c.leaf(p, place{depth: depth})
}

// freelist checks the list of pages no record uses. One that names a page in
// use would have the next write put a record over it.
func (c *fileCheck) freelist(id uint64) error {
	p, err := c.read(id)
	if err != nil || p.kind != freelistPage {
		return ErrDamaged
	}
	ids := p.data[headerSize:]
	count := uint64(p.count)
	if p.count == 0xFFFF {
		// Too many for the header: the first entry is the count.
		count, ids = binary.NativeEndian.Uint64(ids), ids[8:]
	}
	if count > uint64(len(ids)/8) {
		return ErrDamaged
	}
	for i := range count {
		if err := c.claim(binary.NativeEndian.Uint64(ids[i*8:]), 1); err != nil {
			return err
		}
	}
	return nil
}

// element is where the page's element i starts.
func (p page) element(i int) (int, error) {
	at := headerSize + i*elementSize
	if at+elementSize > len(p.data) {
		return 0, ErrDamaged
	}
	return at, nil
}

// cut returns size bytes of the page, skip bytes past pos, which counts from
// the element at.
func (p page) cut(at int, pos, skip, size uint32) ([]byte, error) {
	from := uint64(at) + uint64(pos) + uint64(skip) // #nosec G115 -- at is an index into the page.
	to := from + uint64(size)
	if to > uint64(len(p.data)) {
		return nil, ErrDamaged
	}
	return p.data[from:to], nil
}

// ordered says whether the keys are there, rise one by one, and lie where the
// page does.
func ordered(keys [][]byte, in place) bool {
	for i, key := range keys {
		switch {
		case len(key) == 0,
			i == 0 && in.low != nil && bytes.Compare(key, in.low) < 0,
			i > 0 && bytes.Compare(key, keys[i-1]) <= 0,
			in.high != nil && bytes.Compare(key, in.high) >= 0:
			return false
		}
	}
	return true
}
