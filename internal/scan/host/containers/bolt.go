package containers

// This file reads bbolt database files, the format containerd keeps its
// records in (Kubernetes, k3s, RKE2 and Docker's containerd image store).
// It reads only what is needed and only reads: no lock is taken, the file is
// not changed, and nothing is run.
//
// A bbolt file is a series of pages (usually 4096 bytes). Pages 0 and 1 are
// "meta" pages, the newer valid one points at the root bucket. A bucket is a
// tree of pages: branch pages point to other pages, leaf pages hold keys and
// values. A value can itself be a bucket: it then starts with 16 bytes (the
// page of the bucket's own tree, and a counter), and a small bucket with no
// page of its own (root 0) holds its one leaf page right after those 16
// bytes. Layout, from bbolt's page.go and bucket.go:
//
//	page header (16):  id u64, flags u16, count u16, overflow u32
//	meta (after header): magic u32, version u32, page size u32, flags u32,
//	                     root bucket (root u64, sequence u64), freelist u64,
//	                     high page u64, txid u64, checksum u64
//	branch element (16): pos u32, key size u32, page id u64
//	leaf element (16):   flags u32, pos u32, key size u32, value size u32
//	                     (flag 1: the value is a bucket); pos is from the
//	                     start of the element.
//
// A file that is being written to while it is read can be inconsistent; any
// problem found (a page out of range, too deep a tree) ends the read with an
// error. A damaged file can also name the same pages, or the same bytes,
// again and again, which no depth limit stops: a file of 17 pages can ask for
// 255^15 page visits, and a bucket held inside its parent's page can hold
// itself many times over. So every page and every key visited in one
// database counts as a step, and the read stops when the steps run out (see
// step).

import (
	"encoding/binary"
	"errors"
	"os"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

const (
	boltMagic     = 0xED0CDAED
	boltBranch    = 0x01
	boltLeaf      = 0x02
	boltBucketBit = 0x01
	boltMaxDepth  = 16
	boltMaxSize   = 512 << 20 // larger files are not read

	// The steps one database may take are its size in bytes plus
	// stepsAtLeast. Every key takes at least 16 bytes of the file, so that
	// allows each key about 16 visits. Reading containerd's records visits
	// each key a few times (a bucket is walked once for each value looked up
	// in it), so this is generous.
	stepsAtLeast = 4096
)

// bolt is one open database, held in memory.
type bolt struct {
	data      []byte
	pageSize  int
	root      bucket
	stepsLeft int // pages and keys that may still be visited (see step)
}

// bucket is a place in the database: a tree of pages, or an inline page.
type bucket struct {
	db     *bolt
	root   uint64
	inline []byte
}

var errBolt = errors.New("not a readable bbolt file")

// openBolt reads a database file.
func openBolt(path string) (*bolt, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > boltMaxSize {
		return nil, errors.New("database too large to read")
	}
	data, err := regularfile.ReadLimit(path, boltMaxSize)
	if err != nil {
		return nil, err
	}
	return parseBolt(data)
}

// parseBolt finds the newer valid meta page and its root bucket.
func parseBolt(data []byte) (*bolt, error) {
	if len(data) < 4096 {
		return nil, errBolt
	}
	db := &bolt{data: data}
	var bestTxid uint64
	found := false
	// The page size is known only from the meta page; page 0 is at 0.
	for _, offset := range []int{0, -1} {
		start := offset
		if offset < 0 { // page 1 follows the page size recorded in page 0
			start = db.pageSize
			if start == 0 || start+16+64 > len(data) {
				continue
			}
		}
		meta := data[start+16:]
		if len(meta) < 64 || binary.LittleEndian.Uint32(meta) != boltMagic || binary.LittleEndian.Uint32(meta[4:]) != 2 {
			continue
		}
		size := int(binary.LittleEndian.Uint32(meta[8:]))
		if size < 512 || size > 1<<20 || size&(size-1) != 0 {
			continue
		}
		txid := binary.LittleEndian.Uint64(meta[48:])
		if !found || txid > bestTxid {
			found, bestTxid = true, txid
			db.pageSize = size
			db.root = bucket{db: db, root: binary.LittleEndian.Uint64(meta[16:])}
		}
	}
	if !found {
		return nil, errBolt
	}
	db.stepsLeft = stepsAtLeast + len(data)
	return db, nil
}

// step counts one page or key visited, and says whether the database still
// had a step left. Once none is left, every walk of it ends with errBolt.
func (db *bolt) step() bool {
	if db.stepsLeft <= 0 {
		return false
	}
	db.stepsLeft--
	return true
}

// pageAt returns the bytes of a page and its overflow pages. Every page
// visited is fetched here, so this is where pages are counted.
func (db *bolt) pageAt(id uint64) ([]byte, bool) {
	if !db.step() {
		return nil, false
	}
	if id > uint64(len(db.data)/db.pageSize) {
		return nil, false
	}
	start := int(id) * db.pageSize
	if start+16 > len(db.data) {
		return nil, false
	}
	overflow := int(binary.LittleEndian.Uint32(db.data[start+12:]))
	end := start + (overflow+1)*db.pageSize
	if overflow > len(db.data)/db.pageSize || end > len(db.data) {
		return nil, false
	}
	return db.data[start:end], true
}

// each calls fn for every key in the bucket, in order. isBucket says the
// value is another bucket (use sub). It stops at the first problem and says so.
func (bk bucket) each(fn func(key, value []byte, isBucket bool)) error {
	if bk.root == 0 {
		return walkPage(bk.db, bk.inline, 0, fn)
	}
	page, ok := bk.db.pageAt(bk.root)
	if !ok {
		return errBolt
	}
	return walkPage(bk.db, page, 0, fn)
}

// walkPage walks one page and, for a branch page, those below it.
func walkPage(db *bolt, page []byte, depth int, fn func(key, value []byte, isBucket bool)) error {
	if depth > boltMaxDepth || len(page) < 16 {
		return errBolt
	}
	flags := binary.LittleEndian.Uint16(page[8:])
	count := int(binary.LittleEndian.Uint16(page[10:]))
	switch {
	case flags&boltBranch != 0:
		for i := 0; i < count; i++ {
			at := 16 + i*16
			if at+16 > len(page) {
				return errBolt
			}
			child, ok := db.pageAt(binary.LittleEndian.Uint64(page[at+8:]))
			if !ok {
				return errBolt
			}
			if err := walkPage(db, child, depth+1, fn); err != nil {
				return err
			}
		}
	case flags&boltLeaf != 0:
		for i := 0; i < count; i++ {
			at := 16 + i*16
			if at+16 > len(page) || !db.step() {
				return errBolt
			}
			elementFlags := binary.LittleEndian.Uint32(page[at:])
			pos := int(binary.LittleEndian.Uint32(page[at+4:]))
			keySize := int(binary.LittleEndian.Uint32(page[at+8:]))
			valueSize := int(binary.LittleEndian.Uint32(page[at+12:]))
			start := at + pos
			if pos < 0 || keySize < 0 || valueSize < 0 || start+keySize+valueSize > len(page) {
				return errBolt
			}
			fn(page[start:start+keySize], page[start+keySize:start+keySize+valueSize], elementFlags&boltBucketBit != 0)
		}
	default:
		return errBolt
	}
	return nil
}

// sub opens the bucket whose value this is.
func (bk bucket) sub(value []byte) (bucket, bool) {
	if len(value) < 16 {
		return bucket{}, false
	}
	root := binary.LittleEndian.Uint64(value)
	if root == 0 {
		return bucket{db: bk.db, inline: value[16:]}, true
	}
	return bucket{db: bk.db, root: root}, true
}

// path opens the bucket reached through the named buckets, one inside the next.
func (bk bucket) path(names ...string) (bucket, bool) {
	for _, name := range names {
		var next bucket
		found := false
		bk.each(func(key, value []byte, isBucket bool) {
			if !found && isBucket && string(key) == name {
				next, found = bk.sub(value)
			}
		})
		if !found {
			return bucket{}, false
		}
		bk = next
	}
	return bk, true
}

// value reads a plain value of the bucket.
func (bk bucket) value(name string) (string, bool) {
	var result string
	found := false
	bk.each(func(key, value []byte, isBucket bool) {
		if !isBucket && string(key) == name {
			result, found = string(value), true
		}
	})
	return result, found
}

// buckets calls fn for each bucket inside this one.
func (bk bucket) buckets(fn func(name string, inside bucket)) {
	bk.each(func(key, value []byte, isBucket bool) {
		if isBucket {
			if inside, ok := bk.sub(value); ok {
				fn(string(key), inside)
			}
		}
	})
}
