package java

// This file limits how much is unpacked from one Java archive on disk,
// counting every entry read from it and from the archives inside it.
//
// Why: a zip file's directory can name the same compressed data many times,
// and an archive inside an archive multiplies that again. Without a limit, a
// file of a few hundred kilobytes, which any user can leave in their home
// folder, unpacks to many gigabytes and holds up the host scan for hours.
//
// The limit grows with the archive's size, because real archives unpack to
// little more than their own size: the archives inside a WAR, an EAR or a
// Spring Boot jar are stored as they are or barely compressed (a jar is
// compressed already), and the few small files that are read (pom.properties,
// the manifest, two of Bouncy Castle's classes) add little. Class files are
// recognised by their names, which are not unpacked.
//
// An archive that reaches its limit is read no further. What was found in it
// is still reported, and it is counted with the archives that could not be
// read, so the report says that the disk search was not complete.

import (
	"archive/zip"
	"errors"
	"io"
)

// The limit for one archive on disk is unpackFloor bytes plus unpackRatio
// times its size. The floor covers the small files of a small archive.
const (
	unpackFloor = 4 << 20
	unpackRatio = 16
)

// ErrReadInPart is given by ScanArchive, with what it found, for an archive
// that has more packed inside it than its limit.
var ErrReadInPart = errors.New("it has more packed inside it than Clavesight unpacks, so it was read only in part")

// unpackBudget is what may still be unpacked from one archive on disk.
type unpackBudget struct {
	left    int64 // bytes
	reached bool  // something was left unread because the budget ran out
}

// newUnpackBudget gives the budget of an archive of size bytes.
func newUnpackBudget(size int64) *unpackBudget {
	return &unpackBudget{left: unpackFloor + unpackRatio*max(size, 0)}
}

// fits says whether an entry of the size its directory gives can be
// unpacked whole. One that cannot marks the budget reached, as it is left out.
// (The size cannot be trusted to be small, but Go's zip reader stops an entry
// that grows past it.)
func (b *unpackBudget) fits(f *zip.File) bool {
	if f.UncompressedSize64 > uint64(b.left) {
		b.reached = true
		return false
	}
	return true
}

// read unpacks an entry and takes what it unpacked from the budget. It gives
// at most limit bytes: a longer entry is cut short there, as the callers read
// only the start of a small file. An entry cut short by the budget instead
// gives what was read and marks the budget reached. It gives nil if the entry
// cannot be read.
func (b *unpackBudget) read(f *zip.File, limit int64) []byte {
	allowed := min(limit, b.left)
	if allowed <= 0 {
		b.reached = true
		return nil
	}
	reader, err := f.Open()
	if err != nil {
		return nil
	}
	defer reader.Close()
	// One byte more than allowed shows whether the entry goes on.
	data, err := io.ReadAll(io.LimitReader(reader, allowed+1))
	b.left = max(b.left-int64(len(data)), 0) // spent, even if it failed
	if err != nil {
		return nil
	}
	if int64(len(data)) > allowed {
		data = data[:allowed]
		if allowed < limit {
			b.reached = true
		}
	}
	return data
}
