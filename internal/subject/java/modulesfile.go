package java

// Reading one class out of lib/modules, the file in which Java 9 and later
// keeps all of its own classes (a "jimage"). Its layout is Java's own and is
// not promised to stay, but has been version 1.0 from Java 9 to at least 25, and
// 1.1 in 27, where everything used here is in the same place. A version 2 would
// not be read:
//
//	header     seven 4-byte numbers: magic, version (the upper half is the
//	           part before the point), flags, how many
//	           classes, table length, size of the locations, size of the names
//	redirects  table length x 4 bytes: for looking a name up by its hash
//	offsets    table length x 4 bytes: where each class's location starts
//	locations  for each class, its attributes (below)
//	names      the text of all names, each ending in a zero byte
//	classes    their contents, usually not compressed
//
// The numbers are in the byte order of the machine the Java is for.

import (
	"bytes"
	"encoding/binary"
	"io"
)

const (
	modulesMagic  = 0xCAFEDADA
	modulesHeader = 7 * 4

	// modulesIndexLimit is the most of the index (everything before the
	// classes) that is read into memory. A whole JDK's is about 1.5 MB.
	modulesIndexLimit = 32 << 20

	// classLimit is the largest class read; the ones wanted are under 20 KB.
	classLimit = 1 << 20
)

// The attributes of a location that matter here. Each is one byte (the kind in
// its upper five bits, one less than the length of the value in the lower
// three) and the value, highest byte first whatever the machine.
const (
	attributeEnd        = 0
	attributeFolder     = 2 // where in the names the package is
	attributeName       = 3 // where in the names the class's own name is
	attributeOffset     = 5 // where in the classes its contents start
	attributeCompressed = 6 // its compressed size, 0 if it is not compressed
	attributeSize       = 7 // its size
	attributeKinds      = 8 // later kinds are passed over
)

// classFromModules gives the contents of a class ("NamedGroup") of a package
// ("sun/security/ssl"), or nil if it is not there or cannot be read. The
// classes are gone through one by one instead of being looked up by hash: it
// takes milliseconds, and leaves less to go wrong.
func classFromModules(file io.ReaderAt, folder, name string) []byte {
	header := make([]byte, modulesHeader)
	if _, err := file.ReadAt(header, 0); err != nil {
		return nil
	}
	var order binary.ByteOrder = binary.LittleEndian
	if order.Uint32(header) != modulesMagic {
		order = binary.BigEndian
	}
	number := func(i int) int64 { return int64(order.Uint32(header[i*4:])) }
	if number(0) != modulesMagic || number(1)>>16 != 1 {
		return nil
	}
	table, locationsSize, namesSize := number(4)*4, number(5), number(6)
	indexSize := 2*table + locationsSize + namesSize // each part is under 2^34, so this cannot overflow
	if indexSize > modulesIndexLimit {
		return nil
	}
	index := make([]byte, indexSize)
	if _, err := file.ReadAt(index, modulesHeader); err != nil {
		return nil
	}
	offsets, locations, names := index[table:2*table], index[2*table:2*table+locationsSize], index[2*table+locationsSize:]
	isNamed := func(at uint64, want string) bool {
		return at < uint64(len(names)) && bytes.HasPrefix(names[at:], append([]byte(want), 0))
	}

	for ; len(offsets) > 0; offsets = offsets[4:] {
		at := order.Uint32(offsets)
		if int64(at) >= locationsSize {
			continue
		}
		location := readLocation(locations[at:])
		if !isNamed(location[attributeName], name) || !isNamed(location[attributeFolder], folder) {
			continue
		}
		size, offset := location[attributeSize], location[attributeOffset]
		if location[attributeCompressed] != 0 || size > classLimit || offset > 1<<40 {
			return nil
		}
		class := make([]byte, size)
		if _, err := file.ReadAt(class, modulesHeader+indexSize+int64(offset)); err != nil {
			return nil
		}
		return class
	}
	return nil
}

// readLocation reads one location's attributes; those it does not give are 0.
func readLocation(data []byte) (values [attributeKinds]uint64) {
	for len(data) > 0 {
		kind, length := data[0]>>3, int(data[0]&7)+1
		if kind == attributeEnd || len(data) < 1+length {
			break
		}
		value := uint64(0)
		for _, b := range data[1 : 1+length] {
			value = value<<8 | uint64(b)
		}
		if kind < attributeKinds {
			values[kind] = value
		}
		data = data[1+length:]
	}
	return values
}
