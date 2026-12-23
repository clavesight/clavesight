package linking

// This file reads the libraries a Windows program or DLL needs. They are
// named in two tables: the import table (loaded when the program starts)
// and the delay-load import table (loaded the first time they are used,
// but just as much part of the program). Go's debug/pe reads the file's
// layout but not these names, so the tables are read here. Both are lists
// of fixed-size entries, each pointing at a library's name.

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"io"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// The positions of the two tables in the file's list of tables ("data
// directories"), and the size of one entry in each.
const (
	importTable      = 1
	delayImportTable = 13
	importEntry      = 20 // the name's address is at byte 12
	delayImportEntry = 32 // the name's address is at byte 4
)

// readPE reads one Windows program or DLL. It gives nil if the file is not
// one.
func readPE(path string) *object {
	file, err := regularfile.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()

	magic := make([]byte, 2)
	if _, err := io.ReadFull(file, magic); err != nil || !bytes.Equal(magic, []byte("MZ")) {
		return nil
	}
	f, err := pe.NewFile(file)
	if err != nil {
		return nil
	}
	var directories []pe.DataDirectory
	var imageBase uint64
	switch header := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		directories, imageBase = tablesOf(header.DataDirectory[:], header.NumberOfRvaAndSizes), uint64(header.ImageBase)
	case *pe.OptionalHeader64:
		directories, imageBase = tablesOf(header.DataDirectory[:], header.NumberOfRvaAndSizes), header.ImageBase
	default:
		return nil
	}

	o := &object{format: "pe/" + strconv.Itoa(int(f.Machine))}
	// A program is an .exe; a DLL has the "DLL" flag.
	o.program = f.Characteristics&pe.IMAGE_FILE_DLL == 0 && strings.HasSuffix(strings.ToLower(path), ".exe")
	seen := map[string]bool{}
	add := func(name string) {
		if name != "" && !seen[strings.ToLower(name)] {
			seen[strings.ToLower(name)] = true
			o.needed = append(o.needed, name)
		}
	}
	if len(directories) > importTable {
		for _, name := range tableNames(f, directories[importTable], importEntry, 12, 0) {
			add(name)
		}
	}
	if len(directories) > delayImportTable {
		for _, name := range tableNames(f, directories[delayImportTable], delayImportEntry, 4, imageBase) {
			add(name)
		}
	}
	return o
}

// tablesOf gives the tables that a file says it has. The number is the file's
// own and can be more than the format allows, which a damaged or hostile file
// may use: those past the end are not there.
func tablesOf(tables []pe.DataDirectory, count uint32) []pe.DataDirectory {
	return tables[:min(uint64(count), uint64(len(tables)))]
}

// tableNames reads the library names in one import table. Each entry is
// size bytes long, with the address of the library's name at byte at. The
// table ends with an entry of zeros. imageBase is for very old delay-load
// tables, which hold full addresses rather than ones counted from the
// start of the program (their first field, the flags, is then 0).
func tableNames(f *pe.File, table pe.DataDirectory, size, at int, imageBase uint64) []string {
	if table.VirtualAddress == 0 || table.Size == 0 {
		return nil
	}
	names := []string{}
	for entry := uint32(0); entry < 4096; entry++ {
		data := readAt(f, table.VirtualAddress+entry*uint32(size), size)
		if len(data) < size || bytes.Equal(data, make([]byte, size)) {
			break
		}
		address := binary.LittleEndian.Uint32(data[at:])
		if imageBase != 0 && binary.LittleEndian.Uint32(data[0:]) == 0 && uint64(address) > imageBase {
			address = uint32(uint64(address) - imageBase) // an old table
		}
		names = append(names, nameAt(f, address))
	}
	return names
}

// nameAt reads the text (ending with a zero byte) at an address in the
// program.
func nameAt(f *pe.File, address uint32) string {
	data := readAt(f, address, 256)
	if end := bytes.IndexByte(data, 0); end >= 0 {
		data = data[:end]
	}
	return string(data)
}

// readAt reads up to n bytes at an address in the program, as loaded: the
// address is turned into a place in the file through the section holding
// it. It gives fewer bytes at the end of a section, and none if no
// section holds the address.
func readAt(f *pe.File, address uint32, n int) []byte {
	for _, section := range f.Sections {
		// (Not start+length, which can be past what 32 bits hold.)
		start, length := section.VirtualAddress, max(section.VirtualSize, section.Size)
		if address < start || address-start >= length {
			continue
		}
		data := make([]byte, n)
		read, _ := section.ReadAt(data, int64(address-start))
		return data[:read]
	}
	return nil
}
