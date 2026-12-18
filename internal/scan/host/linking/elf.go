package linking

// This file reads the libraries an ELF file (Linux, FreeBSD) needs, from
// its "dynamic section": the NEEDED names, and the RPATH and RUNPATH
// folders to look in first.

import (
	"bytes"
	"debug/elf"
	"io"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// readELF reads one ELF program or library. It gives nil if the file is
// not one.
func readELF(path string) *object {
	file, err := regularfile.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()

	// Most files the disk search offers are not ELF at all (scripts, data):
	// the first four bytes say so without reading any more.
	magic := make([]byte, 4)
	if _, err := io.ReadFull(file, magic); err != nil || !bytes.Equal(magic, []byte(elf.ELFMAG)) {
		return nil
	}
	f, err := elf.NewFile(file)
	if err != nil || (f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN) {
		return nil
	}
	o := &object{format: "elf" + strconv.Itoa(classBits(f.Class)) + "/" + strconv.Itoa(int(f.Machine))}
	o.needed, _ = f.DynString(elf.DT_NEEDED)
	rpath, _ := f.DynString(elf.DT_RPATH)
	runpath, _ := f.DynString(elf.DT_RUNPATH)
	o.rpath, o.runpath = splitFolders(rpath), splitFolders(runpath)

	// A program names the loader that starts it (its "interpreter"). Some
	// libraries do too (glibc's libc.so.6 can be run to print its
	// version), so a name with ".so" in it stays a library.
	for _, prog := range f.Progs {
		if prog.Type == elf.PT_INTERP && !strings.Contains(filepath.Base(path), ".so") {
			o.program = true
		}
	}
	return o
}

// classBits is 32 or 64.
func classBits(class elf.Class) int {
	if class == elf.ELFCLASS32 {
		return 32
	}
	return 64
}
