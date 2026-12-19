package linking

import (
	"bytes"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// writeELF writes a small 64-bit (or 32-bit) x86 ELF file with the given
// NEEDED names and RUNPATH. A program gets a PT_INTERP entry, as real
// programs have. Only what debug/elf reads is filled in.
func writeELF(t *testing.T, path string, program, bits32 bool, runpath string, needed ...string) {
	t.Helper()
	writeELFImports(t, path, program, bits32, runpath, nil, needed...)
}

// writeELFImports is writeELF for a file with a table of symbols too: each
// name in imports is one it takes from a library.
func writeELFImports(t *testing.T, path string, program, bits32 bool, runpath string, imports []string, needed ...string) {
	t.Helper()
	// The strings the dynamic section points at.
	dynstr := []byte{0}
	offset := func(text string) uint64 {
		at := len(dynstr)
		dynstr = append(append(dynstr, text...), 0)
		return uint64(at)
	}
	type dyn struct{ tag, value uint64 }
	dynamic := []dyn{}
	for _, name := range needed {
		dynamic = append(dynamic, dyn{uint64(elf.DT_NEEDED), offset(name)})
	}
	if runpath != "" {
		dynamic = append(dynamic, dyn{uint64(elf.DT_RUNPATH), offset(runpath)})
	}
	dynamic = append(dynamic, dyn{uint64(elf.DT_NULL), 0})
	// The symbol table starts with an empty entry. (64-bit only.)
	symbols := []elf.Sym64{{}}
	for _, name := range imports {
		symbols = append(symbols, elf.Sym64{Name: uint32(offset(name)), Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC)})
	}
	interp := []byte("/lib64/ld-linux-x86-64.so.2\x00")
	shstrtab := []byte("\x00.dynstr\x00.dynamic\x00.shstrtab\x00.dynsym\x00")

	// 32-bit files have smaller fields; both are written from the same
	// plan.
	var (
		order        = binary.LittleEndian
		headerSize   = 64
		progSize     = 56
		sectionSize  = 64
		dynEntrySize = 16
	)
	if bits32 {
		headerSize, progSize, sectionSize, dynEntrySize = 52, 32, 40, 8
	}
	progs := 0
	if program {
		progs = 1
	}
	at := headerSize + progs*progSize
	interpAt := at
	at += len(interp)
	dynstrAt := at
	at += len(dynstr)
	dynamicAt := at
	at += len(dynamic) * dynEntrySize
	symbolsAt, symbolsSize := at, 0
	if imports != nil {
		symbolsSize = len(symbols) * elf.Sym64Size
	}
	at += symbolsSize
	shstrtabAt := at
	at += len(shstrtab)
	sectionsAt := at
	sectionCount := uint16(4)
	if imports != nil {
		sectionCount = 5
	}

	var out bytes.Buffer
	ident := [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)}
	if bits32 {
		ident[elf.EI_CLASS] = byte(elf.ELFCLASS32)
		binary.Write(&out, order, elf.Header32{Ident: ident, Type: uint16(elf.ET_DYN), Machine: uint16(elf.EM_386),
			Version: uint32(elf.EV_CURRENT), Phoff: uint32(headerSize * progs), Shoff: uint32(sectionsAt),
			Ehsize: uint16(headerSize), Phentsize: uint16(progSize), Phnum: uint16(progs),
			Shentsize: uint16(sectionSize), Shnum: sectionCount, Shstrndx: 3})
	} else {
		binary.Write(&out, order, elf.Header64{Ident: ident, Type: uint16(elf.ET_DYN), Machine: uint16(elf.EM_X86_64),
			Version: uint32(elf.EV_CURRENT), Phoff: uint64(headerSize * progs), Shoff: uint64(sectionsAt),
			Ehsize: uint16(headerSize), Phentsize: uint16(progSize), Phnum: uint16(progs),
			Shentsize: uint16(sectionSize), Shnum: sectionCount, Shstrndx: 3})
	}
	if program {
		if bits32 {
			binary.Write(&out, order, elf.Prog32{Type: uint32(elf.PT_INTERP), Off: uint32(interpAt), Filesz: uint32(len(interp))})
		} else {
			binary.Write(&out, order, elf.Prog64{Type: uint32(elf.PT_INTERP), Off: uint64(interpAt), Filesz: uint64(len(interp))})
		}
	}
	out.Write(interp)
	out.Write(dynstr)
	for _, d := range dynamic {
		if bits32 {
			binary.Write(&out, order, [2]uint32{uint32(d.tag), uint32(d.value)})
		} else {
			binary.Write(&out, order, [2]uint64{d.tag, d.value})
		}
	}
	if imports != nil {
		binary.Write(&out, order, symbols)
	}
	out.Write(shstrtab)
	// The sections: none, .dynstr, .dynamic (its strings are section 1),
	// .shstrtab, and .dynsym if there are symbols.
	type section struct {
		name, kind, link uint32
		at, size, entry  int
	}
	sections := []section{
		{},
		{1, uint32(elf.SHT_STRTAB), 0, dynstrAt, len(dynstr), 0},
		{9, uint32(elf.SHT_DYNAMIC), 1, dynamicAt, len(dynamic) * dynEntrySize, dynEntrySize},
		{18, uint32(elf.SHT_STRTAB), 0, shstrtabAt, len(shstrtab), 0},
	}
	if imports != nil {
		sections = append(sections, section{28, uint32(elf.SHT_DYNSYM), 1, symbolsAt, symbolsSize, elf.Sym64Size})
	}
	for _, s := range sections {
		if bits32 {
			binary.Write(&out, order, elf.Section32{Name: s.name, Type: s.kind, Link: s.link, Off: uint32(s.at),
				Size: uint32(s.size), Entsize: uint32(s.entry)})
		} else {
			binary.Write(&out, order, elf.Section64{Name: s.name, Type: s.kind, Link: s.link, Off: uint64(s.at),
				Size: uint64(s.size), Entsize: uint64(s.entry)})
		}
	}
	write(t, path, out.Bytes())
}

// writePE writes a small 64-bit Windows program (or DLL) with an import
// table naming imports and a delay-load table naming delayed.
func writePE(t *testing.T, path string, dll bool, imports, delayed []string) {
	t.Helper()
	const sectionRVA, fileAt = 0x1000, 0x200
	// The section: the import entries, then the delay-load entries, then
	// the names.
	importsAt := 0
	delayedAt := (len(imports) + 1) * 20
	namesAt := delayedAt + (len(delayed)+1)*32
	data := make([]byte, namesAt)
	addName := func(name string) uint32 {
		rva := sectionRVA + uint32(len(data))
		data = append(append(data, name...), 0)
		return rva
	}
	// (The name is added before data is indexed: adding it can move data.)
	for i, name := range imports {
		rva := addName(name)
		binary.LittleEndian.PutUint32(data[importsAt+i*20+12:], rva)
	}
	for i, name := range delayed {
		rva := addName(name)
		binary.LittleEndian.PutUint32(data[delayedAt+i*32:], 1) // flags: addresses counted from the start
		binary.LittleEndian.PutUint32(data[delayedAt+i*32+4:], rva)
	}

	var out bytes.Buffer
	dos := make([]byte, 0x40)
	copy(dos, "MZ")
	binary.LittleEndian.PutUint32(dos[0x3c:], 0x40)
	out.Write(dos)
	out.WriteString("PE\x00\x00")
	characteristics := uint16(pe.IMAGE_FILE_EXECUTABLE_IMAGE)
	if dll {
		characteristics |= pe.IMAGE_FILE_DLL
	}
	binary.Write(&out, binary.LittleEndian, pe.FileHeader{Machine: pe.IMAGE_FILE_MACHINE_AMD64, NumberOfSections: 1,
		SizeOfOptionalHeader: 240, Characteristics: characteristics})
	optional := pe.OptionalHeader64{Magic: 0x20b, ImageBase: 0x140000000, SectionAlignment: 0x1000, FileAlignment: 0x200,
		NumberOfRvaAndSizes: 16}
	optional.DataDirectory[importTable] = pe.DataDirectory{VirtualAddress: sectionRVA + uint32(importsAt), Size: uint32(delayedAt)}
	optional.DataDirectory[delayImportTable] = pe.DataDirectory{VirtualAddress: sectionRVA + uint32(delayedAt), Size: uint32(namesAt - delayedAt)}
	binary.Write(&out, binary.LittleEndian, optional)
	binary.Write(&out, binary.LittleEndian, pe.SectionHeader32{Name: [8]byte{'.', 'i', 'd', 'a', 't', 'a'},
		VirtualSize: uint32(len(data)), VirtualAddress: sectionRVA, SizeOfRawData: uint32(len(data)), PointerToRawData: fileAt})
	out.Write(make([]byte, fileAt-out.Len()))
	out.Write(data)
	write(t, path, out.Bytes())
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
}

// isCrypto stands in for libfiles.MatchesName.
func isCrypto(name string) bool {
	return strings.HasPrefix(name, "libcrypto") || strings.HasPrefix(name, "libssl")
}

func TestLinkedBy(t *testing.T) {
	root := longTempDir(t)
	lib := filepath.Join(root, "usr/lib")
	// The system's OpenSSL 3, and curl reaching it through libcurl and
	// libssl.
	writeELF(t, filepath.Join(lib, "libcrypto.so.3"), false, false, "")
	writeELF(t, filepath.Join(lib, "libssl.so.3"), false, false, "", "libcrypto.so.3", "libc.so.6")
	writeELF(t, filepath.Join(lib, "libcurl.so.4"), false, false, "", "libssl.so.3")
	writeELF(t, filepath.Join(root, "usr/bin/curl"), true, false, "", "libcurl.so.4", "libc.so.6")
	// Python's _ssl module: a module, so it counts.
	writeELF(t, filepath.Join(lib, "python3/lib-dynload/_ssl.so"), false, false, "", "libssl.so.3")
	// A library beside its program: the program is listed, not it.
	writeELF(t, filepath.Join(root, "opt/tool/libhelper.so"), false, false, "", "libssl.so.3")
	writeELF(t, filepath.Join(root, "opt/tool/tool"), true, false, "$ORIGIN", "libhelper.so")
	// An old OpenSSL that only its own libssl needs: nothing uses it.
	writeELF(t, filepath.Join(lib, "libcrypto.so.1.1"), false, false, "")
	writeELF(t, filepath.Join(lib, "libssl.so.1.1"), false, false, "", "libcrypto.so.1.1")
	// An OpenSSL provider needs libcrypto, but is part of it.
	writeELF(t, filepath.Join(lib, "ossl-modules/legacy.so"), false, false, "", "libcrypto.so.3")
	// An application with its own copy, found through $ORIGIN.
	writeELF(t, filepath.Join(root, "opt/app/lib/libcrypto.so.3"), false, false, "")
	writeELF(t, filepath.Join(root, "opt/app/bin/app"), true, false, "$ORIGIN/../lib", "libcrypto.so.3")
	// A 32-bit copy first in the search: a 64-bit program passes it over.
	writeELF(t, filepath.Join(root, "opt/old/lib/libcrypto.so.3"), false, true, "")
	writeELF(t, filepath.Join(root, "opt/old/bin/tool"), true, false, "/opt/old/lib", "libcrypto.so.3")

	g := New(root, []string{lib}, isCrypto)
	// As the disk search would offer them; the libraries in usr/lib are
	// left out, as if the search was limited to some folders: they are
	// read when needed.
	for _, path := range []string{"usr/bin/curl", "usr/lib/python3/lib-dynload/_ssl.so", "usr/lib/libssl.so.1.1",
		"usr/lib/ossl-modules/legacy.so", "opt/app/bin/app", "opt/app/lib/libcrypto.so.3", "opt/old/bin/tool",
		"opt/old/lib/libcrypto.so.3", "opt/tool/libhelper.so", "opt/tool/tool", "notes.txt"} {
		g.Add(filepath.Join(root, path))
	}
	g.Finish()

	for path, want := range map[string][]string{
		"usr/lib/libcrypto.so.3":     {"/opt/old/bin/tool", "/opt/tool/tool", "/usr/bin/curl", "/usr/lib/python3/lib-dynload/_ssl.so"},
		"usr/lib/libssl.so.3":        {"/opt/tool/tool", "/usr/bin/curl", "/usr/lib/python3/lib-dynload/_ssl.so"},
		"usr/lib/libcrypto.so.1.1":   nil,
		"opt/app/lib/libcrypto.so.3": {"/opt/app/bin/app"},
		"opt/old/lib/libcrypto.so.3": nil,
	} {
		if got := slashed(g.LinkedBy(filepath.Join(root, path))); !slices.Equal(got, want) && !(len(got) == 0 && len(want) == 0) {
			t.Errorf("%s: linked by %q, want %q", path, got, want)
		}
	}
	// Every file but notes.txt and the unneeded libssl.so.1.1 and
	// libcrypto.so.1.1: libraries in the system's folders are read only
	// when something needs them.
	if g.Files != 12 {
		t.Errorf("read %d files, want 12", g.Files)
	}
}

// An application that brings its own libraries and names no folder to find
// them in, as Firefox does: its copy is the one used.
func TestLibrariesBeside(t *testing.T) {
	root := longTempDir(t)
	lib := filepath.Join(root, "usr/lib")
	app := filepath.Join(root, "usr/lib/browser")
	writeELF(t, filepath.Join(lib, "libcrypto.so.3"), false, false, "")
	writeELF(t, filepath.Join(app, "libcrypto.so.3"), false, false, "")
	writeELF(t, filepath.Join(app, "libengine.so"), false, false, "", "libcrypto.so.3")
	// A RUNPATH still comes before the file's own folder.
	writeELF(t, filepath.Join(root, "opt/path/lib/libcrypto.so.3"), false, false, "")
	writeELF(t, filepath.Join(root, "opt/path/libcrypto.so.3"), false, false, "")
	writeELF(t, filepath.Join(root, "opt/path/tool"), true, false, "$ORIGIN/lib", "libcrypto.so.3")
	// A 32-bit copy beside a 64-bit program cannot be loaded by it.
	writeELF(t, filepath.Join(root, "opt/other/libcrypto.so.3"), false, true, "")
	writeELF(t, filepath.Join(root, "opt/other/tool"), true, false, "", "libcrypto.so.3")

	g := New(root, []string{lib}, isCrypto)
	for _, path := range []string{"usr/lib/browser/libengine.so", "opt/path/tool", "opt/other/tool"} {
		g.Add(filepath.Join(root, path))
	}
	g.Finish()

	for path, want := range map[string][]string{
		"usr/lib/browser/libcrypto.so.3": {"/usr/lib/browser/libengine.so"},
		"usr/lib/libcrypto.so.3":         {"/opt/other/tool"},
		"opt/path/lib/libcrypto.so.3":    {"/opt/path/tool"},
		"opt/path/libcrypto.so.3":        nil,
		"opt/other/libcrypto.so.3":       nil,
	} {
		if got := slashed(g.LinkedBy(filepath.Join(root, path))); !slices.Equal(got, want) && !(len(got) == 0 && len(want) == 0) {
			t.Errorf("%s: linked by %q, want %q", path, got, want)
		}
	}
}

func TestWindows(t *testing.T) {
	root := longTempDir(t)
	app := filepath.Join(root, "Program Files/App")
	system := filepath.Join(root, "Windows/System32")
	writePE(t, filepath.Join(app, "app.exe"), false,
		[]string{"KERNEL32.dll", "libssl-3-x64.dll", "api-ms-win-crt-runtime-l1-1-0.dll"}, []string{"libcurl.dll"})
	writePE(t, filepath.Join(app, "libssl-3-x64.dll"), true, []string{"libcrypto-3-x64.dll"}, nil)
	writePE(t, filepath.Join(app, "libcrypto-3-x64.dll"), true, []string{"KERNEL32.dll"}, nil)
	writePE(t, filepath.Join(app, "libcurl.dll"), true, nil, nil)
	writePE(t, filepath.Join(system, "KERNEL32.dll"), true, nil, nil)

	o := readPE(filepath.Join(app, "app.exe"))
	if o == nil || !o.program {
		t.Fatalf("app.exe: not read as a program: %+v", o)
	}
	if want := []string{"KERNEL32.dll", "libssl-3-x64.dll", "api-ms-win-crt-runtime-l1-1-0.dll", "libcurl.dll"}; !slices.Equal(o.needed, want) {
		t.Errorf("app.exe needs %q, want %q", o.needed, want)
	}

	g := New(root, []string{system}, func(name string) bool {
		return strings.HasPrefix(name, "libcrypto") || strings.HasPrefix(name, "libssl")
	})
	g.Add(filepath.Join(app, "app.exe"))
	g.Finish()
	for path, want := range map[string][]string{
		filepath.Join(app, "libcrypto-3-x64.dll"): {"/Program Files/App/app.exe"},
		filepath.Join(app, "libcurl.dll"):         {"/Program Files/App/app.exe"},
		filepath.Join(system, "KERNEL32.dll"):     {"/Program Files/App/app.exe"},
	} {
		if got := slashed(g.LinkedBy(path)); !slices.Equal(got, want) {
			t.Errorf("%s: linked by %q, want %q", path, got, want)
		}
	}
}

func TestMayLink(t *testing.T) {
	// Windows knows programs and libraries by their names' endings; other
	// systems by ".so", or by a program being executable.
	offered := []bool{MayLink("libssl.so.3", false), MayLink("_ssl.cpython-313-x86_64-linux-gnu.so", false), MayLink("curl", true)}
	if runtime.GOOS == "windows" {
		offered = []bool{MayLink("libssl-3-x64.dll", false), MayLink("App.EXE", false)}
	}
	if slices.Contains(offered, false) {
		t.Errorf("a library or program was not offered: %v", offered)
	}
	if MayLink("README", false) || MayLink("libssl.a", false) {
		t.Error("a file that cannot be linked was offered")
	}
}

// slashed writes paths with "/", as the tests give them: Windows gives back
// "\", which is what its reports should show.
func slashed(paths []string) []string {
	for i := range paths {
		paths[i] = filepath.ToSlash(paths[i])
	}
	return paths
}

// longTempDir is t.TempDir() with its full name. On Windows the temporary
// folder may be given in the short form (RUNNER~1, on GitHub's machines),
// while the paths read back from it have the long one.
func longTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}
