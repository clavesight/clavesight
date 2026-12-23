package linking

// Files that are not what they seem, and the parts of the search for a library
// that a normal machine seldom uses.

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

// The places in the files that writePE makes.
const (
	peOptionalSize   = 0x40 + 4 + 16 // the size of the optional header
	peOptional       = 0x40 + 4 + 20 // the optional header
	peImageBase      = peOptional + 24
	peTableCount     = peOptional + 108
	peTables         = peOptional + 112
	peSection        = peOptional + 240
	peSectionSize    = peSection + 8
	peSectionAddress = peSection + 12
	peData           = 0x200
)

// changed writes a copy of a file with a change made to it.
func changed(t *testing.T, from string, change func([]byte) []byte) string {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), filepath.Base(from))
	write(t, path, change(data))
	return path
}

// TestMoreTablesThanUsual has a program that says it has 17 tables, where the
// format has 16. The number is the file's own, so it cannot be relied on: it
// once ended the search for what uses each library.
func TestMoreTablesThanUsual(t *testing.T) {
	normal := filepath.Join(t.TempDir(), "app.exe")
	writePE(t, normal, false, []string{"libssl-3-x64.dll"}, nil)
	path := changed(t, normal, func(data []byte) []byte {
		binary.LittleEndian.PutUint16(data[peOptionalSize:], 248)
		binary.LittleEndian.PutUint32(data[peTableCount:], 17)
		// One more table of 8 bytes, taken from the space after the section's header.
		data = slices.Insert(data, peSection, make([]byte, 8)...)
		return slices.Delete(data, peSection+48, peSection+56)
	})
	o := readPE(path)
	if o == nil || !slices.Equal(o.needed, []string{"libssl-3-x64.dll"}) {
		t.Errorf("got %+v", o)
	}
}

// TestDamagedPrograms has files whose tables or names lead nowhere: they give
// no names, or are no program at all.
func TestDamagedPrograms(t *testing.T) {
	normal := filepath.Join(t.TempDir(), "app.exe")
	writePE(t, normal, false, []string{"one.dll", "ONE.dll", "two.dll"}, []string{"late.dll"})
	put32 := func(at int, value uint32) func([]byte) []byte {
		return func(data []byte) []byte { binary.LittleEndian.PutUint32(data[at:], value); return data }
	}
	for name, test := range map[string]struct {
		change func([]byte) []byte
		want   []string // nil: not a program
	}{
		"as it should be":       {func(data []byte) []byte { return data }, []string{"one.dll", "two.dll", "late.dll"}},
		"no import table":       {put32(peTables+8*importTable, 0), []string{"late.dll"}},
		"an empty import table": {put32(peTables+8*importTable+4, 0), []string{"late.dll"}},
		"a table outside":       {put32(peTables+8*importTable, 0x900000), []string{"late.dll"}},
		"a name outside":        {put32(peData+12, 0x900000), []string{"ONE.dll", "two.dll", "late.dll"}},
		"a section past 4 GB":   {put32(peSectionSize, 0xffffffff), []string{"one.dll", "two.dll", "late.dll"}},
		"cut short":             {func(data []byte) []byte { return data[:peOptional] }, nil},
		"one letter":            {func(data []byte) []byte { return data[:1] }, nil},
		"not MZ":                {func(data []byte) []byte { data[0] = 'X'; return data }, nil},
	} {
		o := readPE(changed(t, normal, test.change))
		if (o == nil) != (test.want == nil) || o != nil && !slices.Equal(o.needed, test.want) {
			t.Errorf("%s: got %+v, want %q", name, o, test.want)
		}
	}
	if readPE(filepath.Join(t.TempDir(), "missing.exe")) != nil {
		t.Error("a missing file was read")
	}
}

// TestOldDelayTable has a delay-load table as very old programs have it: with
// full addresses, and flags of 0.
func TestOldDelayTable(t *testing.T) {
	const base = 0x400000 // the usual place for a program then; it fits in 32 bits
	normal := filepath.Join(t.TempDir(), "old.exe")
	writePE(t, normal, false, nil, []string{"late.dll"})
	path := changed(t, normal, func(data []byte) []byte {
		binary.LittleEndian.PutUint64(data[peImageBase:], base)
		entry := data[peData+importEntry:] // after the empty import table
		binary.LittleEndian.PutUint32(entry[0:], 0)
		binary.LittleEndian.PutUint32(entry[4:], base+binary.LittleEndian.Uint32(entry[4:]))
		return data
	})
	if o := readPE(path); o == nil || !slices.Equal(o.needed, []string{"late.dll"}) {
		t.Errorf("got %+v", o)
	}
}

// TestKindOfFile checks which files start a chain: a program does, and a DLL or
// a library that can be run (as libc.so.6 can) does not.
func TestKindOfFile(t *testing.T) {
	folder := t.TempDir()
	for name, want := range map[string]bool{
		"tool": true, "my.social": true, "libc.so.6": false, "ld-2.31.so": false,
	} {
		path := filepath.Join(folder, name)
		writeELF(t, path, true, false, "")
		if o := readELF(path); o == nil || o.program != want {
			t.Errorf("%s: %+v, want a program: %v", name, o, want)
		}
	}
	for name, dll := range map[string]bool{"app.EXE": false, "driver.sys": false, "odd.exe": true} {
		path := filepath.Join(folder, name)
		writePE(t, path, dll, nil, nil)
		if o := readPE(path); o == nil || o.program != (name == "app.EXE") {
			t.Errorf("%s: %+v", name, o)
		}
	}
	// A file that is neither, and an ELF file cut short.
	write(t, filepath.Join(folder, "script"), []byte("#!/bin/sh\n"))
	write(t, filepath.Join(folder, "cut"), []byte("\x7fELF\x02\x01"))
	write(t, filepath.Join(folder, "tiny"), []byte("\x7f"))
	for _, name := range []string{"script", "cut", "tiny", "missing"} {
		if o := readELF(filepath.Join(folder, name)); o != nil {
			t.Errorf("%s: %+v", name, o)
		}
	}
	for name, want := range map[string]bool{"libssl.so": true, "LIBSSL.SO.3": true, "a.DLL": true, "my.social": false, "so": false} {
		if namedLikeLibrary(name) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
}

// TestExpand checks the folders that a file's RPATH or RUNPATH names.
func TestExpand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows files have no such folders, and its full paths have a drive")
	}
	o := &object{path: "/opt/app/bin/tool"}
	for _, test := range []struct{ root, folder, want string }{
		{"/", "$ORIGIN/../lib", "/opt/app/lib"},
		{"/", "${ORIGIN}", "/opt/app/bin"},
		{"/", "/usr/$LIB/x", "/usr/lib64/x /usr/lib/x"},
		{"/", "/usr/${LIB}", "/usr/lib64 /usr/lib"},
		{"/", "$ORIGIN/$LIB", "/opt/app/bin/lib64 /opt/app/bin/lib"},
		{"/", "/lib/$PLATFORM", ""},
		{"/", "lib", ""}, // counted from wherever the program is started
		{"/image", "/usr/lib", "/image/usr/lib"},
	} {
		g := &Graph{root: test.root}
		got := ""
		for i, folder := range g.expand(o, []string{test.folder}) {
			if i > 0 {
				got += " "
			}
			got += folder
		}
		if got != test.want {
			t.Errorf("%s: %q, want %q", test.folder, got, test.want)
		}
	}
	if got := splitFolders([]string{"/a::/b", ""}); !slices.Equal(got, []string{"/a", "/b"}) {
		t.Errorf("split: %q", got)
	}
}

// TestFind checks the order of the search and the names that are paths.
func TestFind(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the search of Linux and FreeBSD")
	}
	root := longTempDir(t)
	lib := filepath.Join(root, "usr/lib")
	for _, path := range []string{"usr/lib/libx.so", "opt/r/libx.so", "opt/run/libx.so", "opt/full/liby.so"} {
		writeELF(t, filepath.Join(root, path), false, false, "")
	}
	write(t, filepath.Join(root, "opt/text/libx.so"), []byte("not a library, but a linker's script"))
	writeELF(t, filepath.Join(root, "usr/bin/tool"), true, false, "")
	g := New(root, []string{lib}, isCrypto)
	o := g.read(filepath.Join(root, "usr/bin/tool"))
	for _, test := range []struct {
		name           string
		rpath, runpath []string
		want           string
	}{
		{"libx.so", nil, nil, "usr/lib/libx.so"},
		{"libx.so", []string{"/opt/r"}, nil, "opt/r/libx.so"},
		{"libx.so", []string{"/opt/r"}, []string{"/opt/run"}, "opt/run/libx.so"},
		{"libx.so", []string{"/opt/r"}, []string{"/opt/none"}, "usr/lib/libx.so"}, // the RPATH does not count
		{"libx.so", nil, []string{"/opt/text"}, "usr/lib/libx.so"},
		{"/opt/full/liby.so", nil, nil, "opt/full/liby.so"},
		{"full/liby.so", nil, []string{"/opt"}, ""}, // from the folder it is started in
		{"libnone.so", nil, nil, ""},
	} {
		o.rpath, o.runpath = test.rpath, test.runpath
		want := test.want
		if want != "" {
			want = filepath.Join(root, want)
		}
		for range 2 { // the second time from what was kept
			if got := g.find(o, test.name); got != want {
				t.Errorf("%s (%v, %v): %q, want %q", test.name, test.rpath, test.runpath, got, want)
			}
		}
	}
}

// TestLinks checks that a file reached through a symbolic link is one file,
// also when the folder that is scanned is reached through one.
func TestLinks(t *testing.T) {
	root := longTempDir(t)
	lib := filepath.Join(root, "usr/lib")
	writeELF(t, filepath.Join(lib, "libcrypto.so.3.5"), false, false, "")
	writeELF(t, filepath.Join(root, "usr/bin/tool"), true, false, "", "libcrypto.so.3", "libcrypto.so")
	other := filepath.Join(longTempDir(t), "link")
	for link, to := range map[string]string{
		filepath.Join(lib, "libcrypto.so.3"): "libcrypto.so.3.5",
		filepath.Join(lib, "libcrypto.so"):   "libcrypto.so.3",
		filepath.Join(root, "usr/bin/t"):     "tool",
		other:                                root,
	} {
		if err := os.Symlink(to, link); err != nil {
			t.Skip("this system lets no one make links:", err)
		}
	}
	g := New(other, []string{lib}, isCrypto)
	for _, path := range []string{"usr/bin/t", "usr/bin/tool", "usr/bin/tool", "usr/lib/libcrypto.so"} {
		g.Add(filepath.Join(root, path))
	}
	g.Finish()
	for _, name := range []string{"libcrypto.so", "libcrypto.so.3.5"} {
		if got := slashed(g.LinkedBy(filepath.Join(lib, name))); !slices.Equal(got, []string{"/usr/bin/tool"}) {
			t.Errorf("%s: linked by %q", name, got)
		}
	}
	if g.Files != 2 {
		t.Errorf("read %d files, want 2", g.Files)
	}
}

// TestEachOther has two libraries that need each other, and one that needs
// itself: the work ends, and a program that uses one uses both.
func TestEachOther(t *testing.T) {
	root := longTempDir(t)
	lib := filepath.Join(root, "usr/lib")
	writeELF(t, filepath.Join(lib, "liba.so"), false, false, "", "libb.so", "liba.so")
	writeELF(t, filepath.Join(lib, "libb.so"), false, false, "", "liba.so")
	writeELF(t, filepath.Join(root, "usr/bin/tool"), true, false, "", "liba.so")
	g := New(root, []string{lib}, isCrypto)
	g.Add(filepath.Join(root, "usr/bin/tool"))
	g.Finish()
	for _, name := range []string{"liba.so", "libb.so"} {
		if got := slashed(g.LinkedBy(filepath.Join(lib, name))); !slices.Equal(got, []string{"/usr/bin/tool"}) {
			t.Errorf("%s: linked by %q", name, got)
		}
	}
}

// TestModules checks which libraries that nothing links count as used.
func TestModules(t *testing.T) {
	g := New("/", []string{filepath.FromSlash("/usr/lib")}, isCrypto)
	for path, want := range map[string]bool{
		"/usr/lib/libx.so":                false, // in the system's folder
		"/usr/lib/python3/_ssl.so":        true,
		"/opt/app/libssl.so.3":            false, // a copy of a cryptography library
		"/usr/lib/ossl-modules/legacy.so": false,
		"/usr/lib/engines-3/afalg.so":     false,
	} {
		if got := g.isModule(filepath.FromSlash(path)); got != want {
			t.Errorf("%s: %v", path, got)
		}
	}
}
