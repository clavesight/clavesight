package linking

// This file answers what a program uses a library for. A program's list of
// needed libraries says only that it loads one; the functions it takes from
// them are in its table of symbols. Some libraries hold both cryptography and
// TLS, and many programs load them for the cryptography alone.

import (
	"debug/elf"
	"path/filepath"
	"slices"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// UsersImport says whether any file that names the library at path in its
// own list takes a symbol that wanted accepts from elsewhere. Call it after
// Finish. known is false when that cannot be told: no file names the library,
// or one of them has no table this package reads (a Windows file).
func (g *Graph) UsersImport(path string, wanted func(symbol string) bool) (imports, known bool) {
	users := g.users[key(realPath(path))]
	for _, user := range users {
		symbols, read := importedSymbols(user)
		if !read {
			return false, false
		}
		if slices.ContainsFunc(symbols, wanted) {
			return true, true
		}
	}
	return false, len(users) > 0
}

// Needed says whether any file read asks for a library whose name wanted
// accepts. Call it after Finish.
func (g *Graph) Needed(wanted func(name string) bool) bool {
	for _, o := range g.objects {
		for _, name := range o.needed {
			if wanted(filepath.Base(name)) {
				return true
			}
		}
	}
	return false
}

// importedSymbols gives the names an ELF file expects a library to supply.
// read is false for a file whose table cannot be read.
func importedSymbols(path string) (names []string, read bool) {
	file, err := regularfile.Open(path)
	if err != nil {
		return nil, false
	}
	defer file.Close()
	f, err := elf.NewFile(file)
	if err != nil {
		return nil, false
	}
	symbols, err := f.DynamicSymbols()
	if err != nil {
		return nil, false
	}
	for _, symbol := range symbols {
		if symbol.Section == elf.SHN_UNDEF {
			names = append(names, symbol.Name)
		}
	}
	return names, true
}
