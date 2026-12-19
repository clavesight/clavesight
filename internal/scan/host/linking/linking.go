// Package linking works out which programs use which libraries, from the
// files alone.
//
// Every program and library says which libraries it needs: an ELF file
// (Linux, FreeBSD) in its "NEEDED" list, a Windows file in its import
// tables. The system's loader finds each one in a fixed order of folders.
// This package reads those lists, finds each library the way the loader
// would, and so can say, for a library such as libcrypto.so.3, which
// programs use it, directly or through other libraries (curl needs libcurl,
// which needs libssl, which needs libcrypto).
//
// Nothing is run: the files are only read. (The usual tool for this, ldd,
// can run the program it is asked about, so it is never used.)
//
// One step goes beyond the loader's order. A file kept outside the system's
// library folders is taken to use a copy of a library that lies beside it,
// even though no list in the file leads there. Applications that bring their
// own libraries often load them that way: Firefox's launcher opens them by
// their full paths first, and other applications' start scripts set
// LD_LIBRARY_PATH. Without this, their copies would look unused, and the
// system's would be credited instead. A stray copy left beside a file that
// does use the system's is credited wrongly, which is the rarer mistake.
//
// What this cannot see:
//   - libraries a program opens while it runs (dlopen, LoadLibrary), such
//     as plugins: only the lists written in the files are read;
//   - programs with everything built in (Go and Rust programs, usually):
//     they need no library;
//   - settings that change the search, such as LD_LIBRARY_PATH or LD_PRELOAD,
//     except for a copy beside the file (above).
//
// Two kinds of file start a chain, and are what "linked by" lists:
//   - programs: an ELF file that names a program loader ("interpreter"),
//     or a Windows .exe;
//   - modules: libraries kept outside the system's library folders that
//     no file links, such as Python's _ssl module or a web server's
//     plugins. Something loads them while it runs. (A library beside its
//     program, as on Windows, is linked by that program, which is listed
//     instead.) Copies of the cryptography libraries themselves, and
//     OpenSSL's own providers and engines, are not counted as modules:
//     otherwise a spare libssl left on the disk would make its libcrypto
//     look used.
package linking

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// object is one program or library file and what it asks for.
type object struct {
	path    string   // the real path of the file
	needed  []string // the libraries it names, as written
	rpath   []string // ELF: folders searched first (used only without runpath)
	runpath []string // ELF: folders searched before the system's
	program bool     // a program: it starts a chain
	module  bool     // outside the library folders: a module if nothing links it
	format  string   // file type and processor; a library must match it
}

// Graph collects the programs and libraries found, and works out who uses
// what.
type Graph struct {
	root    string          // "/" for this machine; a test folder in tests
	folders []string        // the system's library folders, real paths
	inside  map[string]bool // the same folders, by key, for quick checks

	objects map[string]*object // every file read, by key
	formats map[string]string  // the format of every file looked at, by key ("" if none)
	located map[string]string  // where each library looked for really is, by key
	users   map[string][]string

	// isCryptoLibrary says whether a file name is one of the cryptography
	// libraries or their companions (such as libssl), which never count
	// as modules.
	isCryptoLibrary func(name string) bool

	// Files is how many programs and libraries were read.
	Files int
}

// New makes an empty graph. folders are the system's library folders
// (libfiles.Folders), as real paths. isCryptoLibrary tells the file names
// of the cryptography libraries and their companions.
func New(root string, folders []string, isCryptoLibrary func(name string) bool) *Graph {
	if root != "" && root != "/" {
		root = realPath(root) // so the files' real paths start with it
	}
	g := &Graph{
		root: root, folders: folders, inside: map[string]bool{},
		objects: map[string]*object{}, formats: map[string]string{}, located: map[string]string{},
		isCryptoLibrary: isCryptoLibrary,
	}
	for _, folder := range folders {
		g.inside[key(folder)] = true
	}
	return g
}

// MayLink says whether a file found by the disk search is worth reading:
// a file marked executable, or one named like a library (".so", ".so.3",
// ".dll") or a Windows program (".exe").
func MayLink(name string, executable bool) bool {
	lower := strings.ToLower(name)
	if runtime.GOOS == "windows" {
		return strings.HasSuffix(lower, ".exe") || strings.HasSuffix(lower, ".dll")
	}
	return executable || strings.HasSuffix(lower, ".so") || strings.Contains(lower, ".so.")
}

// Add reads one file found by the disk search (its path on this machine).
// Files that are not programs or libraries are passed over.
func (g *Graph) Add(path string) {
	// The disk search does not follow links into folders, so only the
	// file itself can be a link. (Following links is slow on Windows, so
	// it is done only where needed.)
	real := path
	if info, err := os.Lstat(path); err == nil && info.Mode()&fs.ModeSymlink != 0 {
		real = realPath(path)
	}
	if _, done := g.objects[key(real)]; done {
		return
	}
	// A library in the system's library folders never starts a chain: it
	// matters only if something needs it, and is read then (Finish). That
	// saves reading thousands of files (System32, /usr/lib64).
	if g.inside[key(filepath.Dir(real))] && namedLikeLibrary(filepath.Base(real)) {
		return
	}
	o := g.read(real)
	if o == nil {
		return
	}
	g.objects[key(real)] = o
}

// namedLikeLibrary says whether a file name is a library's: ".so",
// ".so.3" or ".dll".
func namedLikeLibrary(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".so") || strings.Contains(lower, ".so.") || strings.HasSuffix(lower, ".dll")
}

// read reads a file's list of needed libraries. It gives nil for a file
// that is not a program or library, or that cannot be read.
func (g *Graph) read(real string) *object {
	if regularfile.Check(real) != nil {
		g.formats[key(real)] = ""
		return nil
	}
	o := readELF(real) // elf.go
	if o == nil {
		o = readPE(real) // pe.go
	}
	if o == nil {
		g.formats[key(real)] = ""
		return nil
	}
	o.path = real
	o.module = !o.program && g.isModule(real)
	g.formats[key(real)] = o.format
	g.Files++
	return o
}

// isModule says whether a library starts a chain of its own: one kept
// outside the system's library folders, that is not a copy of a
// cryptography library nor one of OpenSSL's providers or engines.
func (g *Graph) isModule(real string) bool {
	folder := filepath.Dir(real)
	if g.inside[key(folder)] || g.isCryptoLibrary(filepath.Base(real)) {
		return false
	}
	base := filepath.Base(folder)
	return base != "ossl-modules" && !strings.HasPrefix(base, "engines")
}

// Finish finds every library the files ask for. Libraries that the disk
// search did not reach (it may have searched only some folders) are read
// as they are found, so a chain is never cut short.
func (g *Graph) Finish() {
	g.users = map[string][]string{}
	done := map[string]bool{} // the files whose needs were worked out
	todo := []*object{}
	for _, o := range g.objects {
		todo = append(todo, o)
	}
	for len(todo) > 0 {
		o := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if done[key(o.path)] {
			continue
		}
		done[key(o.path)] = true
		for _, name := range o.needed {
			found := g.find(o, name) // reads the library if it is new
			if found == "" {
				continue // not found: a library that is not installed
			}
			g.users[key(found)] = append(g.users[key(found)], o.path)
			if library := g.objects[key(found)]; library != nil && !done[key(found)] {
				todo = append(todo, library)
			}
		}
	}
}

// LinkedBy gives the programs and modules that use the file at path,
// directly or through other libraries, sorted. It is empty if none do.
func (g *Graph) LinkedBy(path string) []string {
	start := key(realPath(path))
	seen := map[string]bool{start: true}
	todo := []string{start}
	found := []string{}
	for len(todo) > 0 {
		next := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		for _, user := range g.users[next] {
			k := key(user)
			if seen[k] {
				continue
			}
			seen[k] = true
			todo = append(todo, k)
			if o := g.objects[k]; o.program || (o.module && len(g.users[k]) == 0) {
				found = append(found, g.shown(user))
			}
		}
	}
	sort.Strings(found)
	return found
}

// shown is a path as the scanned machine names it: without the test root.
func (g *Graph) shown(path string) string {
	if g.root == "" || g.root == "/" {
		return path
	}
	if relative, err := filepath.Rel(g.root, path); err == nil {
		return filepath.Join("/", relative)
	}
	return path
}

// find finds the library called name that the file o asks for, the way
// the system's loader would, and gives its real path ("" if not found).
func (g *Graph) find(o *object, name string) string {
	if strings.HasPrefix(o.format, "pe") {
		return g.findWindows(o, name)
	}
	if strings.Contains(name, "/") {
		// A path rather than a name: used as it stands.
		if filepath.IsAbs(name) {
			return g.matching(o, filepath.Join(g.rootOrEmpty(), name))
		}
		return ""
	}
	// The order of glibc's and FreeBSD's loaders: RPATH (only if there is
	// no RUNPATH), RUNPATH, then the system's folders (ld.so.conf and the
	// defaults). The program's own RPATH, which the loader also tries for
	// the libraries it loads, is not looked at. The file's own folder is
	// tried before the system's (see the top of this file).
	folders := []string{}
	if len(o.runpath) == 0 {
		folders = append(folders, g.expand(o, o.rpath)...)
	}
	folders = append(folders, g.expand(o, o.runpath)...)
	if own := filepath.Dir(o.path); !g.inside[key(own)] {
		folders = append(folders, own)
	}
	folders = append(folders, g.folders...)
	for _, folder := range folders {
		if found := g.matching(o, filepath.Join(folder, name)); found != "" {
			return found
		}
	}
	return ""
}

// findWindows follows Windows' search order, in short: the file's own
// folder (for a program, where it is), then System32 or SysWOW64, then the
// folders on the PATH. Windows' own "API set" names (api-ms-win-...) are not
// files, and are passed over.
func (g *Graph) findWindows(o *object, name string) string {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "api-ms-win-") || strings.HasPrefix(lower, "ext-ms-") {
		return ""
	}
	folders := append([]string{filepath.Dir(o.path)}, g.folders...)
	for _, folder := range folders {
		if found := g.matching(o, filepath.Join(folder, name)); found != "" {
			return found
		}
	}
	return ""
}

// matching gives the real path of candidate if it is a library of the
// same type and processor as o (a 64-bit program cannot load a 32-bit
// library, so the loader passes over it), or "".
func (g *Graph) matching(o *object, candidate string) string {
	// Many files ask for the same libraries (every Windows program for
	// KERNEL32.dll), so where each candidate leads is kept.
	real, seen := g.located[key(candidate)]
	if !seen {
		real = realPath(candidate)
		g.located[key(candidate)] = real
	}
	format, known := g.formats[key(real)]
	if !known {
		if library := g.read(real); library != nil {
			g.objects[key(real)] = library
			format = library.format
		}
	}
	if format == "" || format != o.format {
		return ""
	}
	return real
}

// expand turns the folders of an RPATH or RUNPATH into real places:
// $ORIGIN is the file's own folder; $LIB is "lib64" or "lib" (both are
// tried); other variables are passed over.
func (g *Graph) expand(o *object, folders []string) []string {
	expanded := []string{}
	for _, folder := range folders {
		folder = strings.ReplaceAll(folder, "${ORIGIN}", "$ORIGIN")
		folder = strings.ReplaceAll(folder, "${LIB}", "$LIB")
		choices := []string{folder}
		if strings.Contains(folder, "$LIB") {
			choices = []string{strings.ReplaceAll(folder, "$LIB", "lib64"), strings.ReplaceAll(folder, "$LIB", "lib")}
		}
		for _, choice := range choices {
			switch {
			case strings.HasPrefix(choice, "$ORIGIN"):
				expanded = append(expanded, filepath.Join(filepath.Dir(o.path), strings.TrimPrefix(choice, "$ORIGIN")))
			case strings.Contains(choice, "$"):
				// $PLATFORM and the like: rare, and not worked out.
			case filepath.IsAbs(choice):
				expanded = append(expanded, filepath.Join(g.rootOrEmpty(), choice))
			}
		}
	}
	return expanded
}

// rootOrEmpty is what goes in front of a system path to find it here.
func (g *Graph) rootOrEmpty() string {
	if g.root == "/" {
		return ""
	}
	return g.root
}

// splitFolders splits an RPATH or RUNPATH ("/opt/a/lib:$ORIGIN/../lib").
func splitFolders(list []string) []string {
	folders := []string{}
	for _, entry := range list {
		for _, folder := range strings.Split(entry, ":") {
			if folder != "" {
				folders = append(folders, folder)
			}
		}
	}
	return folders
}

// realPath follows symbolic links; a path that cannot be followed is kept.
func realPath(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	return path
}

// key is how a path is compared: on Windows, where names are the same in
// any case, in lower case.
func key(path string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(path)
	}
	return path
}
