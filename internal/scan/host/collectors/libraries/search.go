package libraries

// The libraries' part of the disk search (see subject.Searcher). The search
// walks the whole disk once and offers each file here, by name:
//
//   - library file names (libcrypto.so.*, libcrypto-3-x64.dll, ...): the
//     library table (package libfiles); anything in a folder called
//     ossl-modules is an OpenSSL provider;
//   - Node.js and Python's cryptography package: an OpenSSL built into the
//     file;
//   - the TLS and SSH of Erlang, by the files that describe them;
//   - SSH libraries for Python, Node.js and Ruby, by one of their files;
//
// and then looks at every file that is not stopped, for:
//
//   - the libraries it needs (package linking), to say which programs use
//     each cryptography library;
//   - an SSH client with its own cryptography (libfiles/sshclients.go);
//   - OpenSSL, rustls or Chromium's BoringSSL compiled into it, whatever
//     else the file is (libfiles/builtin.go).
//
// What was already found in the usual places is not repeated.

import (
	"io/fs"
	"path/filepath"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/goprog"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/linking"
	"github.com/clavesight/clavesight/internal/scan/host/rootfinds"
	"github.com/clavesight/clavesight/internal/subject"
)

// Search starts the libraries' part of a disk search, knowing the libraries
// already found in the usual places.
func (Collector) Search(report *hostreport.Report, root string, found subject.Found) subject.Search {
	if libfiles.Uses32BitView() {
		report.Notes = append(report.Notes,
			"This is the 32-bit Clavesight on 64-bit Windows: during the disk search Windows shows it SysWOW64 in place of System32, so System32 is not searched. Use the 64-bit clavesight.exe for a complete disk search.")
	}
	s := &search{
		report:          report,
		found:           found,
		seenLibraries:   map[string]bool{},
		providerFolders: map[string]bool{},
		links:           linking.New(root, libfiles.Folders(root), isCryptoFamily),
	}
	for _, library := range report.Libraries {
		s.seenLibraries[realPath(library.Path)] = true
	}
	return s
}

// search is what the libraries' part of the disk search remembers as it goes
// from file to file. What it finds goes straight into the report.
type search struct {
	report *hostreport.Report
	found  subject.Found

	// Real paths already reported, so nothing is listed twice.
	seenLibraries   map[string]bool
	providerFolders map[string]bool

	links *linking.Graph // which programs use each library
}

// ByName reads a library, an OpenSSL provider, or an OpenSSL built into
// Node.js or Python's cryptography package.
func (s *search) ByName(path, full string, entry fs.DirEntry) subject.Outcome {
	folder := filepath.Dir(path)
	name := entry.Name()
	switch {
	case filepath.Base(folder) == "ossl-modules":
		s.readProviders(folder, full)
	case libfiles.MatchesName(name):
		return s.readLibrary(path, full)
	case libfiles.IsErlangApp(path):
		return s.readText(path, full, libfiles.IdentifyErlang)
	case libfiles.IsSSHLibrary(path):
		return s.readText(path, full, libfiles.IdentifySSHLibrary)
	case mayEmbed(path):
		return s.readEmbedded(path, full)
	}
	return subject.Continue
}

// Inspect notes what a file needs, and looks for an SSH client or a TLS
// library built into it.
func (s *search) Inspect(path, full string, entry fs.DirEntry) {
	s.noteLinks(path, full, entry)
	s.readSSHClient(path, full, entry)
	s.readBuiltIn(path, full, entry)
}

// Finish works out which programs use each library, and records how long it
// took.
func (s *search) Finish() {
	started := time.Now()
	s.links.Finish()
	for i, library := range s.report.Libraries {
		if library.Path != "" {
			s.report.Libraries[i].LinkedBy = s.links.LinkedBy(library.Path)
		}
	}
	if search := s.report.DiskSearch; search != nil && search.WholeDisk {
		for i, library := range s.report.Libraries {
			s.report.Libraries[i].TLSUnused = s.tlsUnused(library)
		}
	}
	if search := s.report.DiskSearch; search != nil {
		search.LinkFiles = s.links.Files
		search.LinkSeconds = time.Since(started).Seconds()
	}
}

// addLibrary lists a library found by the disk search.
func (s *search) addLibrary(found libfiles.Found) {
	s.report.Libraries = append(s.report.Libraries, diskLibrary(found))
}

// couldNotRead notes a file that could not be read.
func (s *search) couldNotRead(path string, err error) {
	s.report.Problems = append(s.report.Problems, "could not read "+path+": "+err.Error())
}

// readProviders reads the OpenSSL providers of one ossl-modules folder, once.
func (s *search) readProviders(folder, full string) {
	if s.providerFolders[folder] {
		return
	}
	s.providerFolders[folder] = true
	found, problems := libfiles.IdentifyProviders(filepath.Dir(full), s.seenLibraries)
	s.report.Problems = append(s.report.Problems, problems...)
	for _, f := range found {
		s.addLibrary(f)
	}
}

// readLibrary reads a file with a cryptography library's name.
func (s *search) readLibrary(path, full string) subject.Outcome {
	real := realPath(full)
	if s.seenLibraries[real] {
		return subject.Stop
	}
	f, found, err := libfiles.Identify(real)
	if err != nil {
		s.couldNotRead(path, err)
		return subject.Stop
	}
	if found {
		s.seenLibraries[real] = true
		s.addLibrary(f)
	}
	return subject.Handled
}

// readEmbedded reads an OpenSSL built into Node.js or Python's cryptography
// package (libfiles/embedded.go).
func (s *search) readEmbedded(path, full string) subject.Outcome {
	real := realPath(full)
	if s.seenLibraries[real] {
		return subject.Stop
	}
	inside, _ := libfiles.MayEmbed(path)
	if inside == softwarereport.InsideNode && containerpaths.Top(path) == "" && !s.seenLibraries["node-list:"+real] {
		s.seenLibraries["node-list:"+real] = true
		s.found.Note(rootfinds.NodeLists, path)
	}
	f, found, err := libfiles.IdentifyEmbedded(real, inside)
	if err != nil {
		s.couldNotRead(path, err)
		return subject.Stop
	}
	if found {
		s.seenLibraries[real] = true
		s.addLibrary(f)
	}
	return subject.Handled
}

// readText reads the text file that a library is known by: Erlang's TLS or SSH
// (libfiles/erlang.go), or an SSH library for Python and the like (sshlibraries.go).
func (s *search) readText(path, full string, identify func(string) (libfiles.Found, bool, error)) subject.Outcome {
	f, found, err := identify(full)
	if err != nil {
		s.couldNotRead(path, err)
		return subject.Stop
	}
	if found {
		f.Path = path
		s.addLibrary(f)
	}
	return subject.Handled
}

// noteLinks records the libraries a program or library needs (package
// linking).
func (s *search) noteLinks(path, full string, entry fs.DirEntry) {
	if info, err := entry.Info(); err == nil && info.Mode().IsRegular() &&
		linking.MayLink(entry.Name(), info.Mode().Perm()&0o111 != 0) && !ownLibraries(path) {
		s.links.Add(full)
	}
}

// readSSHClient reads an SSH client with its own cryptography
// (libfiles/sshclients.go).
func (s *search) readSSHClient(path, full string, entry fs.DirEntry) {
	if !entry.Type().IsRegular() || !libfiles.MayBeSSHClient(path) {
		return
	}
	f, found, err := libfiles.IdentifySSHClient(full)
	if err != nil {
		s.couldNotRead(path, err)
	}
	if found {
		f.Path = path
		s.addLibrary(f)
	}
}

// readBuiltIn looks for OpenSSL, rustls or Chromium's BoringSSL compiled into
// a program or library (libfiles/builtin.go), whatever else the file is.
func (s *search) readBuiltIn(path, full string, entry fs.DirEntry) {
	info, err := entry.Info()
	if err != nil || !info.Mode().IsRegular() ||
		!libfiles.MayHaveBuiltIn(path, info.Size(), info.Mode().Perm()&0o111 != 0) {
		return
	}
	// Not OpenSSL again where the file is OpenSSL itself, one of its
	// providers or Node.js.
	openSSL := !libfiles.MatchesName(entry.Name()) && !mayEmbed(path) &&
		filepath.Base(filepath.Dir(path)) != "ossl-modules" && !s.seenLibraries[realPath(full)]
	found, err := libfiles.IdentifyBuiltIn(full, openSSL)
	if err != nil {
		s.couldNotRead(path, err)
	}
	// Another copy of clavesight (a download for another machine, say)
	// holds the very texts these libraries are recognised by, as its search
	// patterns, but none of the libraries: it is written in Go and uses Go's
	// own TLS.
	if len(found) > 0 && isClavesight(full) {
		found = nil
	}
	for _, f := range found {
		f.Path = path
		s.addLibrary(f)
		if f.Description == softwarereport.InsideChromium && containerpaths.Top(path) == "" {
			s.found.Note(rootfinds.ChromiumLists, path)
		}
	}
}

// companionLibraries are the other files of the cryptography libraries
// that come with them, by the start of their names: OpenSSL's libssl,
// NSS's libssl3, libsmime3 and the rest, GnuTLS's extras, Mbed TLS's TLS
// and certificate parts. They need their library, but are part of it, not
// a separate user of it.
var companionLibraries = []string{"libssl", "libsmime3", "libnssutil3", "libsoftokn3", "libfreebl", "libnssdbm3",
	"libnssckbi", "libgnutls", "libmbedtls", "libmbedx509", "libwolfssl", "libssh"}

// isCryptoFamily says whether a file name is a cryptography library or one
// of its companions (package linking does not count these as users).
func isCryptoFamily(name string) bool {
	if libfiles.MatchesName(name) {
		return true
	}
	for _, prefix := range companionLibraries {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// ownLibraries says whether a file is in a place with its own set of
// libraries, which the machine's loader does not see: containers, snaps
// and Flatpak applications. A program there that needs libcrypto.so.3
// gets its own copy, so linking it to this machine's would be wrong;
// such files are not read for links.
func ownLibraries(path string) bool {
	slashed := filepath.ToSlash(path)
	return containerpaths.Top(path) != "" || strings.HasPrefix(slashed, "/snap/") ||
		strings.Contains(slashed, "/flatpak/")
}

// mayEmbed says whether a file may have OpenSSL built in.
func mayEmbed(path string) bool {
	_, ok := libfiles.MayEmbed(path)
	return ok
}

// diskLibrary turns a library found by the disk search into the report's
// form.
func diskLibrary(f libfiles.Found) softwarereport.Library {
	return softwarereport.Library{
		Name: f.Name, UpstreamVersion: f.Version, Path: f.Path, Description: f.Description, NoTLS: f.NoTLS,
		FoundBy: "disk search", LibraryEvidence: EvidenceOf(f), ConfigFolder: f.OpenSSLDir,
	}
}

// orEmpty turns nil into an empty list, so the JSON shows [] rather than
// null.
func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// clavesightModule is the Go module clavesight is built from.
const clavesightModule = "github.com/clavesight/clavesight"

// isClavesight says whether a file is a copy of clavesight, of any version
// and for any machine, by the module Go records in every program it builds.
func isClavesight(full string) bool {
	program, isGo := goprog.Read(full)
	return isGo && program.MainModule == clavesightModule
}

// realPath follows symbolic links; a path that cannot be followed is kept.
func realPath(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	return path
}
