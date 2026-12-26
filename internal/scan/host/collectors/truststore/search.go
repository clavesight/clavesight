package truststore

// The trust stores' part of the disk search: noting the lists of CAs that
// programs carry, for Collect to read.

import (
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// The topics the disk search notes files under for the trust stores (see
// subject.Found): CA bundles that programs carry, and the certificate files
// of RubyGems' ssl_certs folders. The programs with a list of their own are
// noted by the finders that know them (libraries, Go programs).
const (
	BundleTopic   subject.Topic = "ca-bundle"
	RubyGemsTopic subject.Topic = "rubygems-certificate"
)

// Search notes the CA bundles and RubyGems certificates the disk search
// passes, for Collect to read.
func (Collector) Search(_ *hostreport.Report, _ string, found subject.Found) subject.Search {
	return &search{found: found}
}

// search is the trust stores' part of one disk search.
type search struct{ found subject.Found }

// ByName never picks a file out: the files noted are also read by others.
func (*search) ByName(string, string, fs.DirEntry) subject.Outcome { return subject.Continue }

// Inspect notes CA bundles that programs carry, and RubyGems' own
// certificates for rubygems.org, one file each. RubyGems' in containers are not
// noted, nor are the system's own stores there, which MarkStarted reads.
func (s *search) Inspect(path, _ string, entry fs.DirEntry) {
	if !entry.Type().IsRegular() {
		return
	}
	if top := containerpaths.Top(path); top != "" {
		if MayBeBundle(path) && !isSystems(strings.TrimPrefix(filepath.ToSlash(path), top)) {
			s.found.Note(BundleTopic, path)
		}
		return
	}
	if MayBeBundle(path) {
		s.found.Note(BundleTopic, path)
	}
	if IsRubyGemsCertificate(path) {
		s.found.Note(RubyGemsTopic, path)
	}
}

// systemFolders are where distributions keep their own list, its sources and its copies.
var systemFolders = []string{"/etc/ssl/", "/etc/pki/", "/usr/share/pki/", "/usr/lib/ssl/", "/usr/share/ca-certificates/",
	"/usr/local/share/certs/", "/var/lib/ca-certificates/"}

// isSystems says whether a file in a container belongs to its system's own store.
func isSystems(inside string) bool {
	return slices.ContainsFunc(systemFolders, func(folder string) bool { return strings.HasPrefix(inside, folder) })
}

// Finish has nothing to do.
func (*search) Finish() {}
