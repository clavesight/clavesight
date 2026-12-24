package certfiles

// The inventory's part of the disk search: noting the files to read.

import (
	"io/fs"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/certificates"
	"github.com/clavesight/clavesight/internal/scan/host/collectors/truststore"
	"github.com/clavesight/clavesight/internal/scan/host/keyfiles"
	"github.com/clavesight/clavesight/internal/subject"
)

// Search notes the files whose names suit the inventory, to be read once the
// trust stores and the machine's certificates are known, or counts them as
// left out by where they are.
func (Collector) Search(_ *hostreport.Report, _ string, found subject.Found) subject.Search {
	return &search{found: found}
}

// search is the inventory's part of one disk search.
type search struct{ found subject.Found }

// ByName never picks a file out: the files noted are also read by others.
func (*search) ByName(string, string, fs.DirEntry) subject.Outcome { return subject.Continue }

// Inspect looks at a regular file whose name suits the inventory.
func (s *search) Inspect(path, _ string, entry fs.DirEntry) {
	if !entry.Type().IsRegular() || !(certificates.MayBeCertificateFile(path) || keyfiles.MayBeKey(path)) {
		return
	}
	reason := ""
	switch {
	case truststore.MayBeBundle(path) || truststore.IsRubyGemsCertificate(path):
		reason = leftTrustLists
	case containerpaths.Top(path) != "":
		reason = leftContainers
	default:
		reason = leftOutByFolder(path)
	}
	if reason != "" {
		s.found.Note(leftOutTopic+subject.Topic(reason), path)
		return
	}
	s.found.Note(FileTopic, path)
}

// Finish has nothing to do.
func (*search) Finish() {}
