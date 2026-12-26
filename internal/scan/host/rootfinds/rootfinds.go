// Package rootfinds is how the parts of a scan that look for libraries and
// programs tell the trust stores' reader (package collectors/truststore) where
// it will find lists of root certificates.
//
// It holds only the names and the place that both sides use, so neither has to
// know the other.
package rootfinds

import "github.com/clavesight/clavesight/internal/subject"

// The topics that the disk search notes programs under (subject.Found), each a
// kind of program that carries a list of root certificates of its own.
const (
	NodeLists     subject.Topic = "node-list"     // Node.js programs, those in containers too
	ChromiumLists subject.Topic = "chromium-list" // programs with Chromium's list in them
	GoLists       subject.Topic = "go-root-list"  // Go programs with Go's fallback list
)

// OpenSSL are the OPENSSLDIR folders of the OpenSSL and LibreSSL in the
// library folders: where each keeps its trusted certificates.
type OpenSSL struct {
	Folders []string            // in the order found
	Users   map[string][]string // the libraries that use each
}

// openSSLSlot is where the folders are kept in the scan's workspace.
var openSSLSlot = subject.NewSlot[OpenSSL]("openssl-folders")

// KeepOpenSSL leaves the folders in the workspace.
func KeepOpenSSL(work *subject.Workspace, found OpenSSL) { openSSLSlot.Keep(work, found) }

// OpenSSLIn gives the folders kept in the workspace. There are none if no
// library folder was searched.
func OpenSSLIn(work *subject.Workspace) OpenSSL {
	found, _ := openSSLSlot.Kept(work)
	return found
}
