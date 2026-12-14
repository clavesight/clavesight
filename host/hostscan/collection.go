package hostscan

import (
	"github.com/clavesight/clavesight/host/running"
	"github.com/clavesight/clavesight/report/hostreport"
)

// collection holds what one part of the host scan finds for a later part
// to read. It lives only while Scan runs and is never part of the report:
// the report says what the machine has, this says what is still to be
// read.
//
// Most of it is filled by the disk search (disksearch.go), which walks the
// whole disk once and notes the files that other parts read later, once
// what they need is known: the trust store lists are read after every Java
// installation is found, and the certificate and key files after the
// trust stores and the machine's own certificates are known.
//
// Scan makes one and passes it to the functions that fill or read it, so
// each function's arguments say whether it needs it.
type collection struct {
	// caBundles are the CA bundle files the disk search found, read with
	// the trust stores (truststore.go).
	caBundles []string
	// nodeLists are the Node.js programs the disk search found, which carry
	// a list of root certificates of their own.
	nodeLists []string
	// goRootLists are the Go programs the disk search found that carry
	// Go's fallback list of root certificates.
	goRootLists []string
	// chromiumLists are the programs the disk search found with Chromium's
	// own list of root certificates in them.
	chromiumLists []string
	// rubyCerts are the certificate files of RubyGems' ssl_certs folders.
	rubyCerts []string

	// inventoryFiles are the certificate and private key files the disk
	// search found, read by diskcerts.go once the trust stores and the
	// machine's certificates are known. inventoryLeftOut counts those left
	// out, by why (the left... reasons in diskcerts.go).
	inventoryFiles   []string
	inventoryLeftOut map[string]int

	// containerRuns are the programs running in each container whose
	// certificates were read (certificates.go), by the container's name,
	// so a certificate there can say whether its service runs.
	containerRuns map[string]*running.Result

	// serviceSigns are, for each of the report's certificates in order,
	// how to tell whether each of its services runs (certificates.go).
	serviceSigns [][]serviceSigns

	// authorizedKeys keeps every key read from each SSH server's
	// authorized keys files (authorizedkeys.go), for sortAuthorizedKeys
	// (sortAuthorizedKeys) to sort once the policy is known. The report keeps only
	// the sorted lists: a report read back from a file has no keys.
	authorizedKeys map[*hostreport.AuthorizedKeys][]authorizedKey
}

// newCollection makes an empty collection, its maps ready to fill.
func newCollection() *collection {
	return &collection{
		inventoryLeftOut: map[string]int{},
		containerRuns:    map[string]*running.Result{},
		authorizedKeys:   map[*hostreport.AuthorizedKeys][]authorizedKey{},
	}
}
