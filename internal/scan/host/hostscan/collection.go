package hostscan

import (
	"github.com/clavesight/clavesight/internal/scan/host/running"
	"github.com/clavesight/clavesight/internal/subject"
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
	// notes are the files the finders noted for later stages, by topic (the
	// Go programs that carry Go's fallback list of root certificates, for
	// the trust stores).
	notes map[string][]string
	// kept are the values parts of the scan leave for each other
	// (subject.Workspace).
	kept map[string]any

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
}

// newCollection makes an empty collection, its maps ready to fill.
func newCollection() *collection {
	return &collection{
		inventoryLeftOut: map[string]int{},
		containerRuns:    map[string]*running.Result{},
		notes:            map[string][]string{},
		kept:             map[string]any{},
	}
}

// The collection is the scan's workspace (subject.Workspace).
var _ subject.Workspace = (*collection)(nil)

// Notes gives the files noted under a topic.
func (c *collection) Notes(topic string) []string { return c.notes[topic] }

// Keep leaves a value for a later part of the scan.
func (c *collection) Keep(key string, value any) { c.kept[key] = value }

// Kept gives back what Keep was given, or nil.
func (c *collection) Kept(key string) any { return c.kept[key] }
