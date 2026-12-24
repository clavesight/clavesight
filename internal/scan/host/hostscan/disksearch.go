package hostscan

// This file runs the disk search: it walks the machine's local
// disks (package disksearch) and hands each file to the reader that knows
// it, by name:
//
//   - library file names, OpenSSL built into Node.js or Python's
//     cryptography package, and what is built into any program (package
//     collectors/libraries, with the rest of the finders that take part in the
//     search: subject.Searcher);
//   - "java" or "java.exe" in a "bin" folder: a Java installation
//     (package java), such as one bundled inside an application;
//   - .jar, .war and .ear files: the libraries inside (package java);
//   - programs (executable files of a megabyte or more): Go programs
//     (package goprog);
//   - files named like a CA bundle (cacert.pem, ca-bundle.crt...): the
//     lists of trusted CAs that programs carry, such as Python's certifi
//     (package truststore);
//   - certificate and private key files (.pem, .crt, .p12, .key, id_rsa...):
//     the inventory of certificates and keys on disk (diskcerts.go).
//
// What was already found in the usual places is not repeated.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/collectors"
	"github.com/clavesight/clavesight/internal/scan/host/disksearch"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/util/crash"
)

// collectDisk runs the disk search and adds what it finds to the report.
// wholeDisk says that no folders were asked for, so that starts are all of
// the machine's. progress is told of each file as the search reaches it.
func collectDisk(report *hostreport.Report, found *subject.Workspace, root string, starts, exclude []string, includeCaches, wholeDisk bool, progress Progress) {
	for _, path := range exclude {
		if _, err := os.Stat(inRoot(root, path)); errors.Is(err, fs.ErrNotExist) {
			report.Notes = append(report.Notes, "--skip-path: "+path+" does not exist on this machine.")
		}
	}

	d := newDiskVisitor(report, found, root)

	summary := disksearch.Walk(root, starts, exclude, includeCaches, func(path string, entry fs.DirEntry) {
		progress.File() // before reading it, so a large file is counted while it is read
		d.visit(path, entry)
	})

	report.DiskSearch = &hostreport.DiskSearch{
		Started: summary.Started, Skipped: summary.Skipped,
		Folders: summary.Folders, Files: summary.Files, Seconds: summary.Seconds,
		FoldersNotRead: summary.NotRead, NotReadExamples: summary.Examples, ArchivesNotRead: d.archivesNotRead,
		WholeDisk: wholeDisk, // the finders' closing work, below, asks
	}
	for _, search := range d.searches { // the finders' own work after the walk (which programs use each library)
		guard(report, "the end of the disk search", search.Finish)
	}
	if d.faults > faultsListed {
		report.Problems = append(report.Problems,
			fmt.Sprintf("%d more files could not be read because of internal errors.", d.faults-faultsListed))
	}
	if summary.NotRead > 0 {
		report.Notes = append(report.Notes,
			"The disk search could not read some folders (see WHAT WAS SEARCHED); run as administrator (root) for a complete search.")
	}
}

// diskVisitor is what the disk search remembers as it goes from file to
// file. What it finds goes straight into the report.
type diskVisitor struct {
	report *hostreport.Report
	found  *subject.Workspace // files noted for later parts of the scan
	root   string

	// searches are the finders' parts of this search (subject.Searcher).
	searches []subject.Search

	// recognisers are what the files are offered to, in the finders' order. They
	// are looked up once, as they are asked about every file.
	recognisers []subject.Recogniser

	archivesNotRead int
	faults          int         // files that stopped a reader (see visit)
	self            fs.FileInfo // clavesight's own program, which it does not report
}

// newDiskVisitor gets ready to search, knowing what was already found in the
// usual places.
func newDiskVisitor(report *hostreport.Report, found *subject.Workspace, root string) *diskVisitor {
	d := &diskVisitor{
		report: report,
		found:  found,
		root:   root,
	}
	for _, finder := range subjects.Finders {
		reader := collectors.Asked(finder)
		if searcher, ok := reader.(subject.Searcher); ok {
			d.searches = append(d.searches, searcher.Search(report, root, d))
		}
		if recogniser, ok := reader.(subject.Recogniser); ok {
			d.recognisers = append(d.recognisers, recogniser)
		}
	}
	for _, host := range subjects.Hosts { // the collectors' parts (the trust stores' CA bundles)
		collector := collectors.Asked(host)
		if searcher, ok := collector.(subject.Searcher); ok {
			d.searches = append(d.searches, searcher.Search(report, root, d))
		}
	}
	if program, err := os.Executable(); err == nil {
		d.self, _ = os.Stat(program)
	}
	return d
}

// visit looks at one file the disk search found. A fault in reading it is
// that file's alone (see guard), and it is listed as not read.
func (d *diskVisitor) visit(path string, entry fs.DirEntry) {
	err := crash.Catch(func() { d.inspect(path, entry) })
	if err == nil {
		return
	}
	d.faults++
	if d.faults <= faultsListed {
		d.report.Problems = append(d.report.Problems, "could not read "+path+": "+err.Error())
	}
}

// inspect reads one file. First, what kind of file its name says it is
// (visitByName); then the checks that apply whatever that was (the rest of the
// functions below).
func (d *diskVisitor) inspect(path string, entry fs.DirEntry) {
	full := inRoot(d.root, path)
	if d.self != nil && entry.Type().IsRegular() {
		if info, err := entry.Info(); err == nil && os.SameFile(info, d.self) {
			return
		}
	}
	name := entry.Name()

	// A link inside a container may be absolute, and would then lead to
	// this machine's files. Its target in the container is searched
	// anyway, so the link is passed over.
	if entry.Type()&fs.ModeSymlink != 0 && containerpaths.Top(path) != "" {
		return
	}

	if !d.visitByName(path, full, name, entry) {
		return
	}
	for _, search := range d.searches {
		search.Inspect(path, full, entry)
	}
}

// visitByName reads a file that its name or place picks out. It says whether
// to go on with the other checks: not for a library already listed, a file
// that could not be read, or a .NET program.
func (d *diskVisitor) visitByName(path, full, name string, entry fs.DirEntry) bool {
	for _, search := range d.searches {
		switch search.ByName(path, full, entry) {
		case subject.Stop:
			return false
		case subject.Handled:
			return true
		}
	}
	return d.offerToFinders(path, full, entry)
}

// Unreadable counts a file a finder could not read (subject.Found).
func (d *diskVisitor) Unreadable() { d.archivesNotRead++ }

// Note records a file for a later stage of the scan (subject.Found).
func (d *diskVisitor) Note(topic subject.Topic, path string) { d.found.Note(topic, path) }

// offerToFinders offers a file no name picked out to the kinds of thing
// the disk search finds (subject.Recogniser). It says whether to go on
// with the other checks.
func (d *diskVisitor) offerToFinders(path, full string, entry fs.DirEntry) bool {
	for _, recogniser := range d.recognisers {
		if recogniser.Wants(path, entry) && recogniser.Recognise(d.report, path, full, d) {
			return false
		}
	}
	return true
}

// inRoot gives where a system path is found (see package java).
func inRoot(root, path string) string {
	if root == "" || root == "/" {
		return path
	}
	return filepath.Join(root, path)
}
