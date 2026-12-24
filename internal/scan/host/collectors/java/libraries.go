package java

// The libraries inside Java archives. The disk search offers every .jar, .war and .ear
// file, and each cryptography library found inside goes in the report. Looking inside is
// in archive.go.

import (
	"errors"
	"io/fs"
	"slices"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/subject"
)

// Libraries finds the libraries inside Java archives. It holds nothing.
type Libraries struct{}

var (
	_ subject.Recogniser = Libraries{}
	_ subject.Filed      = Libraries{}
	_ subject.Owned      = Libraries{}
)

// Wants says whether a file is a Java archive, by its name.
func (Libraries) Wants(path string, entry fs.DirEntry) bool { return IsArchive(entry.Name()) }

// Recognise lists the libraries inside an archive. An archive that cannot
// be read (damaged, or not really an archive) is counted and taken, so the
// search does not look at it further; one that can be read is not taken,
// as the file may still be something else too. One read only in part (too
// much packed inside it) is counted too, and what was found in it is kept.
func (Libraries) Recognise(report *hostreport.Report, path, full string, found subject.Found) bool {
	libraries, err := ScanArchive(path, full)
	switch {
	case errors.Is(err, ErrReadInPart):
		found.Unreadable()
	case err != nil:
		found.Unreadable()
		return true
	}
	for _, l := range libraries {
		report.JavaLibraries = append(report.JavaLibraries, libraryFrom(l))
	}
	return false
}

// libraryFrom turns a library found in an archive into the report's form.
func libraryFrom(l ArchiveLibrary) javareport.Library {
	library := javareport.Library{
		Name: l.Name, Artifact: l.Artifact, Version: l.Version, Group: l.Group, MavenArtifact: l.MavenArtifact,
		Archive: l.Archive, Inside: l.Inside, IdentifiedBy: l.IdentifiedBy, FoundInFile: l.FoundInFile,
	}
	if library.FoundInFile == nil {
		library.FoundInFile = []string{} // so the JSON shows [] rather than null
	}
	if l.Group != "" && l.MavenArtifact != "" && l.Version != "" {
		library.PURL = "pkg:maven/" + l.Group + "/" + l.MavenArtifact + "@" + l.Version
	}
	return library
}

// Files are the archives and the places of the libraries inside them.
func (Libraries) Files(report *hostreport.Report) []string {
	paths := []string{}
	for _, l := range report.JavaLibraries {
		paths = append(paths, l.Archive, javareport.LibraryPath(l))
	}
	return paths
}

// Paths are the archives, each once: the package manager is asked who owns
// the archive, which is the same for every library inside it.
func (Libraries) Paths(report *hostreport.Report) []string {
	paths := []string{}
	for _, l := range report.JavaLibraries {
		if !slices.Contains(paths, l.Archive) {
			paths = append(paths, l.Archive)
		}
	}
	return paths
}

// SetPackage records the package that owns an archive, on every library
// inside it.
func (Libraries) SetPackage(report *hostreport.Report, path string, p *softwarereport.Package) {
	for i := range report.JavaLibraries {
		if report.JavaLibraries[i].Archive == path {
			report.JavaLibraries[i].Package = p
		}
	}
}
