package java

// The Java installations: found in the usual places (JAVA_HOME, the Java folders, the
// registry) and by the disk search (a folder whose bin holds "java"). Reading one is in
// find.go, and how running programs were started in started.go.

import (
	"io/fs"
	"path/filepath"

	"github.com/clavesight/clavesight/internal/data/containerpaths"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/subject"
)

// Installations finds the Java installations. It holds nothing.
type Installations struct{}

var (
	_ subject.Collecting = Installations{}
	_ subject.Searcher   = Installations{}
	_ subject.Folders    = Installations{}
	_ subject.Owning     = Installations{}
	_ subject.Started    = Installations{}
)

// Folders are the installations' folders: any file in one that a running
// program uses is the installation's use, and a container's folder can be
// the whole installation.
func (Installations) Folders(report *hostreport.Report) []string {
	folders := []string{}
	for _, j := range report.Java {
		folders = append(folders, j.Path)
	}
	return folders
}

// Collect finds the installations in the usual places and reads their
// settings. The machine's FIPS mode is known by now.
func (Installations) Collect(report *hostreport.Report, root string, _ *subject.Workspace) {
	found, problems := Find(root, report.FIPSMode.IsYes())
	report.Problems = append(report.Problems, problems...)
	for _, f := range found {
		if f.Version == "" {
			report.Problems = append(report.Problems, "could not read the version of the Java at "+f.Path)
		}
		report.Java = append(report.Java, ToReport(f))
	}
}

// ToReport turns an installation into the report's form.
func ToReport(f Installation) javareport.Installation {
	return javareport.Installation{
		Path: f.Path, Version: f.Version, Vendor: f.Vendor, ImageType: f.ImageType,
		FoundBy: f.FoundBy, VersionFrom: f.VersionFrom,
		HybridGroupInFiles: f.HybridGroup, HybridGroupByDefault: f.HybridByDefault, NSSFIPSOnly: f.NSSFIPSOnly,
		FollowsCryptoPolicy: f.FollowsCryptoPolicy, CryptoPolicyHow: f.CryptoPolicyHow,
		SettingsFiles: f.SettingsFiles, Providers: f.Providers, ProvidersNote: f.ProvidersNote,
		TLSDisabledAlgorithms: f.TLSDisabledAlgorithms, CertPathDisabledAlgorithms: f.CertPathDisabledAlgorithms,
		Running: []javareport.Run{},
	}
}

// Search reads each Java installation the disk search passes (a folder whose
// "bin" holds a "java"), unless it is listed already.
func (Installations) Search(report *hostreport.Report, root string, _ subject.Found) subject.Search {
	s := &search{report: report, root: root, fipsOn: report.FIPSMode.IsYes(),
		seen: map[string]bool{}, names: containers.Read(root)}
	for _, j := range report.Java {
		s.seen[j.Path] = true
	}
	return s
}

// search is the installations' part of one disk search.
type search struct {
	report *hostreport.Report
	root   string
	fipsOn bool
	seen   map[string]bool // installations listed already, by path
	names  *containers.Names
}

// ByName reads the installation whose "bin" folder holds this "java". It
// never stops the other checks.
func (s *search) ByName(path, _ string, entry fs.DirEntry) subject.Outcome {
	folder := filepath.Dir(path)
	if name := entry.Name(); (name == "java" || name == "java.exe") && filepath.Base(folder) == "bin" {
		s.readHome(folder)
	}
	return subject.Continue
}

// Inspect has nothing to do.
func (*search) Inspect(string, string, fs.DirEntry) {}

// Finish has nothing to do.
func (*search) Finish() {}

// readHome reads the Java installation whose "bin" folder holds a "java".
func (s *search) readHome(binFolder string) {
	home := filepath.Dir(binFolder)
	locate := s.inContainer(home)
	installation, found, problem := ReadHome(s.root, home, s.fipsOn, locate)
	if locate != nil {
		// Show where each settings file really is, so the
		// container's /etc is not mistaken for this machine's.
		for i, file := range installation.SettingsFiles {
			if relative, err := filepath.Rel(s.root, locate(file)); err == nil {
				installation.SettingsFiles[i] = filepath.Join("/", relative)
			}
		}
	}
	if problem != "" {
		s.report.Problems = append(s.report.Problems, problem)
	}
	if found && !s.seen[installation.Path] {
		s.seen[installation.Path] = true
		s.report.Java = append(s.report.Java, ToReport(installation))
	}
}

// inContainer gives how to read files for something at path inside a
// container, or nil if it is not in one.
func (s *search) inContainer(path string) func(string) string {
	if view := s.names.View(s.root, path); view != nil {
		return view.Locate
	}
	return nil
}

// FindOwners asks the package manager which package each installation came
// from (by its version file, or else its first settings file), and gives the
// names of the packages that own one. One no package owns is marked, for the
// report's PATH column.
func (Installations) FindOwners(report *hostreport.Report, lookup subject.OwnerLookup) []string {
	names := []string{}
	for i := range report.Java {
		j := &report.Java[i]
		file := j.VersionFrom
		if file == "" && len(j.SettingsFiles) > 0 {
			file = j.SettingsFiles[0]
		}
		if file == "" || containerpaths.Top(file) != "" {
			continue
		}
		owner, found, err := lookup.Owner(file)
		if err != nil {
			report.Problems = append(report.Problems, err.Error())
			continue
		}
		if !found {
			j.NotFromPackage = true // shown in the report's PATH column
			continue
		}
		j.Package = owner.Package
		names = append(names, owner.Name)
	}
	return names
}
