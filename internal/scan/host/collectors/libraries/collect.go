// Package libraries finds the cryptography libraries: in the system's library folders
// (this file), and by the disk search (search.go), which also works out what needs each
// and whether its TLS is used (tlsuse.go). owners.go asks which package each is from.
// What a library can do is worked out from the report, by package subject/libraries.
package libraries

// The libraries in the usual places: the system's library folders (package
// libfiles), and the openssl.cnf that each OpenSSL among them reads.

import (
	"cmp"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/rootfinds"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/subject"
)

// Collector finds the libraries. It holds nothing.
type Collector struct{}

var (
	_ subject.Collecting = Collector{}
	_ subject.Searcher   = Collector{}
	_ subject.Filed      = Collector{}
	_ subject.Folders    = Collector{}
	_ subject.Owning     = Collector{}
)

// ReadsFolders says whether this system's library folders are searched yet:
// Linux, FreeBSD and Windows. macOS comes in a later phase.
func ReadsFolders() bool {
	return runtime.GOOS == "linux" || runtime.GOOS == "freebsd" || runtime.GOOS == "windows"
}

// Collect finds the libraries in the system's library folders, then reads the
// openssl.cnf of each OpenSSL among them. The machine's FIPS mode must be in
// the report already.
func (Collector) Collect(report *hostreport.Report, root string, work *subject.Workspace) {
	if !ReadsFolders() {
		report.Notes = append(report.Notes, // only macOS, of the systems Clavesight is built for
			"The system's library folders are only searched on Linux, FreeBSD and Windows so far, not on macOS (the disk search covers every system).")
		return
	}
	found, problems := libfiles.Find(root)
	report.Problems = append(report.Problems, problems...)
	for _, f := range found {
		report.Libraries = append(report.Libraries, softwarereport.Library{
			Name:            f.Name,
			UpstreamVersion: f.Version,
			Path:            f.Path,
			Description:     f.Description,
			NoTLS:           f.NoTLS,
			FoundBy:         "library folder",
			LibraryEvidence: EvidenceOf(f),
			ConfigFolder:    f.OpenSSLDir,
			ProviderFolder:  f.ModulesDir,
			FollowsFIPSMode: f.FollowsFIPSMode,
		})
	}
	openSSL := groupByFolder(found)
	rootfinds.KeepOpenSSL(work, rootfinds.OpenSSL{Folders: openSSL.folders, Users: openSSL.users})
	readOpenSSLConfigs(report, root, openSSL)
}

// openSSLFolders are the OPENSSLDIR folders of the OpenSSL and LibreSSL in
// the library folders: where each keeps its openssl.cnf and trusted
// certificates.
type openSSLFolders struct {
	folders []string            // in the order found
	users   map[string][]string // the libraries that use each

	configs     []string            // the settings files, in the order found
	configUsers map[string][]string // the libraries that read each

	// followsFIPS marks the settings files read by an OpenSSL that loads the FIPS
	// provider itself in FIPS mode.
	followsFIPS map[string]bool
}

// groupByFolder groups the libraries that have such a folder by it. Several
// versions often share one.
func groupByFolder(found []libfiles.Found) openSSLFolders {
	o := openSSLFolders{folders: []string{}, users: map[string][]string{}, configUsers: map[string][]string{}, followsFIPS: map[string]bool{}}
	for _, library := range found {
		dir := library.OpenSSLDir
		if dir == "" { // not OpenSSL or LibreSSL
			continue
		}
		if o.users[dir] == nil {
			o.folders = append(o.folders, dir)
		}
		o.users[dir] = append(o.users[dir], library.Path)
		config := filepath.Join(dir, cmp.Or(library.OpenSSLConfig, "openssl.cnf"))
		if o.configUsers[config] == nil {
			o.configs = append(o.configs, config)
		}
		o.configUsers[config] = append(o.configUsers[config], library.Path)
		if library.FollowsFIPSMode {
			o.followsFIPS[config] = true
		}
	}
	return o
}

// readOpenSSLConfigs reads the settings file of each OpenSSL.
func readOpenSSLConfigs(report *hostreport.Report, root string, openSSL openSSLFolders) {
	users, followsFIPS := openSSL.configUsers, openSSL.followsFIPS
	for _, file := range openSSL.configs {
		config, err := sysconfig.ReadNamedOpenSSLConfig(root, file, sysconfig.IncludesFrom{})
		if err != nil {
			report.Problems = append(report.Problems, "could not read `"+filepath.Base(file)+"`: "+err.Error())
			continue
		}
		if config == nil {
			continue
		}
		automatic := []string{}
		if followsFIPS[file] && report.FIPSMode.IsYes() {
			automatic = []string{"base", "fips"} // seen with "openssl list -providers" on AlmaLinux 10
		}
		// An OpenSSL 3 without Red Hat's patch (one built by hand, or
		// brought by other software) ignores FIPS mode unless its own
		// openssl.cnf switches the fips provider on.
		if !followsFIPS[file] && report.FIPSMode.IsYes() && !slices.Contains(config.Providers, "fips") {
			for _, library := range report.Libraries {
				if slices.Contains(users[file], library.Path) && library.ProviderFolder != "" {
					report.Notes = append(report.Notes, "OpenSSL at "+library.Path+" does not follow the system's FIPS mode, and its "+
						config.Path+" does not switch on a fips provider, so programs using it are not limited to FIPS-approved algorithms.")
				}
			}
		}
		report.OpenSSLConfigs = append(report.OpenSSLConfigs, opensslreport.Config{
			Path: config.Path, Libraries: users[file], UsesCryptoPolicy: config.UsesCryptoPolicy,
			Includes: config.Includes, Providers: config.Providers, AutomaticProviders: automatic,
			Settings: sysconfig.SettingTexts(config.Settings), DefaultSettings: sysconfig.SettingTexts(config.Defaults),
			IncludedSettings: config.IncludedSettings(),
		})
		report.Problems = append(report.Problems, config.Unread...)
	}
}

// Files are the libraries' paths, which the search tells containers and
// running programs about.
func (Collector) Files(report *hostreport.Report) []string {
	paths := []string{}
	for _, l := range report.Libraries {
		if l.Path != "" {
			paths = append(paths, l.Path)
		}
	}
	return paths
}

// Folders are the Erlangs whose TLS was found: anything in one that a running
// program uses means that Erlang is running (see erlangStacks in
// package subject/libraries).
func (Collector) Folders(report *hostreport.Report) []string {
	folders := []string{}
	for _, l := range report.Libraries {
		if l.Name == catalogue.ErlangTLS {
			folders = append(folders, softwarereport.ErlangFolder(l.Path))
		}
	}
	return folders
}

// EvidenceOf is what was seen in a library's file, in the report's form.
func EvidenceOf(f libfiles.Found) softwarereport.LibraryEvidence {
	return softwarereport.LibraryEvidence{LookedFor: orEmpty(f.LookedFor), FoundInFile: orEmpty(f.FoundInFile), BuiltWith: orEmpty(f.BuiltWith)}
}
