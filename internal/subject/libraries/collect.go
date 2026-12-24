package libraries

// The libraries in the usual places: the system's library folders (package
// libfiles), and the openssl.cnf that each OpenSSL among them reads.

import (
	"runtime"
	"slices"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/opensslreport"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/subject"
)

var _ subject.Collecting = Finder{}

// ReadsFolders says whether this system's library folders are searched yet:
// Linux, FreeBSD and Windows. macOS comes in a later phase.
func ReadsFolders() bool {
	return runtime.GOOS == "linux" || runtime.GOOS == "freebsd" || runtime.GOOS == "windows"
}

// Collect finds the libraries in the system's library folders, then reads the
// openssl.cnf of each OpenSSL among them. The machine's FIPS mode must be in
// the report already.
func (Finder) Collect(report *hostreport.Report, root string, work *subject.Workspace) {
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
	openSSLSlot.Keep(work, openSSL)
	readOpenSSLConfigs(report, root, openSSL)
}

// openSSLSlot is where Collect leaves the OpenSSL folders in the scan's
// workspace.
var openSSLSlot = subject.NewSlot[openSSLFolders]("openssl-folders")

// openSSLFolders are the OPENSSLDIR folders of the OpenSSL and LibreSSL in
// the library folders: where each keeps its openssl.cnf and trusted
// certificates.
type openSSLFolders struct {
	folders []string            // in the order found
	users   map[string][]string // the libraries that use each

	// followsFIPS marks the folders used by an OpenSSL that loads the FIPS
	// provider itself in FIPS mode.
	followsFIPS map[string]bool
}

// groupByFolder groups the libraries that have such a folder by it. Several
// versions often share one.
func groupByFolder(found []libfiles.Found) openSSLFolders {
	o := openSSLFolders{folders: []string{}, users: map[string][]string{}, followsFIPS: map[string]bool{}}
	for _, library := range found {
		dir := library.OpenSSLDir
		if dir == "" { // not OpenSSL or LibreSSL
			continue
		}
		if o.users[dir] == nil {
			o.folders = append(o.folders, dir)
		}
		o.users[dir] = append(o.users[dir], library.Path)
		if library.FollowsFIPSMode {
			o.followsFIPS[dir] = true
		}
	}
	return o
}

// OpenSSLFolders gives what Collect found: the OPENSSLDIR folders, and the
// libraries that use each. Both are empty if no library folder was searched.
func OpenSSLFolders(work *subject.Workspace) (folders []string, users map[string][]string) {
	kept, _ := openSSLSlot.Kept(work)
	return kept.folders, kept.users
}

// readOpenSSLConfigs reads the openssl.cnf in each OpenSSL folder.
func readOpenSSLConfigs(report *hostreport.Report, root string, openSSL openSSLFolders) {
	folders, users, followsFIPS := openSSL.folders, openSSL.users, openSSL.followsFIPS
	for _, folder := range folders {
		config, err := sysconfig.ReadOpenSSLConfig(root, folder)
		if err != nil {
			report.Problems = append(report.Problems, "could not read `openssl.cnf`: "+err.Error())
			continue
		}
		if config == nil {
			continue
		}
		automatic := []string{}
		if followsFIPS[folder] && report.FIPSMode.IsYes() {
			automatic = []string{"base", "fips"} // seen with "openssl list -providers" on AlmaLinux 10
		}
		// An OpenSSL 3 without Red Hat's patch (one built by hand, or
		// brought by other software) ignores FIPS mode unless its own
		// openssl.cnf switches the fips provider on.
		if !followsFIPS[folder] && report.FIPSMode.IsYes() && !slices.Contains(config.Providers, "fips") {
			for _, library := range report.Libraries {
				if slices.Contains(users[folder], library.Path) && library.ProviderFolder != "" {
					report.Notes = append(report.Notes, "OpenSSL at "+library.Path+" does not follow the system's FIPS mode, and its "+
						config.Path+" does not switch on a fips provider, so programs using it are not limited to FIPS-approved algorithms.")
				}
			}
		}
		report.OpenSSLConfigs = append(report.OpenSSLConfigs, opensslreport.Config{
			Path: config.Path, Libraries: users[folder], UsesCryptoPolicy: config.UsesCryptoPolicy,
			Includes: config.Includes, Providers: config.Providers, AutomaticProviders: automatic,
			Settings: sysconfig.SettingTexts(config.Settings), DefaultSettings: sysconfig.SettingTexts(config.Defaults),
			IncludedSettings: config.IncludedSettings(),
		})
		report.Problems = append(report.Problems, config.Unread...)
	}
}
