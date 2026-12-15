package libraries

// The libraries in the usual places: the system's library folders (package
// libfiles), and the openssl.cnf that each OpenSSL among them reads.

import (
	"fmt"
	"runtime"
	"slices"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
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
func (Finder) Collect(report *hostreport.Report, root string) {
	if !ReadsFolders() {
		report.Notes = append(report.Notes, fmt.Sprintf(
			"The system's library folders are only searched on Linux, FreeBSD and Windows so far, not on %s (the disk search covers every system).", runtime.GOOS))
		return
	}
	found, problems := libfiles.Find(root)
	report.Problems = append(report.Problems, problems...)
	for _, f := range found {
		report.Libraries = append(report.Libraries, hostreport.Library{
			Name:            f.Name,
			UpstreamVersion: f.Version,
			Path:            f.Path,
			Description:     f.Description,
			FoundBy:         "library folder",
			Capabilities:    f.Capabilities,
			Primitives:      f.Primitives,
			ProviderFolder:  f.ModulesDir,
			FollowsFIPSMode: f.FollowsFIPSMode,
			OpenSSLDir:      f.OpenSSLDir,
		})
	}
	readOpenSSLConfigs(report, root)
}

// OpenSSLFolders lists the OPENSSLDIR folders of the OpenSSL and LibreSSL
// found in the library folders, and the libraries that use each, in the order
// found.
func OpenSSLFolders(report *hostreport.Report) (folders []string, users map[string][]string) {
	folders, users = []string{}, map[string][]string{}
	for _, library := range report.Libraries {
		if library.OpenSSLDir == "" { // OpenSSL and LibreSSL
			continue
		}
		if users[library.OpenSSLDir] == nil {
			folders = append(folders, library.OpenSSLDir)
		}
		users[library.OpenSSLDir] = append(users[library.OpenSSLDir], library.Path)
	}
	return folders, users
}

// readOpenSSLConfigs reads the openssl.cnf in each OpenSSL folder. Each
// OpenSSL names the folder of its openssl.cnf; several versions often share
// one.
func readOpenSSLConfigs(report *hostreport.Report, root string) {
	folders, users := OpenSSLFolders(report)
	// followsFIPS notes the folders used by an OpenSSL that loads the FIPS
	// provider itself in FIPS mode.
	followsFIPS := map[string]bool{}
	for _, library := range report.Libraries {
		if library.OpenSSLDir != "" && library.FollowsFIPSMode {
			followsFIPS[library.OpenSSLDir] = true
		}
	}
	for _, folder := range folders {
		config, err := sysconfig.ReadOpenSSLConfig(root, folder)
		if err != nil {
			report.Problems = append(report.Problems, "could not read openssl.cnf: "+err.Error())
			continue
		}
		if config == nil {
			continue
		}
		automatic := []string{}
		if followsFIPS[folder] && report.FIPSMode == sysconfig.FIPSOn {
			automatic = []string{"base", "fips"} // seen with "openssl list -providers" on AlmaLinux 10
		}
		// An OpenSSL 3 without Red Hat's patch (one built by hand, or
		// brought by other software) ignores FIPS mode unless its own
		// openssl.cnf switches the fips provider on.
		if !followsFIPS[folder] && report.FIPSMode == sysconfig.FIPSOn && !slices.Contains(config.Providers, "fips") {
			for _, library := range report.Libraries {
				if library.OpenSSLDir == folder && library.ProviderFolder != "" {
					report.Notes = append(report.Notes, "OpenSSL at "+library.Path+" does not follow the system's FIPS mode, and its "+
						config.Path+" does not switch on a fips provider, so programs using it are not limited to FIPS-approved algorithms.")
				}
			}
		}
		report.OpenSSLConfigs = append(report.OpenSSLConfigs, hostreport.OpenSSLConfig{
			Path: config.Path, Libraries: users[folder], UsesCryptoPolicy: config.UsesCryptoPolicy,
			Includes: config.Includes, Providers: config.Providers, AutomaticProviders: automatic,
			Settings: config.Settings,
		})
	}
}
