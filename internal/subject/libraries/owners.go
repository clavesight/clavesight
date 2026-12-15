package libraries

// The libraries and the package manager: which package owns each library,
// and what the package says about it.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/libfiles"
	"github.com/clavesight/clavesight/internal/subject"
)

var _ subject.Owning = Finder{}

// FindOwners asks the package manager which package each library came from,
// and gives the names of the packages that own one. A library no package
// owns is marked, for the report's PATH column.
func (Finder) FindOwners(report *hostreport.Report, lookup subject.OwnerLookup) []string {
	names := []string{}
	for i := range report.Libraries {
		library := &report.Libraries[i]
		if containers.Top(library.Path) != "" {
			continue // in a container or image: this machine's packages do not own it
		}
		owner, found, err := lookup.Owner(library.Path)
		if err != nil {
			report.Problems = append(report.Problems, err.Error())
			continue
		}
		if !found {
			if note := lookup.BaseSystemNote(library.Path); note != "" {
				report.Notes = append(report.Notes, library.Name+": "+note)
				continue
			}
			// Shown in the report's PATH column, not as a note each.
			library.NotFromPackage = true
			continue
		}
		library.Package = owner.Package
		names = append(names, owner.Name)
		// Libraries without version text (NSS, Nettle) get the
		// package's upstream version.
		// Their capabilities and primitives then come from that version.
		if library.UpstreamVersion == "" && owner.Upstream != "" && !isOpenSSLProvider(library.Name) &&
			packageVersionIsLibrarys(library.Name, owner.Name) {
			library.UpstreamVersion = owner.Upstream
			if len(library.Primitives) == 0 && len(library.Capabilities) == 0 {
				library.Capabilities, library.Primitives = libfiles.Details(library.Name, library.UpstreamVersion)
			}
		}
	}
	return names
}

// isOpenSSLProvider says whether a library entry is one of OpenSSL's own
// provider modules ("OpenSSL FIPS provider" and the like, see libfiles).
// They come in OpenSSL's packages, whose version is not necessarily the
// provider file's (Red Hat's FIPS provider package can be 3.0.7 beside
// OpenSSL 3.5), so it is not copied into UpstreamVersion. Providers from
// other projects, such as the Open Quantum Safe provider, have packages of
// their own, whose version is theirs.
func isOpenSSLProvider(name string) bool {
	return strings.HasPrefix(name, "OpenSSL") && strings.Contains(name, "provider")
}

// packageVersionIsLibrarys says whether a package's version can stand for
// the library's own. For NSS, Nettle and liboqs the package must be named
// after the library (libnss3, nettle, liboqs): Firefox and Thunderbird ship
// their own NSS, and "firefox-esr 153" says nothing about which NSS that is.
func packageVersionIsLibrarys(library, packageName string) bool {
	switch library {
	case "BoringSSL":
		return false // "chromium 150" is not a version of BoringSSL
	case "NSS", "Nettle", "liboqs":
		return strings.Contains(strings.ToLower(packageName), strings.ToLower(library))
	case "Mbed TLS":
		return strings.Contains(strings.ToLower(packageName), "mbed")
	}
	return true
}
