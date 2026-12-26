// Package softwarereport is an installed cryptography library, and the
// package that a library or a program came from.
package softwarereport

import "strings"

// Library is one cryptographic library found on the machine.
type Library struct {
	// Name is the library's usual name, such as "OpenSSL" or "GnuTLS",
	// and UpstreamVersion the version its own authors gave it, as read
	// from the library file ("3.5.9").
	Name            string `json:"name"`
	UpstreamVersion string `json:"upstream_version,omitempty"`

	// Path is where the library file is.
	Path string `json:"path,omitempty"`

	// OtherPaths are further names of the same file (hard links), which is
	// listed once.
	OtherPaths []string `json:"other_paths"`

	// Description is extra text from the file, such as "Red Hat
	// Enterprise Linux 9 - OpenSSL FIPS Provider" or "FIPS build".
	Description string `json:"description,omitempty"`

	// FoundBy says how it was found: "library folder", "disk search" or
	// "package".
	FoundBy string `json:"found_by"`

	// Package is the installed package the file belongs to, if any.
	Package *Package `json:"package"`
	// NotFromPackage: packages could be listed, and none owns the file,
	// so it was installed by hand or by other software and is not
	// updated with the system.
	NotFromPackage bool `json:"not_from_package"`

	LibraryEvidence

	// Capabilities are notable things the library can do, such as
	// "TLS 1.3" or "ML-KEM"; Primitives are what the policy classifies.
	// Both are worked out from the name, the version and the evidence
	// (package catalogue), so they are not in the record.
	Capabilities []string `json:"-"`
	Primitives   []string `json:"-"`

	// NoTLS says that this copy of a TLS library has only its
	// cryptography, so it takes no part in the TLS answer. Reports saved
	// by 0.6.1 and earlier say it in Description only.
	NoTLS bool `json:"no_tls"`

	// TLSUnused says that the programs found that need this library use
	// its cryptography and not its TLS, so it takes no part in the TLS
	// answer either. False where that was not shown.
	TLSUnused bool `json:"tls_unused"`

	// LinkedBy are the programs, and modules such as Python's _ssl, that
	// use this library file, directly or through other libraries, as
	// their files say (package linking). Libraries opened while a
	// program runs (plugins) are not seen this way. Empty if none, or if
	// the disk search did not run.
	LinkedBy []string `json:"linked_by"`

	// ConfigFolder is where an OpenSSL looks for its openssl.cnf (its
	// OPENSSLDIR). In a container it is a folder of the container's.
	ConfigFolder string `json:"config_folder,omitempty"`

	// ProviderFolder is where an OpenSSL in a library folder loads its
	// providers from, and FollowsFIPSMode says that it switches to its
	// FIPS provider by itself when the system is in FIPS mode (Red Hat's
	// does).
	ProviderFolder  string `json:"provider_folder,omitempty"`
	FollowsFIPSMode bool   `json:"follows_fips_mode"`
}

// LibraryEvidence is what was seen in a library's file that its version does
// not tell. It is what was seen and no more: what follows from it is worked
// out when the record is read (package catalogue).
type LibraryEvidence struct {
	// LookedFor are the algorithms whose names were looked for in the file
	// ("ML-KEM"), and FoundInFile those that were there. An algorithm that
	// is in neither was not looked for, because the version tells.
	LookedFor   []string `json:"looked_for"`
	FoundInFile []string `json:"found_in_file"`

	// BuiltWith is what the file says it was built with, or by: a
	// cryptography library and its version ("ring 0.17.8"), or a vendor's own
	// build ("OpenSSH for Windows").
	BuiltWith []string `json:"built_with"`
}

// Package is an installed package, as the system's package manager names
// it.
type Package struct {
	// Manager is the package manager: "rpm", "dpkg", "apk", "pacman" and so on.
	Manager string `json:"manager"`
	Name    string `json:"name"`

	// Version is the full package version, including the distribution's
	// own release number ("3.5.9-1.el9_9").
	Version string `json:"version"`

	// PURL is the standard package identifier ("package URL") used in
	// SBOMs and CBOMs, for example "pkg:rpm/redhat/openssl-libs@3.5.9-1.el9_9".
	// Windows programs have none.
	PURL string `json:"purl,omitempty"`

	// Publisher is who made a Windows program ("Microsoft Corporation").
	Publisher string `json:"publisher,omitempty"`
}

// The names the policy's verdicts use for these (judgement.Item.Part), and in
// each comment what the item is.
const (
	PartLibrary = "library" // Library.Path
)

// LibraryItem names a library in the findings.
func LibraryItem(l Library) string {
	return "Library: " + strings.TrimSpace(l.Name+" "+l.UpstreamVersion) + " (" + l.Path + ")"
}

// VersionText is "OpenSSL 3.5.9", or the name alone without a version.
func VersionText(name, version string) string {
	if version == "" {
		return name
	}
	return name + " " + version
}
