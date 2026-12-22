package hostreport

import (
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

// Report is the result of scanning one machine. Its JSON form is what
// "clavesight host --format json" prints and what the results file stores.
type Report struct {
	// Verdicts is what the policy says about this report. The policy makes
	// it and never changes the report itself; the writers read both.
	Verdicts *judgement.Report `json:"-"`

	// Mode is always "host", so JSON readers can tell these reports from
	// server reports and client reports ("client").
	Mode string `json:"mode"`

	// Machine describes the machine that was scanned.
	Machine Machine `json:"machine"`

	ScanStarted         time.Time `json:"scan_started"`
	ScanDurationSeconds float64   `json:"scan_duration_seconds"`

	// PQReadiness sums up whether this machine's TLS and SSH can use
	// post-quantum key exchange, and why (package judge/readiness). nil in reports
	// saved before it existed.
	PQReadiness *PQReadiness `json:"-"`

	// ReadinessFacts are what PQReadiness is worked out from that the
	// rest of the report does not say (facts.go).
	ReadinessFacts *ReadinessFacts `json:"readiness_facts"`

	// Running says what could be seen of the programs running during the
	// scan (inuse.go). nil if they were not read.
	Running *RunningPrograms `json:"running"`

	// ContainerFolders says which folders in the paths above belong to a
	// container or image (containers.go).
	ContainerFolders []ContainerFolder `json:"container_folders"`

	// TPM is the machine's security chip (host/tpm). nil if none was seen.
	TPM *TPM `json:"tpm"`

	// DiskEncryption lists encrypted volumes (diskcrypt.go). nil where
	// this is not looked for (anything but Linux and Windows).
	DiskEncryption *DiskEncryption `json:"disk_encryption"`

	// VPN is what the machine's VPN settings say (vpn.go): strongSwan,
	// Libreswan and WireGuard. nil where none were found, and on Windows.
	VPN *VPNSettings `json:"vpn"`

	// VPNSoftware is the IPsec software found (strongSwan, Libreswan),
	// whether or not any connection is set up (vpn.go). Empty on Windows.
	VPNSoftware []VPNProgram `json:"vpn_software"`

	// Libraries lists the cryptographic libraries found, sorted by name.
	Libraries []Library `json:"libraries"`

	// PackageManager names the package manager asked about packages
	// ("rpm"), or is empty if none supported was found. Packages lists
	// the cryptography packages installed that do not already appear as
	// a library's package (OpenSSH, crypto-policies and the like).
	PackageManager string    `json:"package_manager"`
	Packages       []Package `json:"packages"`

	// FIPSMode says whether the system runs in FIPS mode: true, false or
	// null for not known (from the Linux kernel; in a container, the host's).
	FIPSMode scalar.Tri `json:"fips_mode"`

	// CryptoPolicy is Red Hat's system-wide crypto policy, if the system
	// has one.
	CryptoPolicy *CryptoPolicy `json:"crypto_policy"`

	// SSHServers are the OpenSSH server settings files found.
	SSHServers []SSHServer `json:"ssh_servers"`
	// SSHClients are the OpenSSH clients found, with their ssh_config.
	SSHClients []SSHClient `json:"ssh_clients"`

	// OpenSSLConfigs describes the openssl.cnf file of each OpenSSL found
	// (usually just one).
	OpenSSLConfigs []OpenSSLConfig `json:"openssl_configs"`

	// RunningOpenSSLConfigs are the configuration files running programs
	// were started with (OPENSSL_CONF), in place of openssl.cnf.
	RunningOpenSSLConfigs []RunningOpenSSLConfig `json:"running_openssl_configs"`

	// SChannel is what Windows' own TLS allows, and WindowsCrypto
	// describes Windows' cryptography files and the algorithms CNG
	// offers. Both are absent on other systems.
	SChannel *SChannel `json:"schannel"`

	// DotNet is the .NET Framework and its TLS settings (Windows).
	DotNet *DotNetFramework `json:"dotnet_framework"`
	// WinHTTP lists DefaultSecureProtocols where it is set (Windows).
	WinHTTP []WinHTTPSetting `json:"winhttp"`
	// ServiceCheck is what connecting to the machine's own services found;
	// nil unless that was asked for (--probe-services).
	ServiceCheck *ServiceCheck `json:"service_check"`
	// ServiceSettings are the TLS settings of the installed services that are
	// read (Linux and FreeBSD).
	ServiceSettings []ServiceSetting `json:"service_settings"`
	WindowsCrypto   *WindowsCrypto   `json:"windows_crypto"`

	// TrustStores lists the lists of trusted certificate authorities
	// (truststore.go): the system's own, and each OpenSSL's default CA
	// file and folder (stores with the same certificates are listed
	// once), or on Windows the machine's registry stores. RefusedCAs
	// lists the CAs refused on purpose.
	TrustStores []TrustStore `json:"trust_stores"`

	// Certificates are the certificates the machine holds for its own use
	// (Windows: the Personal, WebHosting and Remote Desktop stores), with
	// where their private keys are and whether their chains are
	// post-quantum (certificates.go).
	Certificates []MachineCertificate `json:"certificates"`
	RefusedCAs   []RefusedCAs         `json:"refused_cas"`

	// CertificateFiles and KeyFiles are the certificates and private keys
	// the disk search found in files, an inventory beyond what the
	// machine presents; FilesLeftOut counts the files left out, by why
	// (diskcerts.go). Private keys are described from their public part
	// only.
	CertificateFiles []CertificateFile `json:"certificate_files"`
	KeyFiles         []KeyFile         `json:"key_files"`
	FilesLeftOut     []FilesLeftOut    `json:"certificate_files_left_out"`

	// StoreCertificates are the certificates in the machine's other
	// Windows certificate stores (Intermediate Certification
	// Authorities, Trusted Publishers...), the same inventory; those
	// listed elsewhere in the report are counted in
	// StoreCertificatesLeftOut (storecerts.go).
	StoreCertificates        []CertificateFile `json:"store_certificates"`
	StoreCertificatesLeftOut []StoreLeftOut    `json:"store_certificates_left_out"`

	// SigningKeys are the keys the package managers trust to sign
	// packages (apt, rpm, FreeBSD's pkg), and UnsignedRepositories the
	// repositories whose packages are not checked at all (pkg only).
	// SecureBoot is Secure Boot's state and keys. Both are graded as
	// "software-signing" keys (signingkeys.go).
	SigningKeys          []SigningKey      `json:"software_signing_keys"`
	UnsignedRepositories []string          `json:"unsigned_repositories"`
	SecureBoot           *SecureBootReport `json:"secure_boot"`
	// KernelKeys is how Linux checks the modules it loads, and the keys
	// its keyrings trust (signingkeys.go).
	KernelKeys *KernelKeysReport `json:"kernel_keys"`

	// Java lists the Java installations found, with the security
	// settings in force for each.
	Java []Java `json:"java"`

	// The disk search's own finds: Go programs, and cryptography
	// libraries inside Java archives. (Libraries and Java installations it
	// finds are added to the lists above, found_by "disk search".)
	// DiskSearch says what was searched.
	GoPrograms     []GoProgram     `json:"go_programs"`
	DotNetPrograms []DotNetProgram `json:"dotnet_programs"`
	JavaLibraries  []JavaLibrary   `json:"java_libraries"`
	DiskSearch     *DiskSearch     `json:"disk_search"`

	// Notes explain the results; Problems are things that went wrong
	// during the scan (files that could not be read, and so on). Neither
	// stops the scan.
	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	// Coverage says how much the scan covered. nil in results saved by
	// earlier versions.
	Coverage *coverage.Host `json:"coverage"`
}

// Machine describes the scanned machine.
type Machine struct {
	// HostName is the machine's name (or the name given with --machine).
	HostName string `json:"host_name"`

	// MachineID identifies the machine without clashing, as in the
	// results file (see results/machine.go), and MachineIDSource says
	// where it came from: system, mac, hostname or option.
	MachineID       string `json:"machine_id,omitempty"`
	MachineIDSource string `json:"machine_id_source,omitempty"`

	// OS is Go's short name for the operating system ("linux",
	// "windows", "darwin", "freebsd"), and Architecture the processor
	// type ("amd64", "arm64").
	OS           string `json:"os"`
	Architecture string `json:"architecture"`

	// OSName is the operating system's full name, for example "Red Hat
	// Enterprise Linux 9.9 (Plow)" or "Windows Server 2022 Standard".
	// OSID and OSVersion are its short identity and version, for example
	// "rhel" and "9.9" (from /etc/os-release on Linux and FreeBSD).
	OSName    string `json:"os_name"`
	OSID      string `json:"os_id,omitempty"`
	OSVersion string `json:"os_version,omitempty"`

	// Addresses lists the machine's own IP addresses (not loopback or
	// link-local ones), so an environment CBOM can later connect this
	// machine with network scans of the same addresses.
	Addresses []string `json:"addresses"`

	// InternalAddresses are those of Addresses that are on networks inside
	// the machine, for containers or virtual machines (bridges.go).
	InternalAddresses []string `json:"internal_addresses"`

	// Administrator says whether the scan ran with administrator (root)
	// rights: true, false or null for not known. Without them some files cannot
	// be read, and the results may be incomplete.
	Administrator scalar.Tri `json:"administrator"`
}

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
	// Manager is the package manager: "rpm", "dpkg", "apk" and so on.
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

// SSHServer is one OpenSSH server's key exchange setting.
type SSHServer struct {
	// Software is whose settings these are ("OpenSSH"). Empty in records
	// written before it was added, which are all OpenSSH.
	Software string   `json:"software,omitempty"`
	Path     string   `json:"path"` // its sshd_config
	Files    []string `json:"files"`

	// Program is the sshd program, if found, and Version the OpenSSH
	// version written in it.
	Program string `json:"program,omitempty"`
	Version string `json:"version,omitempty"`
	// WindowsBuild: it is Microsoft's build of OpenSSH.
	WindowsBuild bool `json:"windows_build"`

	// KexSetting is KexAlgorithms as written ("" if not set: sshd's
	// default), and KexSetIn the file it is in.
	KexSetting string `json:"kex_algorithms_setting,omitempty"`
	KexSetIn   string `json:"set_in,omitempty"`

	// KeyExchange lists the names the setting allows or adds, classified,
	// unless they come from the crypto policy (listed there).
	KeyExchange []Algorithm `json:"key_exchange"`

	// HostKeyAlgorithmsSetting is HostKeyAlgorithms as written ("" if not
	// set: sshd's default, every algorithm for its host keys), in
	// HostKeyAlgorithmsSetIn, and HostKeyAlgorithms the names it allows or
	// adds, classified, unless they come from the crypto policy.
	HostKeyAlgorithmsSetting string      `json:"host_key_algorithms_setting,omitempty"`
	HostKeyAlgorithmsSetIn   string      `json:"host_key_algorithms_set_in,omitempty"`
	HostKeyAlgorithms        []Algorithm `json:"host_key_algorithms"`

	// CiphersSetting and MACsSetting are Ciphers and MACs as written (""
	// if not set: the default applies), in CiphersSetIn and MACsSetIn;
	// Ciphers and MACs are the names they allow or add, classified (a
	// "-" list removes names from the default, so lists none). They do
	// not matter for post-quantum readiness.
	CiphersSetting string      `json:"ciphers_setting,omitempty"`
	CiphersSetIn   string      `json:"ciphers_set_in,omitempty"`
	Ciphers        []Algorithm `json:"ciphers"`
	MACsSetting    string      `json:"macs_setting,omitempty"`
	MACsSetIn      string      `json:"macs_set_in,omitempty"`
	MACs           []Algorithm `json:"macs"`

	// HostKeys are the server's own keys, from the HostKey lines or, if
	// there are none, sshd's default files.
	HostKeys []SSHHostKey `json:"host_keys"`
	// UserCAKeys are the certificate authority keys named by
	// TrustedUserCAKeys: sshd lets in anyone whose user certificate one of
	// them signed.
	UserCAKeys []SSHAuthorityKey `json:"user_ca_keys"`
	// HostCertificates are the OpenSSH certificates the HostCertificate
	// lines name: a host key signed by a certificate authority's key.
	HostCertificates []SSHHostCertificate `json:"host_certificates"`
	// AuthorizedKeys sums up the users' keys that can log in
	// (authorizedkeys.go): only poor keys are listed by user.
	AuthorizedKeys *AuthorizedKeys `json:"authorized_keys"`
	// HostKeysUnreadable names a file that could not be read, so the list
	// of host keys may be incomplete.
	HostKeysUnreadable string `json:"host_keys_unreadable,omitempty"`

	// Unreadable names a file that could not be read, so the setting is
	// not known.
	Unreadable string `json:"unreadable,omitempty"`
}

// SSHClient is one OpenSSH client (the ssh program) and its key exchange
// setting.
type SSHClient struct {
	// Software is as SSHServer.Software.
	Software string   `json:"software,omitempty"`
	Path     string   `json:"path"` // its ssh_config
	Files    []string `json:"files"`

	// Program is the ssh program, and Version the OpenSSH version written
	// in it.
	Program string `json:"program,omitempty"`
	Version string `json:"version,omitempty"`
	// WindowsBuild: it is Microsoft's build of OpenSSH.
	WindowsBuild bool `json:"windows_build"`

	// KexSetting is KexAlgorithms as written, for every connection ("" if
	// not set: the client's default), and KexSetIn the file it is in.
	KexSetting string `json:"kex_algorithms_setting,omitempty"`
	KexSetIn   string `json:"set_in,omitempty"`

	// KeyExchange lists the names the setting allows or adds, classified,
	// unless they come from the crypto policy (listed there).
	KeyExchange []Algorithm `json:"key_exchange"`

	// CiphersSetting and MACsSetting are Ciphers and MACs as written (""
	// if not set: the default applies), in CiphersSetIn and MACsSetIn;
	// Ciphers and MACs are the names they allow or add, classified (a
	// "-" list removes names from the default, so lists none). They do
	// not matter for post-quantum readiness.
	CiphersSetting string      `json:"ciphers_setting,omitempty"`
	CiphersSetIn   string      `json:"ciphers_set_in,omitempty"`
	Ciphers        []Algorithm `json:"ciphers"`
	MACsSetting    string      `json:"macs_setting,omitempty"`
	MACsSetIn      string      `json:"macs_set_in,omitempty"`
	MACs           []Algorithm `json:"macs"`

	// HostAuthorities are the "@cert-authority" lines of the machine's
	// known hosts file: keys of authorities whose host certificates the
	// client accepts, for the hosts each names.
	HostAuthorities []SSHAuthorityKey `json:"host_authorities"`

	// Overrides are KexAlgorithms settings in blocks of ssh_config for
	// particular hosts or conditions ("Host *.example.com"). They do not
	// change the answer for the machine, but they can for the connections
	// they name.
	Overrides []SSHClientOverride `json:"overrides"`

	// UserIncludes are Include lines that name a user's own files
	// ("~/.ssh/config.d/*"), which are not read.
	UserIncludes []string `json:"user_includes"`

	// Unreadable names a file that could not be read, so the setting is
	// not known.
	Unreadable string `json:"unreadable,omitempty"`
}

// SSHClientOverride is one KexAlgorithms setting that applies to some
// connections only.
type SSHClientOverride struct {
	File string `json:"file"`
	// Condition is the Host or Match line it is under.
	Condition string `json:"condition,omitempty"`
	Value     string `json:"value"`
}

// SSHAuthorityKey is a certificate authority's key that a server or client
// trusts to sign certificates: a user CA of sshd (TrustedUserCAKeys) or a
// "@cert-authority" line of known hosts. It is trusted directly, as a root,
// so it is classified as one.
type SSHAuthorityKey struct {
	// File is the file it is in.
	File string `json:"file"`
	// Hosts is the host pattern of a "@cert-authority" line ("*.example.com").
	Hosts string `json:"hosts,omitempty"`
	// Note says why a file could not be described.
	Note string `json:"note,omitempty"`

	Type              string      `json:"type,omitempty"`
	Kind              string      `json:"kind,omitempty"`
	Bits              scalar.Bits `json:"bits"`
	Curve             string      `json:"curve,omitempty"`
	SHA256Fingerprint string      `json:"sha256_fingerprint,omitempty"`
	Comment           string      `json:"comment,omitempty"`
	Algorithm         Algorithm   `json:"algorithm"`
}

// SSHHostCertificate is one OpenSSH host certificate: the host key it is
// for, and the certificate authority's key that signed it. Clients that trust
// the authority accept the host on the strength of that key, so it is
// classified as a root key.
type SSHHostCertificate struct {
	// Path is the certificate file the configuration names.
	Path string `json:"path"`
	// Note says why the file could not be described.
	Note string `json:"note,omitempty"`

	// Type is the certificate's own type ("ssh-ed25519-cert-v01@openssh.com").
	Type string `json:"type,omitempty"`
	// Key is the host key inside the certificate, classified as an
	// end-entity key.
	Key Algorithm `json:"key"`
	// KeyKind, Bits and Curve describe it.
	KeyKind string      `json:"key_kind,omitempty"`
	Bits    scalar.Bits `json:"bits"`
	Curve   string      `json:"curve,omitempty"`

	KeyID       string   `json:"key_id,omitempty"`
	Serial      uint64   `json:"serial"`
	Principals  []string `json:"principals"`
	ValidAfter  string   `json:"valid_after,omitempty"`
	ValidBefore string   `json:"valid_before,omitempty"`
	// Expired says the certificate's end date has passed.
	Expired bool `json:"expired"`

	// Authority is the certificate authority's key that signed it.
	Authority Algorithm `json:"authority"`
	// AuthorityKind, AuthorityBits, AuthorityCurve and AuthoritySHA256
	// describe it.
	AuthorityKind   string      `json:"authority_kind,omitempty"`
	AuthorityBits   scalar.Bits `json:"authority_bits"`
	AuthorityCurve  string      `json:"authority_curve,omitempty"`
	AuthoritySHA256 string      `json:"authority_sha256_fingerprint,omitempty"`
}

// SSHHostKey is one host key of an OpenSSH server. Its public half is read
// (the .pub file next to the private key), so it needs no special rights.
type SSHHostKey struct {
	// Path is the private key file the configuration names; the public
	// key is read from Path + ".pub".
	Path string `json:"path"`

	// Type is the SSH key type ("ssh-ed25519"), Kind its family ("RSA",
	// "ECDSA", "Ed25519"), with Bits and Curve where they apply.
	Type  string      `json:"type,omitempty"`
	Kind  string      `json:"kind,omitempty"`
	Bits  scalar.Bits `json:"bits"`
	Curve string      `json:"curve,omitempty"`

	// SHA256Fingerprint is in the form "ssh-keygen -l" shows.
	SHA256Fingerprint string `json:"sha256_fingerprint,omitempty"`

	// Algorithm is the key type as the network scan names and classifies
	// it, so a key here and one offered by a server compare directly.
	Algorithm Algorithm `json:"algorithm"`

	// NotOffered: HostKeyAlgorithms lists no algorithm that uses this key,
	// so sshd does not present it (a FIPS system's sshd leaves out Ed25519,
	// for example) even though the file is there.
	NotOffered bool `json:"not_offered"`

	// Note says why the key could not be described (no .pub file).
	Note string `json:"note,omitempty"`
}

// CryptoPolicy is Red Hat's system-wide crypto policy: its name, and the
// algorithms it allows, named and classified as the network scan names
// and classifies them (so "allowed here" and "offered by a server" can be
// compared directly).
type CryptoPolicy struct {
	// Name is the policy as set ("DEFAULT:PQ"): Base ("DEFAULT") plus
	// SubPolicies (["PQ"]).
	Name        string   `json:"name"`
	Base        string   `json:"base"`
	SubPolicies []string `json:"sub_policies"`

	// What OpenSSL may use for TLS. When the policy sets no groups (RHEL
	// 8), TLSGroups is empty and TLSGroupsNote says OpenSSL's own defaults
	// apply.
	TLSVersions         []Algorithm `json:"tls_versions"`
	TLSGroups           []Algorithm `json:"tls_groups"`
	TLSGroupsNote       string      `json:"tls_groups_note,omitempty"`
	TLSSignatureSchemes []Algorithm `json:"tls_signature_schemes"`

	// What the OpenSSH server may use.
	SSHServerKeyExchange []Algorithm `json:"ssh_server_key_exchange"`
	SSHServerHostKeys    []Algorithm `json:"ssh_server_host_key_algorithms"`

	// What the other libraries may use, named and classified like the
	// lists above: GnuTLS's and NSS's key exchange groups, libssh's and the
	// OpenSSH client's key exchanges. A list is empty when the policy does
	// not set one (the library's own default then applies).
	GnuTLSGroups         []Algorithm `json:"gnutls_groups"`
	NSSGroups            []Algorithm `json:"nss_groups"`
	LibsshKeyExchange    []Algorithm `json:"libssh_key_exchange"`
	SSHClientKeyExchange []Algorithm `json:"ssh_client_key_exchange"`

	// Which of those lists the policy really sets, as the readiness
	// answer for that library needs to tell "none allowed" from "not set".
	GnuTLSSet    bool `json:"gnutls_set"`
	NSSSet       bool `json:"nss_set"`
	LibsshSet    bool `json:"libssh_set"`
	SSHClientSet bool `json:"ssh_client_set"`

	// Files are the policy files these come from.
	Files []string `json:"files"`
}

// DotNetFramework is the installed .NET Framework and the registry values
// that decide the TLS its older programs use (sysconfig/dotnet.go).
type DotNetFramework struct {
	Version   string          `json:"version,omitempty"` // the 4.x version
	Version35 bool            `json:"has_3_5"`
	Settings  []DotNetSetting `json:"settings"`
}

// DotNetProgram is a .NET Framework program, found by the disk search (see
// package subject/dotnetprog), that will not use TLS 1.3 and so not ML-KEM:
// programs that can are not listed.
type DotNetProgram struct {
	Path   string `json:"path"`
	Target string `json:"built_for"` // the .NET Framework version, "4.5"
	Config string `json:"config,omitempty"`
	Why    string `json:"why"`

	Primitives []string `json:"primitives"`
}

// DotNetSetting is the values for one runtime and kind of program: "1",
// "0" or "" (not set).
type DotNetSetting struct {
	Runtime                  string `json:"runtime"`
	Programs                 string `json:"programs"`
	SystemDefaultTLSVersions string `json:"system_default_tls_versions"`
	SchUseStrongCrypto       string `json:"sch_use_strong_crypto"`
}

// WinHTTPSetting is a DefaultSecureProtocols value that is set: it limits
// the TLS versions of the programs that use WinHTTP (sysconfig/winhttp.go).
type WinHTTPSetting struct {
	Programs    string   `json:"programs"`  // "64-bit" or "32-bit"
	Protocols   []string `json:"protocols"` // the versions it allows
	AllowsTLS13 bool     `json:"allows_tls_1_3"`
}

// SChannel is what Windows' own TLS (SChannel) allows: the settings every
// Windows program that uses the system's TLS gets (IIS, Remote Desktop,
// SQL Server, .NET, PowerShell and many more). Names are the network
// scan's, so they can be compared with what a server offers; WindowsName
// gives Windows' own name where it differs.
type SChannel struct {
	// WindowsBuild is the build number Windows' defaults were taken for.
	WindowsBuild int `json:"windows_build"`
	// DLL is SChannel's file, which the programs using it load.
	DLL string `json:"dll,omitempty"`

	// Protocols lists each version twice: for programs acting as a server
	// and as a client.
	Protocols []SChannelEntry `json:"protocols"`

	// The lists, in Windows' order of preference, and where each came from
	// ("group policy", "Windows' own list" or "Windows' built-in default").
	CipherSuites         []SChannelEntry `json:"cipher_suites"`
	CipherSuitesFrom     string          `json:"cipher_suites_from"`
	Groups               []SChannelEntry `json:"groups"`
	GroupsFrom           string          `json:"groups_from"`
	SignatureSchemes     []SChannelEntry `json:"signature_schemes"`
	SignatureSchemesFrom string          `json:"signature_schemes_from"`

	// KeySizes are the smallest Diffie-Hellman and RSA keys accepted.
	KeySizes []SChannelKeySize `json:"key_sizes"`

	// OtherSettings are SChannel registry values shown but not applied to
	// the lists (the Hashes switches), and RegistryKeys the keys read.
	OtherSettings []string `json:"other_settings"`
	RegistryKeys  []string `json:"registry_keys"`
}

// SChannelEntry is one protocol version, cipher suite, group or
// signature scheme.
type SChannelEntry struct {
	Name        string `json:"name"`
	WindowsName string `json:"windows_name,omitempty"`
	Side        string `json:"side,omitempty"` // protocols: "server" or "client"

	// Status is "enabled", "disabled", "only if an application asks for
	// it" or "not supported by this Windows"; Setting says what decided
	// it.
	Status  string `json:"status"`
	Setting string `json:"setting"`

	Primitives []string `json:"primitives"`
}

// SChannelKeySize is a smallest key size SChannel accepts. It is
// classified only when suites that use it are on.
type SChannelKeySize struct {
	Name       string   `json:"name"` // "Diffie-Hellman, as a client"
	Bits       int      `json:"bits"`
	Setting    string   `json:"setting"`
	Primitives []string `json:"primitives"`
}

// WindowsCrypto describes Windows' own cryptography.
type WindowsCrypto struct {
	// SystemFiles are Windows' cryptography files (CNG, SChannel,
	// CryptoAPI) with their versions.
	SystemFiles []WindowsFile `json:"system_files"`

	// CNGAlgorithms are the public-key algorithms CNG offers, as CNG
	// names them.
	CNGAlgorithms []CNGAlgorithm `json:"cng_algorithms"`
}

// WindowsFile is one of Windows' cryptography files.
type WindowsFile struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
	Role        string `json:"role"`
}

// CNGAlgorithm is one public-key algorithm CNG offers.
type CNGAlgorithm struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// Algorithm is one algorithm a setting allows.
type Algorithm struct {
	Name       string   `json:"name"`
	Primitives []string `json:"primitives"`
}

// RunningOpenSSLConfig is a configuration file named by the OPENSSL_CONF of
// running programs.
type RunningOpenSSLConfig struct {
	Path     string   `json:"path"`
	Programs []string `json:"programs"`

	// Read is false if the file could not be read, when nothing below says
	// anything.
	Read             bool     `json:"read"`
	UsesCryptoPolicy bool     `json:"uses_crypto_policy"`
	Settings         []string `json:"settings"`

	// DefaultSettings are those of Settings that OpenSSL applies to every TLS
	// connection of a program that reads the file (see OpenSSLConfig).
	DefaultSettings []string `json:"default_settings"`
}

// OpenSSLConfig is what matters in one openssl.cnf file.
type OpenSSLConfig struct {
	// Path is the file, for example "/etc/pki/tls/openssl.cnf", and
	// Libraries the OpenSSL library files that use it (often several
	// versions share one).
	Path      string   `json:"path"`
	Libraries []string `json:"libraries"`

	// UsesCryptoPolicy says whether it includes the system crypto
	// policy's settings, so the policy applies to OpenSSL.
	UsesCryptoPolicy bool     `json:"uses_crypto_policy"`
	Includes         []string `json:"includes"`

	// Providers lists the OpenSSL 3 providers it switches on.
	Providers []string `json:"providers"`

	// AutomaticProviders lists the providers OpenSSL loads by itself,
	// whatever the file says: "base" and "fips" when the system is in FIPS
	// mode and the OpenSSL is Red Hat's, which then uses only the fips
	// provider's algorithms.
	AutomaticProviders []string `json:"automatic_providers"`

	// Settings are TLS settings made in the file itself ("MinProtocol =
	// TLSv1.3"), which add to or change the crypto policy's.
	Settings []string `json:"settings"`

	// DefaultSettings are those of Settings that OpenSSL applies to every TLS
	// connection of a program that reads the file. One in a section that the
	// file does not name for this does nothing, and is only in Settings.
	DefaultSettings []string `json:"default_settings"`
}

// Java is one Java installation and its security settings, read from its
// files without running it (see package host/java).
type Java struct {
	Path    string `json:"path"`
	Version string `json:"version"`
	Vendor  string `json:"vendor"`

	// ImageType is "JDK" (with the development tools) or "JRE".
	ImageType string `json:"image_type"`

	// FoundBy says how it was found: "JAVA_HOME", "Java folder" or
	// "registry". VersionFrom is the file the version was read from.
	FoundBy     string `json:"found_by"`
	VersionFrom string `json:"version_from,omitempty"`

	// TrustStore is the list of trusted CAs this Java uses by default
	// (its lib/security/cacerts, or jssecacerts if there is one), as named
	// in the report's trust_stores: when it is the same list as another
	// store (Red Hat's Java uses the system's), that store's name. Empty
	// if none was found. A program can still name its own.
	TrustStore string `json:"trust_store,omitempty"`

	// Package is the package it came from, if a package manager knows.
	Package *Package `json:"package"`
	// NotFromPackage: packages could be listed, and none owns this Java,
	// so it is not updated with the system.
	NotFromPackage bool `json:"not_from_package"`

	// HybridGroupInFiles says whether the key exchange group X25519MLKEM768
	// is in this Java's own TLS code, or null if its files could not tell:
	// vendors add the group to versions that came out without it.
	HybridGroupInFiles scalar.Tri `json:"hybrid_group_in_files"`

	// NSSFIPSOnly is true for Red Hat's Java in FIPS mode, which has all its
	// cryptography from the NSS FIPS module and does without EdDSA, ML-KEM
	// and ML-DSA.
	NSSFIPSOnly bool `json:"nss_fips_only"`

	// Capabilities and Primitives are worked out from the facts here, as a
	// library's are, and so is CapabilitiesNote, which says why some
	// capabilities are missing. MLKEMSwitchedOff is true if the reason is a
	// setting that could be changed.
	Capabilities     []string `json:"-"`
	CapabilitiesNote string   `json:"-"`
	Primitives       []string `json:"-"`
	MLKEMSwitchedOff bool     `json:"-"`

	// FollowsCryptoPolicy is true or false, or null when there is no crypto
	// policy on this machine to follow; CryptoPolicyHow says how java.config is
	// brought in.
	FollowsCryptoPolicy scalar.Tri `json:"follows_crypto_policy"`
	CryptoPolicyHow     string     `json:"crypto_policy_how,omitempty"`

	// SettingsFiles lists every settings file read, in order: java.security
	// first, then the files it brings in. Later files win.
	SettingsFiles []string `json:"settings_files"`

	// Providers are the security providers in force, in order of use.
	Providers     []string `json:"security_providers"`
	ProvidersNote string   `json:"security_providers_note,omitempty"`

	// The two settings that refuse algorithms, as in force, with the lists
	// they include written out.
	TLSDisabledAlgorithms      []string `json:"tls_disabled_algorithms"`
	CertPathDisabledAlgorithms []string `json:"certpath_disabled_algorithms"`

	// Running are the programs running on this Java that were started with
	// settings of their own, which override those of its files.
	Running []JavaRun `json:"running"`

	// Checks says, for each known weakness, whether the settings refuse
	// it. What is not refused is classified by the policy. RunningSettings
	// says which running programs were started with settings that switch
	// ML-KEM off or allow what the files refuse. Both are worked out.
	Checks          []Check  `json:"-"`
	RunningSettings []string `json:"-"`
}

// JavaRun is a running Java program's own settings.
type JavaRun struct {
	Program string `json:"program"`

	// NamedGroups is the value of -Djdk.tls.namedGroups, the key exchange
	// groups the program was told to use.
	NamedGroups string `json:"named_groups,omitempty"`

	// SecurityFile is the file that -Djava.security.properties names, which
	// adds to java.security or, if SecurityReplaces is true, takes its place.
	SecurityFile     string `json:"security_file,omitempty"`
	SecurityReplaces bool   `json:"security_file_replaces"`

	// SecurityStatus says what came of that file: "read", "not read" (it
	// could not be) or "ignored" (this Java is set to ignore it). Empty
	// without a file.
	SecurityStatus string `json:"security_file_status,omitempty"`

	// The two settings that refuse algorithms, as in force for this program.
	// Empty unless the file was read.
	TLSDisabledAlgorithms      []string `json:"tls_disabled_algorithms"`
	CertPathDisabledAlgorithms []string `json:"certpath_disabled_algorithms"`
}

// The words for JavaRun.SecurityStatus.
const (
	SecurityRead    = "read"
	SecurityNotRead = "not read"
	SecurityIgnored = "ignored"
)

// Check is one known weakness of a program or a Java installation, and
// whether its settings refuse it.
type Check struct {
	Name       string   `json:"name"`
	Setting    string   `json:"setting"`
	Status     string   `json:"status"` // "disabled", "partly disabled" or "allowed"
	Detail     string   `json:"detail,omitempty"`
	Primitives []string `json:"primitives"`
}

// GoProgram is a program written in Go, found by the disk search (see
// package host/goprog). Its TLS is built in, so the system's settings do
// not apply to it.
type GoProgram struct {
	Path string `json:"path"`
	// OtherPaths are further names of the same file (see Library.OtherPaths).
	OtherPaths []string `json:"other_paths"`
	GoVersion  string   `json:"go_version"`
	MainModule string   `json:"main_module,omitempty"`
	Version    string   `json:"version,omitempty"`

	Package *Package `json:"package"`

	// UsesTLS says whether crypto/tls is built in. The checks and the
	// classification are only given if it is.
	UsesTLS bool `json:"uses_crypto_tls"`

	// DefaultGODEBUG is the GODEBUG default recorded in the program,
	// which can bring back older behaviour.
	DefaultGODEBUG string `json:"default_godebug,omitempty"`

	// FIPSModule is the version of Go's own FIPS 140-3 module it was built
	// with ("v1.0.0"), and BoringCrypto true for a build with the older FIPS
	// 140-2 module.
	FIPSModule   string `json:"fips_module,omitempty"`
	BoringCrypto bool   `json:"boring_crypto"`

	// RunningGODEBUG lists the GODEBUG settings that running copies of the
	// program have in their environment, one entry for each different
	// setting. They replace the defaults when it runs. RunningWithout is true
	// if some running copy has none. Only set when the scan could read them
	// (on Linux, FreeBSD and Windows; another user's needs root or
	// administrator rights).
	RunningGODEBUG []string `json:"running_godebug"`
	RunningWithout bool     `json:"running_without_godebug"`

	// RunningUnchecked says why the GODEBUG setting of some running copy
	// may not have been seen (one of the words below), so that what is said
	// here may not be what that copy does. Empty if every copy was looked
	// at, and for a program that does not use TLS.
	RunningUnchecked string `json:"running_godebug_unchecked,omitempty"`

	CryptoModules []string `json:"crypto_modules"`

	// Capabilities, Primitives and Checks say what the program does as it is
	// run, and by default if no running copy was seen; where copies run with
	// different settings, the weaker answer. They are worked out from the
	// facts above, as a library's are. The checks are older TLS behaviours.
	Capabilities []string `json:"-"`
	Primitives   []string `json:"-"`
	Checks       []Check  `json:"-"`
}

// Why the GODEBUG settings of running copies were not all seen
// (GoProgram.RunningUnchecked).
const (
	UncheckedSystem    = "not-supported"     // Clavesight does not read them on this system
	UncheckedNoList    = "not-listed"        // the running programs could not be listed
	UncheckedContainer = "container"         // copies in containers are not looked at
	UncheckedRights    = "not-administrator" // the scan was not run as root or administrator
	UncheckedUnread    = "not-readable"      // some running programs could not be read
)

// JavaLibrary is a cryptography library found inside a Java archive (JAR,
// WAR or EAR) by the disk search.
type JavaLibrary struct {
	Name     string `json:"name"`
	Artifact string `json:"artifact,omitempty"`
	Version  string `json:"version,omitempty"`

	// Group and MavenArtifact, when the archive's pom.properties gave
	// them; PURL is then "pkg:maven/<group>/<artifact>@<version>".
	Group         string `json:"group,omitempty"`
	MavenArtifact string `json:"maven_artifact,omitempty"`
	PURL          string `json:"purl,omitempty"`

	// Archive is the file on disk; Inside the path within it ("" for the
	// file itself), with "!" between archives inside archives.
	Archive string `json:"archive"`
	Inside  string `json:"inside,omitempty"`

	// Package is the package the archive came from, if a package manager
	// knows.
	Package *Package `json:"package"`

	IdentifiedBy string `json:"identified_by"`

	// FoundInFile is what its class files hold: algorithms ("ML-KEM"), and
	// for Bouncy Castle's TLS part "TLS", "X25519MLKEM768" if its TLS code
	// has that group, and "X25519MLKEM768 first" if the code lists it first.
	FoundInFile []string `json:"found_in_file"`

	// Capabilities and Primitives are worked out from it, as a library's are.
	Capabilities []string `json:"-"`
	Primitives   []string `json:"-"`
}

// DiskSearch says what the disk search covered.
type DiskSearch struct {
	Started []string `json:"started"`
	Skipped []string `json:"skipped"`

	Folders int     `json:"folders"`
	Files   int     `json:"files"`
	Seconds float64 `json:"seconds"`

	// Folders and archives that could not be read, with some examples. An
	// archive read only in part (more packed inside it than is unpacked)
	// counts as not read.
	FoldersNotRead  int      `json:"folders_not_read"`
	NotReadExamples []string `json:"not_read_examples"`
	ArchivesNotRead int      `json:"archives_not_read"`

	// LinkFiles is how many programs and libraries were read for the
	// libraries they need (package linking), LinkSeconds how long finding
	// those libraries took after the search, and WholeDisk whether the
	// whole machine was searched: only then does a library that nothing
	// links mean anything.
	LinkFiles   int     `json:"link_files"`
	LinkSeconds float64 `json:"link_seconds"` // finding the libraries, after the search
	WholeDisk   bool    `json:"whole_disk"`
}

// DiskEncryption is what was found of encrypted volumes.
type DiskEncryption struct {
	Volumes []EncryptedVolume `json:"volumes"`
	// NotChecked says why volumes could not be listed at all.
	NotChecked string `json:"not_checked,omitempty"`
	// DisksNotReadable counts disks that could not be looked at.
	DisksNotReadable int `json:"disks_not_readable"`
}

// TPM describes the machine's security chip. Anything the chip would not
// say is empty. The TPM reader fills it in (its tpm.Info is this type).
type TPM struct {
	Version      string `json:"version"` // "1.2" or "2.0"
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"` // the maker's "vendor string"
	Firmware     string `json:"firmware,omitempty"`
	// Note says why details are missing.
	Note string `json:"note,omitempty"`
}

// String is the TPM on one line, for example
// "TPM 2.0, IFX SLB9670, firmware 7.85.17.51968".
func (i TPM) String() string {
	text := "TPM " + i.Version
	if name := strings.TrimSpace(i.Manufacturer + " " + i.Model); name != "" {
		text += ", " + name
	}
	if i.Firmware != "" {
		text += ", firmware " + i.Firmware
	}
	return text
}
