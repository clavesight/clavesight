// Package hostscan scans the machine clavesight runs on ("clavesight
// host"): which cryptographic libraries and runtimes are installed, which
// versions, and how the system is set up to use them. It is the
// counterpart of the scanner package, which looks at servers from the
// network.
//
// It reports:
//
//   - the machine: name, operating system, addresses, administrator rights;
//   - the cryptographic libraries in the folders the system loads
//     libraries from (Linux, FreeBSD and Windows), with their versions
//     read from the files, and OpenSSL 3's provider modules;
//   - for each, the package it came from, and other cryptography packages
//     installed (rpm, dpkg, apk or FreeBSD pkg; on Windows the installed
//     programs);
//   - FIPS mode, Red Hat's system-wide crypto policy (with every algorithm
//     it allows, classified like the network scan's), and openssl.cnf;
//   - the trust stores (Linux, FreeBSD, Windows and each Java) and the
//     root CAs in them;
//   - Java installations and their security settings;
//   - on Windows, what SChannel (Windows' TLS) allows, Windows'
//     cryptography files and the algorithms CNG offers;
//   - with the disk search, bundled libraries and Java, libraries inside
//     Java archives, and Go programs.
//
// As with the network scans, the scanner records facts, and the security
// policy (package policy) judges them.
package hostscan

import (
	"time"

	"github.com/clavesight/clavesight/host/java"
	"github.com/clavesight/clavesight/host/running"
	"github.com/clavesight/clavesight/host/tpm"
	"github.com/clavesight/clavesight/policy"
)

// Report is the result of scanning one machine. Its JSON form is what
// "clavesight host -json" prints and what the results file stores.
type Report struct {
	// caBundles are the CA bundle files the disk search found (read later,
	// with the trust stores).
	caBundles []string
	// nodeLists are the Node.js programs the disk search found, which carry
	// a list of root certificates of their own.
	nodeLists []string
	// goRootLists are the Go programs the disk search found that carry
	// Go's fallback list of root certificates.
	goRootLists []string
	// chromiumLists are the programs the disk search found with Chromium's
	// own list of root certificates in them.
	chromiumLists []string
	// containerRuns are the programs running in each container whose
	// certificates were read, by the container's name.
	containerRuns map[string]*running.Result
	// rubyCerts are the certificate files of RubyGems' ssl_certs folders.
	rubyCerts []string
	// inventoryFiles are the certificate and private key files the disk
	// search found (read later, by diskcerts.go, once the trust stores and
	// the machine's certificates are known), and inventoryLeftOut counts
	// those left out by where they are.
	inventoryFiles   []string
	inventoryLeftOut map[string]int

	// Mode is always "host", so JSON readers can tell these reports from
	// server reports and client reports ("client").
	Mode string `json:"mode"`

	// Machine describes the machine that was scanned.
	Machine Machine `json:"machine"`

	ScanStarted         time.Time `json:"scan_started"`
	ScanDurationSeconds float64   `json:"scan_duration_seconds"`

	// PQReadiness sums up whether this machine's TLS and SSH can use
	// post-quantum key exchange, and why (readiness.go). nil in reports
	// saved before it existed.
	PQReadiness *PQReadiness `json:"pq_readiness,omitempty"`

	// Running says what could be seen of the programs running during the
	// scan (inuse.go). nil if they were not read.
	Running *RunningPrograms `json:"running,omitempty"`

	// ContainerFolders says which folders in the paths above belong to a
	// container or image (containers.go).
	ContainerFolders []ContainerFolder `json:"container_folders,omitempty"`

	// TPM is the machine's security chip (host/tpm). nil if none was seen.
	TPM *tpm.Info `json:"tpm,omitempty"`

	// DiskEncryption lists encrypted volumes (diskcrypt.go). nil where
	// this is not looked for (anything but Linux and Windows).
	DiskEncryption *DiskEncryption `json:"disk_encryption,omitempty"`

	// VPN is what the machine's VPN settings say (vpn.go): strongSwan,
	// Libreswan and WireGuard. nil where none were found, and on Windows.
	VPN *VPNSettings `json:"vpn,omitempty"`

	// Libraries lists the cryptographic libraries found, sorted by name.
	Libraries []Library `json:"libraries"`

	// PackageManager names the package manager asked about packages
	// ("rpm"), or is empty if none supported was found. Packages lists
	// the cryptography packages installed that do not already appear as
	// a library's package (OpenSSH, crypto-policies and the like).
	PackageManager string    `json:"package_manager"`
	Packages       []Package `json:"packages"`

	// FIPSMode says whether the system runs in FIPS mode: "on", "off" or
	// "unknown" (from the Linux kernel; in a container, the host's).
	FIPSMode string `json:"fips_mode"`

	// CryptoPolicy is Red Hat's system-wide crypto policy, if the system
	// has one.
	CryptoPolicy *CryptoPolicy `json:"crypto_policy,omitempty"`

	// SSHServers are the OpenSSH server settings files found.
	SSHServers []SSHServer `json:"ssh_servers"`
	// SSHClients are the OpenSSH clients found, with their ssh_config.
	SSHClients []SSHClient `json:"ssh_clients"`

	// OpenSSLConfigs describes the openssl.cnf file of each OpenSSL found
	// (usually just one).
	OpenSSLConfigs []OpenSSLConfig `json:"openssl_configs"`

	// SChannel is what Windows' own TLS allows, and WindowsCrypto
	// describes Windows' cryptography files and the algorithms CNG
	// offers. Both are absent on other systems.
	SChannel *SChannel `json:"schannel,omitempty"`

	// DotNet is the .NET Framework and its TLS settings (Windows).
	DotNet *DotNetFramework `json:"dotnet_framework,omitempty"`
	// WinHTTP lists DefaultSecureProtocols where it is set (Windows).
	WinHTTP       []WinHTTPSetting `json:"winhttp,omitempty"`
	WindowsCrypto *WindowsCrypto   `json:"windows_crypto,omitempty"`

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
	Certificates []MachineCertificate `json:"certificates,omitempty"`
	RefusedCAs   []RefusedCAs         `json:"refused_cas"`

	// CertificateFiles and KeyFiles are the certificates and private keys
	// the disk search found in files, an inventory beyond what the
	// machine presents; FilesLeftOut counts the files left out, by why
	// (diskcerts.go). Private keys are described from their public part
	// only.
	CertificateFiles []CertificateFile `json:"certificate_files,omitempty"`
	KeyFiles         []KeyFile         `json:"key_files,omitempty"`
	FilesLeftOut     []FilesLeftOut    `json:"certificate_files_left_out,omitempty"`

	// StoreCertificates are the certificates in the machine's other
	// Windows certificate stores (Intermediate Certification
	// Authorities, Trusted Publishers...), the same inventory; those
	// listed elsewhere in the report are counted in
	// StoreCertificatesLeftOut (storecerts.go).
	StoreCertificates        []CertificateFile `json:"store_certificates,omitempty"`
	StoreCertificatesLeftOut []StoreLeftOut    `json:"store_certificates_left_out,omitempty"`

	// SigningKeys are the keys the package managers trust to sign
	// packages (apt, rpm, FreeBSD's pkg), and UnsignedRepositories the
	// repositories whose packages are not checked at all (pkg only).
	// SecureBoot is Secure Boot's state and keys. Both are graded as
	// "software-signing" keys (signingkeys.go).
	SigningKeys          []SigningKey      `json:"software_signing_keys,omitempty"`
	UnsignedRepositories []string          `json:"unsigned_repositories,omitempty"`
	SecureBoot           *SecureBootReport `json:"secure_boot,omitempty"`
	// KernelKeys is how Linux checks the modules it loads, and the keys
	// its keyrings trust (signingkeys.go).
	KernelKeys *KernelKeysReport `json:"kernel_keys,omitempty"`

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
	DiskSearch     *DiskSearch     `json:"disk_search,omitempty"`

	// NonCompliant summarises everything the policy classified as
	// non-compliant, one line each, and NotCoveredByPolicy everything it
	// has no rule for.
	NonCompliant       []string `json:"non_compliant"`
	NotCoveredByPolicy []string `json:"not_covered_by_policy"`

	// Notes explain the results; Problems are things that went wrong
	// during the scan (files that could not be read, and so on). Neither
	// stops the scan.
	Notes    []string `json:"notes"`
	Problems []string `json:"problems"`

	Policy *policy.Info `json:"policy"`
}

// Machine describes the scanned machine.
type Machine struct {
	// HostName is the machine's name (or the name given with -machine).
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
	InternalAddresses []string `json:"internal_addresses,omitempty"`

	// Administrator says whether the scan ran with administrator (root)
	// rights: "yes", "no", or "unknown". Without them some files cannot
	// be read, and the results may be incomplete.
	Administrator string `json:"administrator"`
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

	// Description is extra text from the file, such as "Red Hat
	// Enterprise Linux 9 - OpenSSL FIPS Provider" or "FIPS build".
	Description string `json:"description,omitempty"`

	// FoundBy says how it was found: "library folder", "disk search" or
	// "package".
	FoundBy string `json:"found_by"`

	// Package is the installed package the file belongs to, if any.
	Package *Package `json:"package,omitempty"`
	// NotFromPackage: packages could be listed, and none owns the file,
	// so it was installed by hand or by other software and is not
	// updated with the system.
	NotFromPackage bool `json:"not_from_package,omitempty"`

	// Capabilities are notable things the library can do, such as
	// "TLS 1.3" or "ML-KEM"; Primitives are what the policy classifies.
	Capabilities []string `json:"capabilities"`
	Primitives   []string `json:"primitives"`

	// LinkedBy are the programs, and modules such as Python's _ssl, that
	// use this library file, directly or through other libraries, as
	// their files say (package linking). Libraries opened while a
	// program runs (plugins) are not seen this way. Empty if none, or if
	// the disk search did not run.
	LinkedBy []string `json:"linked_by,omitempty"`

	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`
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
	Path  string   `json:"path"` // its sshd_config
	Files []string `json:"files"`

	// Program is the sshd program, if found, and Version the OpenSSH
	// version written in it.
	Program string `json:"program,omitempty"`
	Version string `json:"version,omitempty"`
	// WindowsBuild: it is Microsoft's build of OpenSSH.
	WindowsBuild bool `json:"windows_build,omitempty"`

	// KexSetting is KexAlgorithms as written ("" if not set: sshd's
	// default), and KexSetIn the file it is in.
	KexSetting string `json:"kex_algorithms_setting,omitempty"`
	KexSetIn   string `json:"set_in,omitempty"`

	// KeyExchange lists the names the setting allows or adds, classified,
	// unless they come from the crypto policy (listed there).
	KeyExchange []Algorithm `json:"key_exchange"`

	// Classification and Reason judge sshd itself on the key exchanges it
	// really uses (its built-in list or what the setting makes of it), as
	// the readiness answer works them out. Empty when that is not known.
	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`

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
	UserCAKeys []SSHAuthorityKey `json:"user_ca_keys,omitempty"`
	// HostCertificates are the OpenSSH certificates the HostCertificate
	// lines name: a host key signed by a certificate authority's key.
	HostCertificates []SSHHostCertificate `json:"host_certificates,omitempty"`
	// AuthorizedKeys sums up the users' keys that can log in
	// (authorizedkeys.go): only poor keys are listed by user.
	AuthorizedKeys *AuthorizedKeys `json:"authorized_keys,omitempty"`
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
	Path  string   `json:"path"` // its ssh_config
	Files []string `json:"files"`

	// Program is the ssh program, and Version the OpenSSH version written
	// in it.
	Program string `json:"program,omitempty"`
	Version string `json:"version,omitempty"`
	// WindowsBuild: it is Microsoft's build of OpenSSH.
	WindowsBuild bool `json:"windows_build,omitempty"`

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

	// Classification and Reason judge ssh itself on the key exchanges it
	// really uses (its built-in list or what the setting makes of it), as
	// the readiness answer works them out. Empty when that is not known.
	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`

	// HostAuthorities are the "@cert-authority" lines of the machine's
	// known hosts file: keys of authorities whose host certificates the
	// client accepts, for the hosts each names.
	HostAuthorities []SSHAuthorityKey `json:"host_authorities,omitempty"`

	// Overrides are KexAlgorithms settings in blocks of ssh_config for
	// particular hosts or conditions ("Host *.example.com"). They do not
	// change the answer for the machine, but they can for the connections
	// they name.
	Overrides []SSHClientOverride `json:"overrides"`

	// UserIncludes are Include lines that name a user's own files
	// ("~/.ssh/config.d/*"), which are not read.
	UserIncludes []string `json:"user_includes,omitempty"`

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
	// PostQuantum says whether the value gives a post-quantum key exchange
	// (a list that names one).
	PostQuantum bool `json:"post_quantum"`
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

	Type              string    `json:"type,omitempty"`
	Kind              string    `json:"kind,omitempty"`
	Bits              int       `json:"bits,omitempty"`
	Curve             string    `json:"curve,omitempty"`
	SHA256Fingerprint string    `json:"sha256_fingerprint,omitempty"`
	Comment           string    `json:"comment,omitempty"`
	Algorithm         Algorithm `json:"algorithm"`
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
	KeyKind string `json:"key_kind,omitempty"`
	Bits    int    `json:"bits,omitempty"`
	Curve   string `json:"curve,omitempty"`

	KeyID       string   `json:"key_id,omitempty"`
	Serial      uint64   `json:"serial,omitempty"`
	Principals  []string `json:"principals"`
	ValidAfter  string   `json:"valid_after,omitempty"`
	ValidBefore string   `json:"valid_before,omitempty"`
	// Expired says the certificate's end date has passed.
	Expired bool `json:"expired,omitempty"`

	// Authority is the certificate authority's key that signed it.
	Authority Algorithm `json:"authority"`
	// AuthorityKind, AuthorityBits, AuthorityCurve and AuthoritySHA256
	// describe it.
	AuthorityKind   string `json:"authority_kind,omitempty"`
	AuthorityBits   int    `json:"authority_bits,omitempty"`
	AuthorityCurve  string `json:"authority_curve,omitempty"`
	AuthoritySHA256 string `json:"authority_sha256_fingerprint,omitempty"`
}

// SSHHostKey is one host key of an OpenSSH server. Its public half is read
// (the .pub file next to the private key), so it needs no special rights.
type SSHHostKey struct {
	// Path is the private key file the configuration names; the public
	// key is read from Path + ".pub".
	Path string `json:"path"`

	// Type is the SSH key type ("ssh-ed25519"), Kind its family ("RSA",
	// "ECDSA", "Ed25519"), with Bits and Curve where they apply.
	Type  string `json:"type,omitempty"`
	Kind  string `json:"kind,omitempty"`
	Bits  int    `json:"bits,omitempty"`
	Curve string `json:"curve,omitempty"`

	// SHA256Fingerprint is in the form "ssh-keygen -l" shows.
	SHA256Fingerprint string `json:"sha256_fingerprint,omitempty"`

	// Algorithm is the key type as the network scan names and classifies
	// it, so a key here and one offered by a server compare directly.
	Algorithm Algorithm `json:"algorithm"`

	// NotOffered: HostKeyAlgorithms lists no algorithm that uses this key,
	// so sshd does not present it (a FIPS system's sshd leaves out Ed25519,
	// for example) even though the file is there.
	NotOffered bool `json:"not_offered,omitempty"`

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
	GnuTLSSet, NSSSet, LibsshSet, SSHClientSet bool `json:"-"`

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
// package host/dotnetprog), that will not use TLS 1.3 and so not ML-KEM:
// programs that can are not listed.
type DotNetProgram struct {
	Path   string `json:"path"`
	Target string `json:"built_for"` // the .NET Framework version, "4.5"
	Config string `json:"config,omitempty"`
	Why    string `json:"why"`

	Primitives     []string `json:"primitives"`
	Classification string   `json:"classification,omitempty"`
	Reason         string   `json:"reason,omitempty"`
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

	Primitives     []string `json:"primitives"`
	Classification string   `json:"classification,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

// SChannelKeySize is a smallest key size SChannel accepts. It is
// classified only when suites that use it are on.
type SChannelKeySize struct {
	Name           string   `json:"name"` // "Diffie-Hellman, as a client"
	Bits           int      `json:"bits"`
	Setting        string   `json:"setting"`
	Primitives     []string `json:"primitives"`
	Classification string   `json:"classification,omitempty"`
	Reason         string   `json:"reason,omitempty"`
}

// WindowsCrypto describes Windows' own cryptography.
type WindowsCrypto struct {
	// SystemFiles are Windows' cryptography files (CNG, SChannel,
	// CryptoAPI) with their versions.
	SystemFiles []WindowsFile `json:"system_files"`

	// CNGAlgorithms are the public-key algorithms CNG offers, as CNG
	// names them, and Capabilities the notable ones ("ML-KEM").
	CNGAlgorithms []CNGAlgorithm `json:"cng_algorithms"`
	Capabilities  []string       `json:"capabilities"`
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
	Name           string   `json:"name"`
	Primitives     []string `json:"primitives"`
	Classification string   `json:"classification,omitempty"`
	Reason         string   `json:"reason,omitempty"`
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
}

// JavaTLSMLKEM is the capability of a Java whose TLS offers ML-KEM, for the
// CBOM.
const JavaTLSMLKEM = java.CapabilityTLSMLKEM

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
	Package *Package `json:"package,omitempty"`
	// NotFromPackage: packages could be listed, and none owns this Java,
	// so it is not updated with the system.
	NotFromPackage bool `json:"not_from_package,omitempty"`

	Capabilities []string `json:"capabilities"`
	// CapabilitiesNote says why some are missing: Red Hat's Java in FIPS
	// mode does without EdDSA, ML-KEM and ML-DSA.
	CapabilitiesNote string   `json:"capabilities_note,omitempty"`
	Primitives       []string `json:"primitives"`

	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`

	// FollowsCryptoPolicy is "yes", "no" or "not applicable" (no crypto
	// policy on this machine); CryptoPolicyHow says how java.config is
	// brought in.
	FollowsCryptoPolicy string `json:"follows_crypto_policy"`
	CryptoPolicyHow     string `json:"crypto_policy_how,omitempty"`

	// SettingsFiles lists every settings file read, in order: java.security
	// first, then the files it brings in. Later files win.
	SettingsFiles []string `json:"settings_files"`

	// Providers are the security providers in force, in order of use.
	Providers     []string `json:"security_providers"`
	ProvidersNote string   `json:"security_providers_note,omitempty"`

	// The two settings that refuse algorithms, as in force.
	TLSDisabledAlgorithms      []string `json:"tls_disabled_algorithms"`
	CertPathDisabledAlgorithms []string `json:"certpath_disabled_algorithms"`

	// Checks says, for each known weakness, whether those settings refuse
	// it. What is not refused is classified by the policy.
	Checks []JavaCheck `json:"checks"`
}

// JavaCheck is one known weakness, and whether Java's settings refuse it.
type JavaCheck struct {
	Name       string   `json:"name"`
	Setting    string   `json:"setting"`
	Status     string   `json:"status"` // "disabled", "partly disabled" or "allowed"
	Detail     string   `json:"detail,omitempty"`
	Primitives []string `json:"primitives"`

	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// GoProgram is a program written in Go, found by the disk search (see
// package host/goprog). Its TLS is built in, so the system's settings do
// not apply to it.
type GoProgram struct {
	Path       string `json:"path"`
	GoVersion  string `json:"go_version"`
	MainModule string `json:"main_module,omitempty"`
	Version    string `json:"version,omitempty"`

	Package *Package `json:"package,omitempty"`

	// UsesTLS says whether crypto/tls is built in. The checks and the
	// classification are only given if it is.
	UsesTLS bool `json:"uses_crypto_tls"`

	// DefaultGODEBUG is the GODEBUG default recorded in the program,
	// which can bring back older behaviour.
	DefaultGODEBUG string   `json:"default_godebug,omitempty"`
	CryptoModules  []string `json:"crypto_modules"`

	Capabilities []string `json:"capabilities"`
	Primitives   []string `json:"primitives"`

	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`

	Checks []GoCheck `json:"checks"`
}

// GoCheck is one older TLS behaviour, and whether the program allows it
// by default.
type GoCheck struct {
	Name       string   `json:"name"`
	Setting    string   `json:"setting"` // what decides it: "tls10server=1" or "Go 1.21 default"
	Status     string   `json:"status"`  // "allowed" or "disabled"
	Primitives []string `json:"primitives"`

	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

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
	Package *Package `json:"package,omitempty"`

	IdentifiedBy string   `json:"identified_by"`
	Capabilities []string `json:"capabilities"`

	// Classification and Reason: the policy's verdict, for Bouncy
	// Castle's algorithms part (bcprov, bc-fips) and TLS part (bctls,
	// bctls-fips) only; empty for the other parts, which use those
	// algorithms, and other libraries.
	Classification string `json:"classification,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// DiskSearch says what the disk search covered.
type DiskSearch struct {
	Started []string `json:"started"`
	Skipped []string `json:"skipped"`

	Folders int     `json:"folders"`
	Files   int     `json:"files"`
	Seconds float64 `json:"seconds"`

	// Folders and archives that could not be read, with some examples.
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
