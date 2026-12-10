package hostscan

// This file collects the parts of a host report after the machine itself:
// libraries, FIPS mode, the crypto policy, openssl.cnf, Java and packages. Each
// step adds what it finds to the report, and anything that goes wrong to
// its problems, without stopping the others.

import (
	"fmt"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/host/containers"
	"github.com/clavesight/clavesight/host/java"
	"github.com/clavesight/clavesight/host/libfiles"
	"github.com/clavesight/clavesight/host/packages"
	"github.com/clavesight/clavesight/host/sysconfig"
	"github.com/clavesight/clavesight/protocols/sshscan"
	"github.com/clavesight/clavesight/protocols/tlsscan"
)

// readsLibraryFolders says whether this system's library folders are
// searched yet: Linux, FreeBSD and Windows. macOS comes in a later phase.
func readsLibraryFolders() bool {
	return runtime.GOOS == "linux" || runtime.GOOS == "freebsd" || runtime.GOOS == "windows"
}

// collectLibraries finds the libraries (see package libfiles). It also
// returns them as libfiles found them, for the OpenSSL folders.
func collectLibraries(report *Report, root string) []libfiles.Found {
	if !readsLibraryFolders() {
		report.Notes = append(report.Notes, fmt.Sprintf(
			"The system's library folders are only searched on Linux, FreeBSD and Windows so far, not on %s (the disk search covers every system).", runtime.GOOS))
		return nil
	}
	found, problems := libfiles.Find(root)
	report.Problems = append(report.Problems, problems...)
	for _, f := range found {
		report.Libraries = append(report.Libraries, Library{
			Name:            f.Name,
			UpstreamVersion: f.Version,
			Path:            f.Path,
			Description:     f.Description,
			FoundBy:         "library folder",
			Capabilities:    f.Capabilities,
			Primitives:      f.Primitives,
		})
	}
	return found
}

// collectPackages asks the package manager which package each library
// and each Java came from, and lists the other cryptography packages
// installed. rpm, dpkg, apk and FreeBSD's pkg are supported so far (see
// packages.FindManager).
func collectPackages(report *Report) {
	if runtime.GOOS == "windows" {
		collectWindowsPrograms(report)
		return
	}
	manager, installed, problems := packages.FindManager(report.Machine.OSID)
	report.Problems = append(report.Problems, problems...)
	if manager == nil {
		report.Notes = append(report.Notes, packages.SupportedNote())
		return
	}
	report.PackageManager = manager.Name()

	owners := map[string]bool{} // package names that own a library found
	for i := range report.Libraries {
		library := &report.Libraries[i]
		if containers.Top(library.Path) != "" {
			continue // in a container or image: this machine's packages do not own it
		}
		owner, found, err := manager.Owner(library.Path)
		if err != nil {
			report.Problems = append(report.Problems, err.Error())
			continue
		}
		if !found {
			if base, isBase := manager.(packages.BaseSystem); isBase && base.BaseSystemNote(library.Path) != "" {
				report.Notes = append(report.Notes, library.Name+": "+base.BaseSystemNote(library.Path))
				continue
			}
			report.Notes = append(report.Notes, fmt.Sprintf(
				"%s at %s does not belong to any package: installed by hand or by other software, so it is not updated with the system.",
				library.Name, library.Path))
			continue
		}
		library.Package = toPackage(owner)
		owners[owner.Name] = true
		// Libraries without version text (NSS, Nettle) get the
		// package's upstream version.
		// Their capabilities and primitives then come from that version.
		if library.UpstreamVersion == "" && owner.Upstream() != "" && !isOpenSSLProvider(library.Name) &&
			packageVersionIsLibrarys(library.Name, owner.Name) {
			library.UpstreamVersion = owner.Upstream()
			if len(library.Primitives) == 0 && len(library.Capabilities) == 0 {
				library.Capabilities, library.Primitives = libfiles.Details(library.Name, library.UpstreamVersion)
			}
		}
	}

	for i := range report.Java {
		j := &report.Java[i]
		file := j.VersionFrom
		if file == "" && len(j.SettingsFiles) > 0 {
			file = j.SettingsFiles[0]
		}
		if file == "" {
			continue
		}
		if containers.Top(file) != "" {
			continue
		}
		owner, found, err := manager.Owner(file)
		if err != nil {
			report.Problems = append(report.Problems, err.Error())
			continue
		}
		if !found {
			report.Notes = append(report.Notes, fmt.Sprintf(
				"Java at %s does not belong to any package: installed by hand or by other software, so it is not updated with the system.", j.Path))
			continue
		}
		j.Package = toPackage(owner)
		owners[owner.Name] = true
	}

	// Go programs and Java archives found by the disk search. There can be
	// hundreds, so they are looked up together where the package manager
	// allows it. One archive can hold several libraries, so each file is
	// asked about once.
	if batcher, can := manager.(packages.Batcher); can {
		paths := []string{}
		for _, program := range report.GoPrograms {
			paths = append(paths, program.Path)
		}
		for _, library := range report.JavaLibraries {
			paths = append(paths, library.Archive)
		}
		batcher.Prefetch(paths)
	}
	for i := range report.GoPrograms {
		if owner, found, err := manager.Owner(report.GoPrograms[i].Path); err == nil && found {
			report.GoPrograms[i].Package = toPackage(owner)
			owners[owner.Name] = true
		}
	}
	archiveOwners := map[string]*Package{}
	for i := range report.JavaLibraries {
		archive := report.JavaLibraries[i].Archive
		if _, asked := archiveOwners[archive]; !asked {
			archiveOwners[archive] = nil
			if owner, found, err := manager.Owner(archive); err == nil && found {
				archiveOwners[archive] = toPackage(owner)
				owners[owner.Name] = true
			}
		}
		report.JavaLibraries[i].Package = archiveOwners[archive]
	}

	for _, p := range installed {
		if packages.IsCrypto(p.Name) && !owners[p.Name] {
			report.Packages = append(report.Packages, *toPackage(p))
		}
	}
	// By name, so reports of the same machine can be compared.
	sort.Slice(report.Packages, func(i, j int) bool { return report.Packages[i].Name < report.Packages[j].Name })
}

// collectWindowsPrograms lists the installed programs (Windows has no
// package manager: they list themselves in the registry) that bring
// cryptography of their own, such as OpenSSL, Java, Python or a browser.
func collectWindowsPrograms(report *Report) {
	programs, err := packages.WindowsPrograms()
	if err != nil {
		report.Problems = append(report.Problems, "could not read the installed programs: "+err.Error())
		return
	}
	report.PackageManager = "Windows installed programs"
	for _, p := range programs {
		if packages.IsCryptoProgram(p.Name) {
			report.Packages = append(report.Packages, *toPackage(p))
		}
	}
	report.Notes = append(report.Notes, fmt.Sprintf(
		"%d installed programs read from the registry; those listed under packages bring cryptography of their own (OpenSSL, Java, Python, browsers and the like). Windows does not say which program a file belongs to, so libraries have no package.",
		len(programs)))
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

// toPackage turns a package manager's answer into the report's form.
func toPackage(p packages.Package) *Package {
	return &Package{Manager: p.Manager, Name: p.Name, Version: p.FullVersion(), PURL: p.PURL(), Publisher: p.Publisher}
}

// collectConfiguration reads FIPS mode, the crypto policy and each
// OpenSSL's openssl.cnf.
func collectConfiguration(report *Report, root string, libraries []libfiles.Found) {
	report.FIPSMode = sysconfig.FIPSUnknown
	switch runtime.GOOS {
	case "linux":
		report.FIPSMode = sysconfig.ReadFIPS(root)
	case "windows":
		// The "System cryptography: Use FIPS compliant algorithms" switch.
		report.FIPSMode = sysconfig.ReadSystemWindowsFIPS()
		if report.FIPSMode == sysconfig.FIPSOn {
			report.Notes = append(report.Notes,
				"Windows' FIPS mode switch is on: SChannel then leaves out curve25519 (x25519), which is not FIPS approved, even where its list names it; on Windows Server 2025 and the Server 2028 preview nothing else changed (the TLS versions, every cipher suite and the ML-KEM groups stayed). (Microsoft no longer recommends this switch.)")
		}
	}

	policy, err := sysconfig.ReadCryptoPolicy(root)
	if err != nil {
		report.Problems = append(report.Problems, "could not read the crypto policy: "+err.Error())
	}
	if policy != nil {
		report.CryptoPolicy = describeCryptoPolicy(policy)
	}
	collectSSHServers(report, root, policy) // sshd.go
	collectSSHClients(report, root)         // sshclient.go

	// Each OpenSSL names the folder of its openssl.cnf; several versions
	// often share one. users lists the libraries for each folder.
	// followsFIPS notes the folders used by an OpenSSL that loads the
	// FIPS provider itself in FIPS mode.
	folders := []string{}
	users := map[string][]string{}
	followsFIPS := map[string]bool{}
	for _, library := range libraries {
		if library.OpenSSLDir == "" {
			continue
		}
		if users[library.OpenSSLDir] == nil {
			folders = append(folders, library.OpenSSLDir)
		}
		users[library.OpenSSLDir] = append(users[library.OpenSSLDir], library.Path)
		if library.FollowsFIPSMode {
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
			for _, library := range libraries {
				if library.OpenSSLDir == folder && library.ModulesDir != "" {
					report.Notes = append(report.Notes, "OpenSSL at "+library.Path+" does not follow the system's FIPS mode, and its "+
						config.Path+" does not switch on a fips provider, so programs using it are not limited to FIPS-approved algorithms.")
				}
			}
		}
		report.OpenSSLConfigs = append(report.OpenSSLConfigs, OpenSSLConfig{
			Path: config.Path, Libraries: users[folder], UsesCryptoPolicy: config.UsesCryptoPolicy,
			Includes: config.Includes, Providers: config.Providers, AutomaticProviders: automatic,
			Settings: config.Settings,
		})
	}
}

// describeCryptoPolicy turns the crypto policy's settings into lists of
// algorithms named as the network scan names them, with their primitives.
// (They are classified later, with everything else.)
func describeCryptoPolicy(policy *sysconfig.CryptoPolicy) *CryptoPolicy {
	described := &CryptoPolicy{
		Name: policy.Name, Base: policy.Base, SubPolicies: policy.SubPolicies,
		TLSVersions: []Algorithm{}, TLSGroups: []Algorithm{}, TLSSignatureSchemes: []Algorithm{},
		SSHServerKeyExchange: []Algorithm{}, SSHServerHostKeys: []Algorithm{}, Files: []string{},
		GnuTLSGroups: []Algorithm{}, NSSGroups: []Algorithm{}, LibsshKeyExchange: []Algorithm{}, SSHClientKeyExchange: []Algorithm{},
		GnuTLSSet: policy.GnuTLSGroupsSet, NSSSet: policy.NSSAllowedSet,
		LibsshSet: policy.LibsshKeyExchangeSet, SSHClientSet: policy.SSHClientKexSet,
	}
	if described.SubPolicies == nil {
		described.SubPolicies = []string{}
	}

	if policy.OpenSSLSettingsFile != "" {
		described.Files = append(described.Files, policy.OpenSSLSettingsFile)
		names, primitives := tlsscan.VersionsBetween(policy.TLSMinProtocol, policy.TLSMaxProtocol)
		for i, name := range names {
			described.TLSVersions = append(described.TLSVersions, Algorithm{Name: name, Primitives: primitives[i]})
		}
		seen := map[string]bool{} // aliases ("x25519_mlkem768") repeat a group
		for _, name := range policy.TLSGroups {
			canonical, primitives, _ := tlsscan.GroupByName(name)
			if !seen[canonical] {
				seen[canonical] = true
				described.TLSGroups = append(described.TLSGroups, Algorithm{Name: canonical, Primitives: orEmpty(primitives)})
			}
		}
		if !policy.TLSGroupsSet {
			described.TLSGroupsNote = "not set by the policy: OpenSSL's own default groups apply"
		}
		for _, name := range policy.TLSSignatures {
			canonical, primitives, _ := tlsscan.SignatureSchemeByName(name)
			if !seen[canonical] {
				seen[canonical] = true
				described.TLSSignatureSchemes = append(described.TLSSignatureSchemes, Algorithm{Name: canonical, Primitives: orEmpty(primitives)})
			}
		}
	}

	if policy.SSHSettingsFile != "" {
		described.Files = append(described.Files, policy.SSHSettingsFile)
		for _, name := range policy.SSHServerKeyExchange {
			described.SSHServerKeyExchange = append(described.SSHServerKeyExchange,
				Algorithm{Name: name, Primitives: orEmpty(sshscan.KeyExchangePrimitives(name))})
		}
		for _, name := range policy.SSHServerHostKeys {
			described.SSHServerHostKeys = append(described.SSHServerHostKeys,
				Algorithm{Name: name, Primitives: orEmpty(sshscan.HostKeyAlgorithmPrimitives(name))})
		}
	}

	// GnuTLS writes "GROUP-X25519-MLKEM768", which the TLS tables know as
	// "X25519MLKEM768".
	if policy.GnuTLSSettingsFile != "" {
		described.Files = append(described.Files, policy.GnuTLSSettingsFile)
		for _, name := range policy.GnuTLSGroups {
			short := strings.TrimPrefix(name, "GROUP-")
			if strings.Contains(strings.ToUpper(short), "MLKEM") {
				short = strings.ReplaceAll(short, "-", "")
			}
			canonical, primitives, _ := tlsscan.GroupByName(short)
			described.GnuTLSGroups = append(described.GnuTLSGroups, Algorithm{Name: canonical, Primitives: orEmpty(primitives)})
		}
	}
	// NSS's allow list holds all kinds of algorithms; only the key exchange
	// groups are kept.
	if policy.NSSSettingsFile != "" {
		described.Files = append(described.Files, policy.NSSSettingsFile)
		for _, name := range policy.NSSAllowed {
			if canonical, primitives, found := tlsscan.GroupByName(name); found {
				described.NSSGroups = append(described.NSSGroups, Algorithm{Name: canonical, Primitives: orEmpty(primitives)})
			}
		}
	}
	if policy.LibsshSettingsFile != "" {
		described.Files = append(described.Files, policy.LibsshSettingsFile)
		for _, name := range policy.LibsshKeyExchange {
			described.LibsshKeyExchange = append(described.LibsshKeyExchange,
				Algorithm{Name: name, Primitives: orEmpty(sshscan.KeyExchangePrimitives(name))})
		}
	}
	if policy.SSHClientSettingsFile != "" {
		described.Files = append(described.Files, policy.SSHClientSettingsFile)
		for _, name := range policy.SSHClientKeyExchange {
			described.SSHClientKeyExchange = append(described.SSHClientKeyExchange,
				Algorithm{Name: name, Primitives: orEmpty(sshscan.KeyExchangePrimitives(name))})
		}
	}
	return described
}

// orEmpty turns nil into an empty list, so the JSON shows [] rather than
// null.
func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// collectJava finds the Java installations and reads their settings (see
// package host/java).
func collectJava(report *Report, root string) {
	found, problems := java.Find(root, report.FIPSMode == sysconfig.FIPSOn)
	report.Problems = append(report.Problems, problems...)
	for _, f := range found {
		if f.Version == "" {
			report.Problems = append(report.Problems, "could not read the version of the Java at "+f.Path)
		}
		report.Java = append(report.Java, javaFromInstallation(f))
	}
}

// packageVersionIsLibrarys says whether a package's version can stand for
// the version of a library in it that has no version text of its own. For
// NSS, Nettle and liboqs the package must be named after the library
// (libnss3, nettle, liboqs): Firefox and Thunderbird ship their own NSS,
// and "firefox-esr 153" says nothing about which NSS that is.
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

// javaNamedGroupsNote is the one thing about a Java's TLS groups that no
// file shows: a program started with -Djdk.tls.namedGroups (on its command
// line, or in JAVA_TOOL_OPTIONS or JDK_JAVA_OPTIONS) uses exactly the
// groups listed, so leaving out X25519MLKEM768 removes ML-KEM. Unlike
// jdk.tls.disabledAlgorithms, it cannot be set in java.security.
const javaNamedGroupsNote = "Java 27 or later offers ML-KEM in TLS (X25519MLKEM768) by default, but a program started with -Djdk.tls.namedGroups " +
	"(on its command line, or in JAVA_TOOL_OPTIONS or JDK_JAVA_OPTIONS) uses only the groups it lists. That setting is not in any file, " +
	"so this scan cannot see it."

// noteJavaNamedGroups adds javaNamedGroupsNote once if any Java found
// offers ML-KEM in TLS.
func noteJavaNamedGroups(report *Report) {
	for _, j := range report.Java {
		if slices.Contains(j.Capabilities, java.CapabilityTLSMLKEM) {
			report.Notes = append(report.Notes, javaNamedGroupsNote)
			return
		}
	}
}

// javaFromInstallation turns a Java installation into the report's form.
func javaFromInstallation(f java.Installation) Java {
	j := Java{
		Path: f.Path, Version: f.Version, Vendor: f.Vendor, ImageType: f.ImageType,
		FoundBy: f.FoundBy, VersionFrom: f.VersionFrom,
		Capabilities: f.Capabilities, CapabilitiesNote: f.CapabilitiesNote, Primitives: f.Primitives,
		FollowsCryptoPolicy: f.FollowsCryptoPolicy, CryptoPolicyHow: f.CryptoPolicyHow,
		SettingsFiles: f.SettingsFiles, Providers: f.Providers, ProvidersNote: f.ProvidersNote,
		TLSDisabledAlgorithms: f.TLSDisabledAlgorithms, CertPathDisabledAlgorithms: f.CertPathDisabledAlgorithms,
		Checks: []JavaCheck{},
	}
	for _, c := range f.Checks {
		j.Checks = append(j.Checks, JavaCheck{Name: c.Name, Setting: c.Setting, Status: c.Status, Detail: c.Detail, Primitives: c.Primitives})
	}
	return j
}
