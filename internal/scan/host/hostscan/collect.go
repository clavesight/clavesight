package hostscan

// This file collects the parts of a host report after the machine itself:
// libraries, FIPS mode, the crypto policy, openssl.cnf, Java and packages. Each
// step adds what it finds to the report, and anything that goes wrong to
// its problems, without stopping the others.

import (
	"fmt"
	"runtime"
	"sort"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/packages"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/java"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// collectPackages asks the package manager which package each library
// and each Java came from, and lists the other cryptography packages
// installed. rpm, dpkg, apk and FreeBSD's pkg are supported so far (see
// packages.FindManager).
func collectPackages(report *hostreport.Report) {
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

	owners := map[string]bool{} // package names that own something found
	lookup := &ownerLookup{manager: manager, report: report}
	// The finders that come first (the libraries) ask before the Java
	// installations, where they always did.
	for _, finder := range list.Finders() {
		if _, leading := finder.(subject.Leading); leading {
			if owning, ok := finder.(subject.Owning); ok {
				for _, name := range owning.FindOwners(report, lookup) {
					owners[name] = true
				}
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
			j.NotFromPackage = true // shown in the report's PATH column
			continue
		}
		j.Package = toPackage(owner)
		owners[owner.Name] = true
	}

	// Programs the finders found (Go programs) and Java archives found by
	// the disk search. There can be hundreds, so they are looked up together
	// where the package manager allows it. One archive can hold several
	// libraries, so each file is asked about once.
	owned := []subject.Owned{}
	for _, finder := range list.Finders() {
		if _, owning := finder.(subject.Owning); owning {
			continue // asked above
		}
		if o, ok := finder.(subject.Owned); ok {
			owned = append(owned, o)
		}
	}
	if batcher, can := manager.(packages.Batcher); can {
		paths := []string{}
		for _, o := range owned {
			paths = append(paths, o.Paths(report)...)
		}
		batcher.Prefetch(paths)
	}
	for _, o := range owned {
		for _, path := range o.Paths(report) {
			if owner, found, err := manager.Owner(path); err == nil && found {
				o.SetPackage(report, path, toPackage(owner))
				owners[owner.Name] = true
			}
		}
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
func collectWindowsPrograms(report *hostreport.Report) {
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

// toPackage turns a package manager's answer into the report's form.
func toPackage(p packages.Package) *hostreport.Package {
	return &hostreport.Package{Manager: p.Manager, Name: p.Name, Version: p.FullVersion(), PURL: p.PURL(), Publisher: p.Publisher}
}

// collectFIPS reads whether the system is in FIPS mode. The libraries'
// configuration (OpenSSL's) depends on it, so it is read first.
func collectFIPS(report *hostreport.Report, root string) {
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
}

// collectJava finds the Java installations and reads their settings (see
// package host/java).
func collectJava(report *hostreport.Report, root string) {
	found, problems := java.Find(root, report.FIPSMode == sysconfig.FIPSOn)
	report.Problems = append(report.Problems, problems...)
	for _, f := range found {
		if f.Version == "" {
			report.Problems = append(report.Problems, "could not read the version of the Java at "+f.Path)
		}
		report.Java = append(report.Java, javaFromInstallation(f))
	}
}

// javaFromInstallation turns a Java installation into the report's form.
func javaFromInstallation(f java.Installation) hostreport.Java {
	j := hostreport.Java{
		Path: f.Path, Version: f.Version, Vendor: f.Vendor, ImageType: f.ImageType,
		FoundBy: f.FoundBy, VersionFrom: f.VersionFrom,
		Capabilities: f.Capabilities, CapabilitiesNote: f.CapabilitiesNote, Primitives: f.Primitives,
		FollowsCryptoPolicy: f.FollowsCryptoPolicy, CryptoPolicyHow: f.CryptoPolicyHow,
		SettingsFiles: f.SettingsFiles, Providers: f.Providers, ProvidersNote: f.ProvidersNote,
		TLSDisabledAlgorithms: f.TLSDisabledAlgorithms, CertPathDisabledAlgorithms: f.CertPathDisabledAlgorithms,
		Checks: []hostreport.JavaCheck{},
	}
	for _, c := range f.Checks {
		j.Checks = append(j.Checks, hostreport.JavaCheck{Name: c.Name, Setting: c.Setting, Status: c.Status, Detail: c.Detail, Primitives: c.Primitives})
	}
	return j
}

// orEmpty turns nil into an empty list, so the JSON shows [] rather than
// null.
func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// ownerLookup gives the finders the package manager (subject.OwnerLookup).
type ownerLookup struct {
	manager packages.Manager
	report  *hostreport.Report
}

// Owner asks the package manager who owns a file.
func (l *ownerLookup) Owner(path string) (subject.Owner, bool, error) {
	owner, found, err := l.manager.Owner(path)
	if err != nil || !found {
		return subject.Owner{}, found, err
	}
	return subject.Owner{Package: toPackage(owner), Name: owner.Name, Upstream: owner.Upstream()}, true, nil
}

// BaseSystemNote says where a file of the operating system's base comes
// from, on a system whose package manager has such files.
func (l *ownerLookup) BaseSystemNote(path string) string {
	if base, isBase := l.manager.(packages.BaseSystem); isBase {
		return base.BaseSystemNote(path)
	}
	return ""
}

// unique removes repeats from a sorted list.
func unique(sorted []string) []string {
	result := []string{}
	for i, item := range sorted {
		if i == 0 || item != sorted[i-1] {
			result = append(result, item)
		}
	}
	return result
}
