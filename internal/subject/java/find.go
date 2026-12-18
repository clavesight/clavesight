// Package java finds the Java installations on this machine and reads,
// without running Java, their version, their security providers, and the
// security settings in force (java.security, and on the RHEL family the
// crypto policy).
//
// A folder is a Java installation if it has bin/java (bin/java.exe on
// Windows) and a java.security file. The places looked in are listed in
// places (find_unix.go, find_windows.go); each is searched one or two
// folders deep, so vendor folders need no list of their own
// ("/opt/java/openjdk", "C:\Program Files\Eclipse Adoptium\jdk-21…").
package java

import (
	"github.com/clavesight/clavesight/internal/data/report/scalar"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
)

// Installation is one Java installation, as found.
type Installation struct {
	Path        string // the installation folder (symbolic links resolved)
	FoundBy     string // "JAVA_HOME", "Java folder" or "registry"
	Version     string // as written, for example "21.0.13.1" or "1.8.0_514"
	VersionFrom string // the file the version was read from
	Vendor      string // for example "Red Hat, Inc."
	ImageType   string // "JDK" or "JRE"

	Capabilities     []string
	CapabilitiesNote string // why some are missing, if they are
	Primitives       []string

	SecurityFile        string     // its java.security
	SettingsFiles       []string   // every settings file read, in order
	FollowsCryptoPolicy scalar.Tri // unknown: there is no crypto policy to follow
	CryptoPolicyHow     string     // how java.config is brought in, if it is
	Providers           []string   // security providers in force, in order
	ProvidersNote       string

	TLSDisabledAlgorithms      []string
	CertPathDisabledAlgorithms []string
	Checks                     []Check
}

// place is a folder that may hold Java installations, and how deep to
// look in it: 0 = the folder itself, 1 = its subfolders, 2 = theirs.
type place struct {
	path    string
	depth   int
	foundBy string
}

// locator gives where to read a system path: the path itself on the host
// (or under the tests' sample folder), or for a Java inside a container the
// same file as the container sees it (containers.View.Locate).
type locator func(path string) string

// onHost is the locator for the machine's own files.
func onHost(root string) locator {
	return func(path string) string { return inRoot(root, path) }
}

// Find finds and reads every Java installation. root is where the
// system's files are ("/" normally; tests use a folder of samples).
// fipsOn says whether the system is in FIPS mode. Problems (unreadable
// settings) are returned as text; they do not stop the search.
func Find(root string, fipsOn bool) ([]Installation, []string) {
	installations := []Installation{}
	problems := []string{}
	seen := map[string]bool{}

	for _, home := range candidates(root) {
		real := realPath(root, home.path)
		if seen[real] || !isJavaHome(onHost(root), real) {
			continue
		}
		seen[real] = true
		installation, problem := read(onHost(root), real, home.foundBy, fipsOn)
		if problem != "" {
			problems = append(problems, problem)
		}
		installations = append(installations, installation)
	}

	// A Java 8 JDK holds a JRE in its jre folder; both pass isJavaHome.
	// Keep only the JDK, which reads the same java.security.
	kept := []Installation{}
	for _, installation := range installations {
		if strings.EqualFold(filepath.Base(installation.Path), "jre") && seen[filepath.Dir(installation.Path)] {
			continue
		}
		kept = append(kept, installation)
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].Path < kept[j].Path })
	return kept, problems
}

// candidates lists every folder that might be a Java installation, from
// the places to look. Each folder is also tried with its jre subfolder
// (where Java 8 keeps its runtime) and its Contents/Home subfolder (where
// macOS keeps the installation inside "jdk-21.jdk").
func candidates(root string) []place {
	found := []place{}
	add := func(path, foundBy string) {
		found = append(found,
			place{path: path, foundBy: foundBy},
			place{path: filepath.Join(path, "jre"), foundBy: foundBy},
			place{path: filepath.Join(path, "Contents", "Home"), foundBy: foundBy})
	}
	for _, p := range places() {
		folders := []string{p.path}
		for level := 0; level < p.depth; level++ {
			deeper := []string{}
			for _, folder := range folders {
				entries, err := os.ReadDir(inRoot(root, folder))
				if err != nil {
					continue
				}
				for _, e := range entries {
					// Symbolic links are followed (RHEL's /usr/lib/jvm/jre
					// is one); realPath removes the repeats.
					deeper = append(deeper, filepath.Join(folder, e.Name()))
				}
			}
			folders = append(folders, deeper...)
		}
		for _, folder := range folders {
			add(folder, p.foundBy)
		}
	}
	return found
}

// ReadHome reads one Java installation found by the disk search (a folder
// holding bin/java). found is false if the folder is not a Java
// installation after all; problem is text for the report, if any. locate
// is nil, except for a Java inside a container.
func ReadHome(root, home string, fipsOn bool, locate func(path string) string) (installation Installation, found bool, problem string) {
	real := home
	if locate == nil {
		locate = onHost(root)
		real = realPath(root, home)
	}
	if !isJavaHome(locate, real) {
		return Installation{}, false, ""
	}
	installation, problem = read(locate, real, "disk search", fipsOn)
	return installation, true, problem
}

// isJavaHome says whether a folder is a Java installation.
func isJavaHome(locate locator, folder string) bool {
	program := "java"
	if runtime.GOOS == "windows" {
		program = "java.exe"
	}
	info, err := os.Stat(locate(filepath.Join(folder, "bin", program)))
	return err == nil && !info.IsDir() && findSecurityFile(locate, folder) != ""
}

// read reads one installation.
func read(locate locator, home, foundBy string, fipsOn bool) (Installation, string) {
	installation := Installation{
		Path: home, FoundBy: foundBy,
		Capabilities: []string{}, Primitives: []string{},
		SettingsFiles: []string{}, Providers: []string{},
		TLSDisabledAlgorithms: []string{}, CertPathDisabledAlgorithms: []string{}, Checks: []Check{},
	}

	var release version // zero if not known
	major := 0          // the major version, 0 if not known
	if id, ok := readIdentity(locate, home); ok {
		installation.Version, installation.VersionFrom, installation.Vendor, installation.ImageType = id.version, id.from, id.vendor, id.imageType
		if v, ok := parseVersion(id.version); ok {
			installation.Capabilities, installation.Primitives = details(v)
			major, release = v.major, v
		}
	}
	if installation.ImageType == "" {
		installation.ImageType = "JRE"
		if _, err := os.Stat(locate(filepath.Join(home, "bin", "javac"))); err == nil {
			installation.ImageType = "JDK"
		} else if _, err := os.Stat(locate(filepath.Join(home, "bin", "javac.exe"))); err == nil {
			installation.ImageType = "JDK"
		}
	}

	installation.SecurityFile = findSecurityFile(locate, home)
	s, err := readSettings(locate, home, installation.SecurityFile, fipsOn)
	if err != nil {
		return installation, "could not read the Java settings in " + home + ": " + err.Error()
	}
	installation.SettingsFiles = s.files
	installation.FollowsCryptoPolicy, installation.CryptoPolicyHow = scalar.ParseTri(s.followsPolicy), s.policyHow
	installation.Providers, installation.ProvidersNote = s.providers, s.providersNote
	installation.TLSDisabledAlgorithms = splitList(s.values[tlsSetting])
	installation.CertPathDisabledAlgorithms = splitList(s.values[certPathSetting])
	installation.Checks = runChecks(s.values)

	// What the Java's own files say about the hybrid group, which can
	// overrule the version (tlsgroups.go).
	switch tlsGroupState(locate, home) {
	case groupPresent:
		switch {
		case backportOnByDefault(installation.Vendor, release):
			// Judged like a Java 27, whose settings checks below then
			// apply to it too.
			installation.Capabilities = append(installation.Capabilities, CapabilityTLSMLKEM)
			installation.Primitives = []string{primitiveJava27}
		case major > 0 && major < 27:
			installation.Capabilities = append(installation.Capabilities, CapabilityTLSMLKEMBackport)
			installation.Primitives = []string{primitiveTLSMLKEMBackport}
		}
	case groupAbsent:
		if slices.Contains(installation.Capabilities, CapabilityTLSMLKEM) {
			installation.Capabilities = slices.DeleteFunc(installation.Capabilities, func(c string) bool { return c == CapabilityTLSMLKEM })
			installation.Primitives = append(installation.Primitives, primitiveTLSMLKEMOff)
		}
		installation.CapabilitiesNote = groupAbsentNote
	}

	if slices.Contains(installation.Capabilities, CapabilityTLSMLKEMBackport) && tlsMLKEMRefused(s.values) {
		installation.Capabilities = slices.DeleteFunc(installation.Capabilities, func(c string) bool { return c == CapabilityTLSMLKEMBackport })
		installation.Primitives = []string{primitiveTLSMLKEMOff}
		installation.CapabilitiesNote = tlsMLKEMNote
	}
	if slices.Contains(installation.Capabilities, CapabilityTLSMLKEM) && tlsMLKEMRefused(s.values) {
		installation.Capabilities = slices.DeleteFunc(installation.Capabilities, func(c string) bool { return c == CapabilityTLSMLKEM })
		installation.Primitives = append(installation.Primitives, primitiveTLSMLKEMOff)
		installation.CapabilitiesNote = tlsMLKEMNote
	}
	if s.fipsLimited {
		installation.Capabilities, installation.Primitives = limitToNSSFIPS(installation.Capabilities, installation.Primitives)
		installation.CapabilitiesNote = fipsNote
	}
	return installation, ""
}

// backportOnByDefault says whether a Java's backported hybrid group is
// known to be on without any setting. Only Oracle's Java 25.0.5 and later
// updates of 25 have been seen: 25.0.5.1 offered X25519MLKEM768 as a client
// and accepted it as a server (December 2026). Other vendors, and Oracle's
// backports to 17 and 21, have not been tried.
func backportOnByDefault(vendor string, v version) bool {
	return strings.HasPrefix(vendor, "Oracle") && v.major == 25 && v.update >= 5
}

// realPath resolves symbolic links in a system path, keeping it a system
// path (without root in front). If it cannot be resolved, it is returned
// as it was.
func realPath(root, path string) string {
	resolved, err := filepath.EvalSymlinks(inRoot(root, path))
	if err != nil {
		return path
	}
	if root == "" || root == "/" {
		return resolved
	}
	relative, err := filepath.Rel(root, resolved)
	if err != nil || strings.HasPrefix(relative, "..") {
		return path
	}
	return string(filepath.Separator) + relative
}

// inRoot gives where a system path is found: the path itself normally,
// or under the tests' sample folder. (filepath.Join would spoil Windows
// paths such as C:\Program Files when root is "/".)
func inRoot(root, path string) string {
	if root == "" || root == "/" {
		return path
	}
	return filepath.Join(root, path)
}
