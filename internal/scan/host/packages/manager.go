package packages

import (
	"net/url"
	"runtime"
	"strings"
)

// Manager is a package manager clavesight can ask: rpm, dpkg, apk,
// pacman or FreeBSD's pkg so far.
// (Windows has no package manager; its installed programs are read
// separately, see windows.go.)
type Manager interface {
	// Name names the package manager: "rpm", "dpkg", "apk", "pacman", "pkg".
	Name() string
	// Installed lists every installed package.
	Installed() ([]Package, error)
	// Owner returns the package a file belongs to; found is false if no
	// package owns it.
	Owner(path string) (owner Package, found bool, err error)
}

// Batcher is a Manager that can look up the owners of many files at once,
// which is much quicker than one at a time. Prefetch asks; Owner then
// answers for those files without running anything.
type Batcher interface {
	Prefetch(paths []string)
}

// BaseSystem is a Manager on a system whose own base files are not
// packages (FreeBSD). BaseSystemNote explains a file no package owns that
// is part of the base system, or gives "" for any other file.
type BaseSystem interface {
	BaseSystemNote(path string) string
}

// FindManager finds this system's package manager and lists its
// installed packages. osID is the operating system's ID from os-release,
// for the purls.
//
// Every supported package manager that is installed is asked, and the one
// that lists the most packages is this system's. A system can have
// another's program without using it: Debian has an rpm package (for
// building rpm files) whose database is empty, and EPEL has dpkg.
//
// It returns nil if none lists any packages. problems holds the errors of
// the package managers that failed, to report if none worked.
//
// None is looked for on macOS. It has none of these itself, so any found
// there was added by hand or by Homebrew, and running it (perhaps as
// root) would run a program an ordinary account may have replaced.
func FindManager(osID string) (manager Manager, installed []Package, problems []string) {
	if runtime.GOOS == "darwin" {
		return nil, nil, nil
	}
	candidates := []Manager{}
	if rpm := FindRPM(osID); rpm != nil {
		candidates = append(candidates, rpm)
	}
	if dpkg := FindDpkg(osID); dpkg != nil {
		candidates = append(candidates, dpkg)
	}
	if apk := FindAPK(osID); apk != nil {
		candidates = append(candidates, apk)
	}
	if pacman := FindPacman(osID); pacman != nil {
		candidates = append(candidates, pacman)
	}
	if pkg := FindPkg(); pkg != nil {
		candidates = append(candidates, pkg)
	}

	for _, candidate := range candidates {
		list, err := candidate.Installed()
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if len(list) > len(installed) {
			manager, installed = candidate, list
		}
	}
	if manager != nil {
		problems = nil // the system's own package manager worked
	}
	return manager, installed, problems
}

// purlType gives the purl type for a package manager: purls name the
// package format ("deb"), not the program ("dpkg"), and Arch's after its library ("alpm"). FreeBSD packages have
// no official purl type yet (2026-12: still under discussion in the purl
// specification); "freebsd" is the one tools such as ScanCode use.
func purlType(manager string) string {
	switch manager {
	case ManagerDpkg:
		return "deb"
	case ManagerPkg:
		return "freebsd"
	case ManagerPacman:
		return "alpm"
	}
	return manager
}

// purlVersion escapes a version for a purl. The purl rules want "+"
// written as "%2B" (Debian versions often hold one, as in "7+deb13u4");
// url.PathEscape leaves it alone.
func purlVersion(version string) string {
	return strings.ReplaceAll(url.PathEscape(version), "+", "%2B")
}

// SupportedNote says which package managers are read, for a report on a
// system where none was found.
func SupportedNote() string {
	return "No supported package manager found (rpm for the Red Hat family, dpkg for Debian and Ubuntu, apk for Alpine, pacman for Arch Linux and pkg for FreeBSD are read so far), so library versions come from the files alone."
}
