package packages

// apk is Alpine Linux's package manager. It names packages and versions
// joined by hyphens ("libcrypto3-3.5.10-r0"), so the two are split here:
// an Alpine version never holds a hyphen of its own, except before the
// package release ("-r0"), so the version is the last two hyphen-separated
// parts, and the name is everything before them.

import (
	"errors"
	"fmt"
	"strings"
)

// ManagerAPK is the Manager of an Alpine package.
const ManagerAPK = "apk"

// APK asks the apk program.
type APK struct {
	program string // the full path of apk
	distro  string // for the packages' purls: "alpine"

	// installed is read once, by Installed, and used by Owner to find
	// each owner's architecture. It is keyed by "name-version".
	installed map[string]Package
}

// FindAPK returns an APK if apk is installed in a system folder, or nil.
// osID is the operating system's ID from os-release, for the purls.
func FindAPK(osID string) *APK {
	program := findProgram("apk")
	if program == "" {
		return nil
	}
	return &APK{program: program, distro: Distro(osID)}
}

// Name names the package manager.
func (a *APK) Name() string { return ManagerAPK }

// Installed lists every installed package ("apk list --installed").
func (a *APK) Installed() ([]Package, error) {
	output, err := run(a.program, "list", "--installed")
	if err != nil {
		return nil, fmt.Errorf("apk list --installed: %v", err)
	}
	list := parseAPKList(string(output), a.distro)
	a.installed = map[string]Package{}
	for _, p := range list {
		a.installed[p.Name+"-"+p.FullVersion()] = p
	}
	return list, nil
}

// Owner returns the package a file belongs to ("apk info --who-owns").
// found is false if no package owns it. apk ends with an error code for a
// file no package owns.
func (a *APK) Owner(path string) (owner Package, found bool, err error) {
	if a.installed == nil {
		if _, err := a.Installed(); err != nil {
			return Package{}, false, err
		}
	}
	output, err := run(a.program, "info", "--who-owns", path)
	if errors.Is(err, errExitCode) {
		return Package{}, false, nil // "Could not find owner package"
	}
	if err != nil {
		return Package{}, false, fmt.Errorf("apk info --who-owns %s: %v", path, err)
	}
	nameVersion := parseAPKOwner(string(output))
	if nameVersion == "" {
		return Package{}, false, nil
	}
	if p, known := a.installed[nameVersion]; known {
		return p, true, nil
	}
	// Not in the list (it should always be): split the name instead,
	// without the architecture.
	name, version, release, ok := splitAPKNameVersion(nameVersion)
	if !ok {
		return Package{}, false, nil
	}
	return Package{Manager: ManagerAPK, Name: name, Version: version, Release: release, Distro: a.distro}, true, nil
}

// parseAPKList reads "apk list --installed" output, one package per line:
//
//	libcrypto3-3.5.10-r0 x86_64 {openssl} (Apache-2.0) [installed]
//
// The first field is the name and version, the second the architecture.
// Lines in any other form (warnings, say) are skipped.
func parseAPKList(output, distro string) []Package {
	list := []Package{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.Contains(line, "[installed") {
			continue
		}
		name, version, release, ok := splitAPKNameVersion(fields[0])
		if !ok {
			continue
		}
		list = append(list, Package{Manager: ManagerAPK, Name: name, Version: version,
			Release: release, Arch: fields[1], Distro: distro})
	}
	return list
}

// parseAPKOwner reads "apk info --who-owns" output for one file, such as
// "/usr/lib/libcrypto.so.3 is owned by libcrypto3-3.5.10-r0", and returns
// the owner's name and version ("libcrypto3-3.5.10-r0"), or "".
func parseAPKOwner(output string) string {
	for _, line := range strings.Split(output, "\n") {
		if _, owner, found := strings.Cut(line, " is owned by "); found {
			return strings.TrimSpace(owner)
		}
	}
	return ""
}

// splitAPKNameVersion splits "py3-cryptography-44.0.0-r0" into the name
// "py3-cryptography", the version "44.0.0" and the release "r0". ok is
// false if it does not end in a version and an "-rN" release.
func splitAPKNameVersion(nameVersion string) (name, version, release string, ok bool) {
	parts := strings.Split(nameVersion, "-")
	if len(parts) < 3 {
		return "", "", "", false
	}
	release = parts[len(parts)-1]
	version = parts[len(parts)-2]
	name = strings.Join(parts[:len(parts)-2], "-")
	if !strings.HasPrefix(release, "r") || version == "" || version[0] < '0' || version[0] > '9' {
		return "", "", "", false
	}
	return name, version, release, true
}
