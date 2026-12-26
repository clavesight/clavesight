package packages

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Package is one installed package.
type Package struct {
	Manager string // "rpm", "dpkg"
	Name    string // "openssl-libs"
	Epoch   string // "1", or "" if none
	Version string // the upstream version, "3.5.9"
	Release string // the distribution's release, "1.el9_9" (Debian: the revision, "1~deb13u1")
	Arch    string // "x86_64", "noarch" (Debian: "amd64", "all")

	// Distro is the purl "namespace": who built the package, for example
	// "redhat" or "rocky" (see Distro).
	Distro string

	// Publisher is who made it, for Windows programs ("Microsoft
	// Corporation"), which have no package manager to name them.
	Publisher string
}

// FullVersion is the version as people usually write it: version and
// release, with the epoch in front if there is one ("1:3.5.9-1.el9_9").
// For a Debian package this is exactly Debian's own version string.
func (p Package) FullVersion() string {
	version := p.Version
	if p.Release != "" {
		version += "-" + p.Release
	}
	if p.Epoch != "" {
		version = p.Epoch + ":" + version
	}
	return version
}

// Upstream is the version of the software itself, without the
// distribution's additions: rpm and Debian keep those in Release already,
// while a FreeBSD version holds the port's revision ("3.10.2_1") and epoch
// (",1") in Version, which are cut off here.
func (p Package) Upstream() string {
	if p.Manager != ManagerPkg {
		return p.Version
	}
	version, _, _ := strings.Cut(p.Version, ",")
	if at := strings.LastIndex(version, "_"); at >= 0 {
		version = version[:at]
	}
	return version
}

// PURL is the package's standard identifier ("package URL"), as used in
// CycloneDX and other SBOM formats and by vulnerability tools, for example
// "pkg:rpm/redhat/openssl-libs@3.5.9-1.el9_9?arch=x86_64&epoch=1" or
// "pkg:deb/debian/openssh-server@1:10.0p1-7%2Bdeb13u4?arch=amd64". The
// purl rules differ in one point: an rpm's epoch is a qualifier, while a
// Debian or Arch package's is part of the version, as they write it.
//
// Windows programs have no package URL: there is no package repository to
// point at, so PURL gives "" for them.
func (p Package) PURL() string {
	if p.Manager == ManagerWindows {
		return ""
	}
	purl := "pkg:" + purlType(p.Manager) + "/"
	if p.Distro != "" {
		purl += url.PathEscape(p.Distro) + "/"
	}
	version := p.Version
	if p.Release != "" {
		version += "-" + p.Release
	}
	epochInVersion := p.Manager == ManagerDpkg || p.Manager == ManagerPacman
	if epochInVersion {
		version = p.FullVersion()
	}
	purl += url.PathEscape(p.Name) + "@" + purlVersion(version)
	qualifiers := []string{}
	if p.Arch != "" {
		qualifiers = append(qualifiers, "arch="+url.QueryEscape(p.Arch))
	}
	if p.Epoch != "" && !epochInVersion {
		qualifiers = append(qualifiers, "epoch="+url.QueryEscape(p.Epoch))
	}
	if len(qualifiers) > 0 {
		purl += "?" + strings.Join(qualifiers, "&")
	}
	return purl
}

// distros maps the operating system's ID (from /etc/os-release) to the
// purl namespace commonly used for its rpm packages.
var distros = map[string]string{
	"rhel": "redhat", "centos": "centos", "rocky": "rocky", "almalinux": "almalinux",
	"ol": "oracle", "fedora": "fedora", "amzn": "amazon",
	"sles": "suse", "sled": "suse", "opensuse-leap": "opensuse", "opensuse-tumbleweed": "opensuse",
}

// Distro gives the purl namespace for an operating system ID, or the ID
// itself if it is not in the table.
func Distro(osID string) string {
	if distro, known := distros[osID]; known {
		return distro
	}
	return osID
}

// ManagerRPM is the Manager of an rpm package.
const ManagerRPM = "rpm"

// RPM asks the rpm program.
type RPM struct {
	program string // the full path of rpm
	distro  string // for the packages' purls
}

// FindRPM returns an RPM if rpm is installed in a system folder, or nil.
// osID is the operating system's ID from os-release, for the purls.
func FindRPM(osID string) *RPM {
	program := findProgram("rpm")
	if program == "" {
		return nil
	}
	return &RPM{program: program, distro: Distro(osID)}
}

// Name names the package manager.
func (r *RPM) Name() string { return ManagerRPM }

// queryFormat asks rpm for one package per line, the fields separated by
// tabs. %{EPOCH} prints "(none)" when there is no epoch; older rpm
// versions (RHEL 7) have no %{EPOCHNUM}.
const queryFormat = "%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n"

// Installed lists every installed package ("rpm -qa").
func (r *RPM) Installed() ([]Package, error) {
	output, err := run(r.program, "-qa", "--queryformat", queryFormat)
	if err != nil {
		return nil, fmt.Errorf("rpm -qa: %v", err)
	}
	return parseRPMList(string(output), r.distro), nil
}

// Owner returns the package a file belongs to ("rpm -qf"). found is false
// if no package owns it (for example software installed by hand).
func (r *RPM) Owner(path string) (owner Package, found bool, err error) {
	output, err := run(r.program, "-qf", "--queryformat", queryFormat, path)
	if errors.Is(err, errExitCode) && strings.Contains(string(output), "is not owned by any package") {
		return Package{}, false, nil
	}
	if err != nil {
		return Package{}, false, fmt.Errorf("rpm -qf %s: %v", path, err)
	}
	list := parseRPMList(string(output), r.distro)
	if len(list) == 0 {
		return Package{}, false, nil
	}
	return list[0], true, nil // a file shared by two packages (rare): the first is enough
}

// parseRPMList reads rpm's output in queryFormat. Lines that are not in
// that format (such as "file /x is not owned by any package") are
// skipped.
func parseRPMList(output, distro string) []Package {
	list := []Package{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(fields) != 5 {
			continue
		}
		epoch := fields[1]
		if epoch == "(none)" {
			epoch = ""
		}
		list = append(list, Package{Manager: ManagerRPM, Name: fields[0], Epoch: epoch,
			Version: fields[2], Release: fields[3], Arch: fields[4], Distro: distro})
	}
	return list
}

// ImportedKeys returns the OpenPGP keys rpm checks package signatures
// with, ASCII-armoured, one after the other. Up to rpm 4.20 each
// imported key is a "gpg-pubkey" pseudo-package whose description is the
// key ("rpm -q gpg-pubkey"); rpm 6 keeps them in a key store of its own,
// listed by "rpmkeys --export", which is tried when the first way gives
// nothing. No keys gives an empty answer, not an error.
func (r *RPM) ImportedKeys() ([]byte, error) {
	output, err := run(r.program, "-q", "gpg-pubkey", "--queryformat", "%{DESCRIPTION}\n")
	if errors.Is(err, errExitCode) { // "package gpg-pubkey is not installed"
		output, err = nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("rpm -q gpg-pubkey: %v", err)
	}
	if len(output) > 0 {
		return output, nil
	}
	if rpmkeys := findProgram("rpmkeys"); rpmkeys != "" {
		if exported, err := run(rpmkeys, "--export"); err == nil {
			return exported, nil
		}
	}
	return nil, nil
}
