package packages

// pkg is FreeBSD's package manager, for software from the ports
// collection (installed under /usr/local).
//
// Two things differ from the Linux package managers:
//
//   - /usr/sbin/pkg is only a small "bootstrap" program: on a machine
//     where pkg has not been installed yet, it offers to download and
//     install it. clavesight must never cause that, so it only runs the
//     real pkg, /usr/local/sbin/pkg, and treats a machine without it as
//     having no package manager.
//   - FreeBSD's base system (its own OpenSSL in /lib and /usr/lib,
//     OpenSSH, and so on) is not made of packages: it is installed and
//     updated as a whole, with freebsd-update. So base system files have
//     no owner in pkg's database, which does not mean they were installed
//     by hand (see BaseSystemNote). (FreeBSD 15 can also install the base
//     system as packages, "pkgbase"; their files then do have owners.)

import (
	"errors"
	"fmt"
	"strings"
)

// ManagerPkg is the Manager of a FreeBSD package.
const ManagerPkg = "pkg"

// realPkg is where the real pkg program is installed (see above).
const realPkg = "/usr/local/sbin/pkg"

// Pkg asks FreeBSD's pkg program.
type Pkg struct {
	program string // the full path of pkg

	// installed is read once, by Installed, and used by Owner. It is
	// keyed by "name-version", as pkg which names a package.
	installed map[string]Package
}

// FindPkg returns a Pkg if the real pkg program is installed, or nil.
func FindPkg() *Pkg {
	if !isProgram(realPkg) {
		return nil
	}
	return &Pkg{program: realPkg}
}

// Name names the package manager.
func (p *Pkg) Name() string { return ManagerPkg }

// pkgFormat asks for one package per line, the fields separated by tabs:
// name, version and ABI ("FreeBSD:15:amd64", whose last part is the
// processor architecture).
const pkgFormat = "%n\t%v\t%q"

// Installed lists every installed package ("pkg query"). It only reads
// the local database; nothing is fetched.
func (p *Pkg) Installed() ([]Package, error) {
	output, err := run(p.program, "query", pkgFormat)
	if err != nil {
		return nil, fmt.Errorf("pkg query: %v", err)
	}
	list := parsePkgList(string(output))
	p.installed = map[string]Package{}
	for _, installed := range list {
		p.installed[installed.Name+"-"+installed.Version] = installed
	}
	return list, nil
}

// Owner returns the package a file belongs to ("pkg which -q"). found is
// false if no package owns it; pkg then ends with an error code.
func (p *Pkg) Owner(path string) (owner Package, found bool, err error) {
	if p.installed == nil {
		if _, err := p.Installed(); err != nil {
			return Package{}, false, err
		}
	}
	output, err := run(p.program, "which", "-q", path)
	if errors.Is(err, errExitCode) {
		return Package{}, false, nil // "was not found in the database"
	}
	if err != nil {
		return Package{}, false, fmt.Errorf("pkg which %s: %v", path, err)
	}
	// With -q, pkg prints only the package, as "name-version".
	nameVersion := strings.TrimSpace(firstLine(string(output)))
	if installed, known := p.installed[nameVersion]; known {
		return installed, true, nil
	}
	return Package{}, false, nil
}

// baseSystemFolders hold FreeBSD's base system; software from packages is
// installed under /usr/local instead.
var baseSystemFolders = []string{"/lib/", "/libexec/", "/bin/", "/sbin/", "/usr/lib/", "/usr/lib32/",
	"/usr/libexec/", "/usr/bin/", "/usr/sbin/"}

// BaseSystemNote explains a file no package owns when it is part of
// FreeBSD's base system, which is not made of packages; "" for any other
// file.
func (p *Pkg) BaseSystemNote(path string) string {
	for _, folder := range baseSystemFolders {
		if strings.HasPrefix(path, folder) {
			return path + " is part of the FreeBSD base system, which is installed and updated as a whole (freebsd-update), not as packages; its version is the system's."
		}
	}
	return ""
}

// parsePkgList reads "pkg query" output in pkgFormat. FreeBSD versions
// are kept whole, as pkg writes them ("1.9.17p2_3": "_3" is the port's
// own revision, and ",1" at the end would be an epoch).
func parsePkgList(output string) []Package {
	list := []Package{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(fields) != 3 || fields[0] == "" {
			continue
		}
		arch := fields[2]
		if at := strings.LastIndex(arch, ":"); at >= 0 {
			arch = arch[at+1:]
		}
		list = append(list, Package{Manager: ManagerPkg, Name: fields[0], Version: fields[1], Arch: arch})
	}
	return list
}
