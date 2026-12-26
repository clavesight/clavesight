package packages

// dpkg is the package manager of Debian, Ubuntu and their relatives. It is
// asked through dpkg-query, which only reads dpkg's database.
//
// Two things differ from rpm:
//
//   - "dpkg-query -S file" names the owning package but not its version,
//     so the installed list is read once and the owner is looked up in it.
//   - On "merged /usr" systems /lib is a link to /usr/lib, but older
//     packages still record their files under /lib (and newer ones under
//     /usr/lib, whichever folder the scan found the file in). So a file
//     not found under one name is asked about under the other.

import (
	"errors"
	"fmt"
	"strings"
)

// ManagerDpkg is the Manager of a Debian package.
const ManagerDpkg = "dpkg"

// Dpkg asks dpkg-query.
type Dpkg struct {
	program string // the full path of dpkg-query
	distro  string // for the packages' purls: "debian", "ubuntu"

	// installed is read once, by Installed, and used by Owner to find
	// each owner's version. It is keyed by "name:arch" and by "name".
	installed map[string]Package

	// fetched holds what Prefetch found out: for each file name asked
	// about, the names of the packages owning it (none: not owned).
	fetched map[string][]string
}

// FindDpkg returns a Dpkg if dpkg-query is installed in a system folder,
// or nil. osID is the operating system's ID from os-release, for the
// purls.
func FindDpkg(osID string) *Dpkg {
	program := findProgram("dpkg-query")
	if program == "" {
		return nil
	}
	return &Dpkg{program: program, distro: Distro(osID)}
}

// Name names the package manager.
func (d *Dpkg) Name() string { return ManagerDpkg }

// dpkgFormat asks for one package per line, the fields separated by tabs.
// The status ("ii " for installed) comes first: dpkg also remembers
// packages that were removed but left their settings behind ("rc").
const dpkgFormat = "${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\n"

// Installed lists every installed package ("dpkg-query -W").
func (d *Dpkg) Installed() ([]Package, error) {
	output, err := run(d.program, "-W", "-f", dpkgFormat)
	if err != nil {
		return nil, fmt.Errorf("dpkg-query -W: %v", err)
	}
	list := parseDpkgList(string(output), d.distro)
	d.installed = map[string]Package{}
	for _, p := range list {
		d.installed[p.Name+":"+p.Arch] = p
		if _, seen := d.installed[p.Name]; !seen {
			d.installed[p.Name] = p
		}
	}
	return list, nil
}

// Owner returns the package a file belongs to ("dpkg-query -S"). found is
// false if no package owns it. Installed must have been called first.
func (d *Dpkg) Owner(path string) (owner Package, found bool, err error) {
	if d.installed == nil {
		if _, err := d.Installed(); err != nil {
			return Package{}, false, err
		}
	}
	for _, name := range []string{path, mergedUsrAlternative(path)} {
		if name == "" {
			continue
		}
		if names, asked := d.fetched[name]; asked {
			if p, known := d.firstKnown(names); known {
				return p, true, nil
			}
			continue
		}
		// -S takes a pattern; a path is matched exactly unless it
		// holds wildcard characters, which are therefore escaped.
		output, err := run(d.program, "-S", escapeWildcards(name))
		if errors.Is(err, errExitCode) {
			continue // "no path found matching pattern": try the other name
		}
		if err != nil {
			return Package{}, false, fmt.Errorf("dpkg-query -S %s: %v", path, err)
		}
		if p, known := d.firstKnown(parseDpkgOwners(string(output))); known {
			return p, true, nil
		}
	}
	return Package{}, false, nil
}

// firstKnown returns the first of the named packages that is installed. (A
// file shared by two packages is rare, and the first is enough.)
func (d *Dpkg) firstKnown(names []string) (Package, bool) {
	for _, name := range names {
		if p, known := d.installed[name]; known {
			return p, true
		}
	}
	return Package{}, false
}

// dpkgBatch is how many file names one "dpkg-query -S" is given.
const dpkgBatch = 200

// Prefetch asks about many files in a few runs of "dpkg-query -S": each run
// reads dpkg's whole file list, which takes a good part of a second, so
// asking about hundreds of programs one at a time takes minutes. A run that
// fails is left for Owner to ask again, file by file.
func (d *Dpkg) Prefetch(paths []string) {
	names := []string{}
	for _, path := range paths {
		names = append(names, path)
		if other := mergedUsrAlternative(path); other != "" {
			names = append(names, other)
		}
	}
	if d.fetched == nil {
		d.fetched = map[string][]string{}
	}
	for start := 0; start < len(names); start += dpkgBatch {
		batch := names[start:min(start+dpkgBatch, len(names))]
		args := []string{"-S"}
		for _, name := range batch {
			args = append(args, escapeWildcards(name))
		}
		// It ends with an error code if any file is not owned, and still
		// lists the owners of the others.
		output, err := run(d.program, args...)
		if err != nil && !errors.Is(err, errExitCode) {
			continue
		}
		for _, name := range batch {
			d.fetched[name] = nil
		}
		for _, line := range strings.Split(string(output), "\n") {
			if _, path, found := strings.Cut(line, ": /"); found {
				d.fetched["/"+path] = append(d.fetched["/"+path], parseDpkgOwners(line)...)
			}
		}
	}
}

// dpkgInPlace are the second status letters of packages whose files are all there: installed,
// unpacked (U), and those whose set-up failed (F) or waits for another package's (W, t). A
// service's set-up often fails in a container without systemd, and the service runs all the
// same. Left out are "c" (only the settings are left), "H" (half unpacked) and "n".
const dpkgInPlace = "iUFWt"

// parseDpkgList reads dpkg-query's output in dpkgFormat, keeping only packages whose files
// are in place.
func parseDpkgList(output, distro string) []Package {
	list := []Package{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(fields) != 4 || len(fields[0]) < 2 || !strings.ContainsRune(dpkgInPlace, rune(fields[0][1])) {
			continue
		}
		epoch, version, revision := splitDebianVersion(fields[2])
		list = append(list, Package{Manager: ManagerDpkg, Name: fields[1], Epoch: epoch,
			Version: version, Release: revision, Arch: fields[3], Distro: distro})
	}
	return list
}

// splitDebianVersion splits a Debian version, "[epoch:]upstream[-revision]",
// for example "1:10.0p1-7+deb13u4" into "1", "10.0p1" and "7+deb13u4".
// The revision is after the last hyphen (the upstream version may hold
// hyphens itself); packages made for Debian itself have none.
func splitDebianVersion(full string) (epoch, upstream, revision string) {
	upstream = full
	if before, after, found := strings.Cut(upstream, ":"); found {
		epoch, upstream = before, after
	}
	if at := strings.LastIndex(upstream, "-"); at >= 0 {
		upstream, revision = upstream[:at], upstream[at+1:]
	}
	return epoch, upstream, revision
}

// parseDpkgOwners reads "dpkg-query -S" output for one file, such as
// "libssl3t64:amd64: /usr/lib/x86_64-linux-gnu/libssl.so.3", and returns
// the package names ("libssl3t64:amd64"). Several packages are separated by
// ", ". Lines about diversions ("diversion by x from: /file") are skipped.
func parseDpkgOwners(output string) []string {
	names := []string{}
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, "diversion by ") {
			continue
		}
		owners, _, found := strings.Cut(line, ": /")
		if !found {
			continue
		}
		for _, name := range strings.Split(owners, ", ") {
			names = append(names, strings.TrimSpace(name))
		}
	}
	return names
}

// mergedUsrFolders are the top-level folders that "merged /usr" systems
// make links to the folders of the same name under /usr.
var mergedUsrFolders = []string{"bin", "sbin", "lib", "lib32", "lib64", "libx32"}

// mergedUsrAlternative gives the other name of a file on a "merged /usr"
// system: /usr/lib/x for /lib/x and the other way round. It gives "" for
// a path in other folders.
func mergedUsrAlternative(path string) string {
	for _, folder := range mergedUsrFolders {
		if rest, found := strings.CutPrefix(path, "/usr/"+folder+"/"); found {
			return "/" + folder + "/" + rest
		}
		if rest, found := strings.CutPrefix(path, "/"+folder+"/"); found {
			return "/usr/" + folder + "/" + rest
		}
	}
	return ""
}

// escapeWildcards puts a backslash before the characters dpkg-query would
// otherwise read as wildcards, so a path is only matched exactly.
func escapeWildcards(path string) string {
	var escaped strings.Builder
	for _, c := range path {
		if strings.ContainsRune(`*?[]\`, c) {
			escaped.WriteRune('\\')
		}
		escaped.WriteRune(c)
	}
	return escaped.String()
}
