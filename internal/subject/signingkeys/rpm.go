package signingkeys

// rpm (the Red Hat family, SUSE) checks each package's signature with
// the OpenPGP keys imported into its database. dnf (or zypper) imports a
// repository's key the first time a package from it is installed, from
// the file its settings name with "gpgkey=". So the keys trusted are the
// imported ones (read by asking rpm, in hostscan, as the database is not
// a file to read), and those the enabled repositories name, which will
// be imported when needed.
//
// "gpgcheck=0" turns the check of a repository's packages off, in its own
// settings or for all in dnf.conf. ("repo_gpgcheck=1" still has its list of
// packages checked, which holds each package's hash.)

import (
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// RPMKeyrings lists the key files the enabled rpm repositories name
// (/etc/yum.repos.d, /etc/zypp/repos.d), with the repositories using
// each, and the enabled repositories whose packages are not checked, whose
// keys are not listed. Keys named by web address are not fetched, and are
// left out.
func RPMKeyrings(root string) (keyrings []Keyring, unsigned []string) {
	defaults := dnfChecks(root)
	variables := dnfVariables(root)
	byPath := map[string][]string{}
	for _, folder := range []string{"etc/yum.repos.d", "etc/zypp/repos.d"} {
		files, _ := filepath.Glob(filepath.Join(root, folder, "*.repo"))
		for _, file := range files {
			for _, repository := range readRepoFile(file, defaults) {
				if !repository.packages && !repository.list {
					unsigned = appendNew(unsigned, repository.name)
					continue
				}
				for _, path := range repository.keys {
					path = expand(path, variables)
					if !exists(filepath.Join(root, path)) {
						continue
					}
					byPath[path] = appendNew(byPath[path], repository.name)
				}
			}
		}
	}
	paths := []string{}
	for path := range byPath {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		keyrings = append(keyrings, Keyring{Manager: "rpm", Path: path, Repositories: byPath[path]})
	}
	return keyrings, unsigned
}

// repoChecks says what is checked against a repository's keys: its packages
// (gpgcheck) and its list of them (repo_gpgcheck).
type repoChecks struct {
	packages, list bool
}

// dnfChecks reads what dnf's main settings say, for the repositories that do
// not say it themselves. With no setting at all the packages are taken to be
// checked: the distributions and zypper set it so, and to report otherwise
// would be a guess.
func dnfChecks(root string) repoChecks {
	checks := repoChecks{packages: true}
	for _, path := range []string{"etc/yum.conf", "etc/dnf/dnf.conf"} {
		for _, section := range readRepoFile(filepath.Join(root, path), checks) {
			if section.name == "main" {
				checks = section.repoChecks
			}
		}
	}
	return checks
}

// repoSettings is one repository from a .repo file.
type repoSettings struct {
	name string
	keys []string // the gpgkey files, as file paths
	repoChecks
}

// readRepoFile reads an INI-style .repo file: a "[name]" line starts each
// repository, followed by "key=value" lines; gpgkey can list several
// keys, separated by spaces or commas or on following indented lines, and the
// last gpgkey line counts. Disabled repositories (enabled=0) are left out.
// defaults are the checks made where a repository does not say.
func readRepoFile(file string, defaults repoChecks) []repoSettings {
	data, err := regularfile.Read(file)
	if err != nil {
		return nil
	}
	repositories := []repoSettings{}
	var current *repoSettings
	enabled, inKeys := true, false
	finish := func() {
		if current != nil && enabled {
			repositories = append(repositories, *current)
		}
		current, enabled, inKeys = nil, true, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";"):
			inKeys = false
		case strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]"):
			finish()
			current = &repoSettings{name: strings.Trim(trimmed, "[]"), repoChecks: defaults}
		case current == nil:
		case inKeys && (line[0] == ' ' || line[0] == '\t'):
			current.keys = append(current.keys, keyFiles(trimmed)...)
		default:
			name, value, _ := strings.Cut(trimmed, "=")
			name, value = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
			inKeys = name == "gpgkey"
			switch name {
			case "gpgkey":
				current.keys = keyFiles(value)
			case "enabled":
				enabled = repoSwitch(value)
			case "gpgcheck", "pkg_gpgcheck": // the second is dnf 5's and zypper's name
				current.packages = repoSwitch(value)
			case "repo_gpgcheck":
				current.list = repoSwitch(value)
			}
		}
	}
	finish()
	return repositories
}

// repoSwitch reads a yes-or-no value: on, unless it is a word for off.
func repoSwitch(value string) bool {
	switch strings.ToLower(value) {
	case "0", "no", "false", "off":
		return false
	}
	return true
}

// keyFiles keeps the local files from a gpgkey value, which can be written
// "file:///etc/pki/rpm-gpg/KEY", "file:/etc/..." or as a plain path, and be
// in quotes.
func keyFiles(value string) []string {
	files := []string{}
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		path := strings.TrimPrefix(strings.Trim(part, `"'`), "file:")
		if strings.HasPrefix(path, "///") {
			path = path[2:]
		}
		if strings.HasPrefix(path, "/") {
			files = append(files, path)
		}
	}
	return files
}

// dnfVariables are the values dnf puts in place of $releasever and the
// like in repository settings: from the system's version
// (/etc/os-release: VERSION_ID 10.0 gives releasever 10, as on AlmaLinux
// and Rocky, releasever_major 10 and releasever_minor 0) and the
// machine's architecture, overridden by files in /etc/dnf/vars.
func dnfVariables(root string) map[string]string {
	variables := map[string]string{}
	if data, err := regularfile.Read(filepath.Join(root, "etc/os-release")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if value, found := strings.CutPrefix(line, "VERSION_ID="); found {
				version := strings.Trim(value, `"' `)
				major, minor, _ := strings.Cut(version, ".")
				variables["releasever"], variables["releasever_major"], variables["releasever_minor"] = major, major, minor
			}
		}
	}
	architecture := map[string]string{"amd64": "x86_64", "arm64": "aarch64", "386": "i386", "ppc64le": "ppc64le", "s390x": "s390x"}[runtime.GOARCH]
	variables["arch"], variables["basearch"] = architecture, architecture
	files, _ := filepath.Glob(filepath.Join(root, "etc/dnf/vars/*"))
	for _, file := range files {
		if data, err := regularfile.Read(file); err == nil {
			variables[filepath.Base(file)] = strings.TrimSpace(string(data))
		}
	}
	return variables
}

// expand puts the variables' values in place of $name and ${name}, the
// longest names first so $releasever_major is not read as $releasever.
func expand(text string, variables map[string]string) string {
	names := []string{}
	for name := range variables {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	for _, name := range names {
		text = strings.ReplaceAll(text, "${"+name+"}", variables[name])
		text = strings.ReplaceAll(text, "$"+name, variables[name])
	}
	return text
}
