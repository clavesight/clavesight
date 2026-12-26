package libfiles

// This file finds SSH libraries that are text, for programs in Python, JavaScript and
// Ruby. Each has an SSH of its own, and takes only the arithmetic from something else:
//
//	paramiko/transport.py               Paramiko (Python)
//	asyncssh/kex_dh.py                  AsyncSSH (Python)
//	ssh2/lib/protocol/constants.js      ssh2 (Node.js)
//	net/ssh/transport/algorithms.rb     Net::SSH (Ruby)
//
// The version says whether it knows ML-KEM. Whether it offers it depends on where the
// arithmetic comes from: for the two in Python that is the package "cryptography" in the
// folder beside them, so its version, and that of the OpenSSL in it, are read too. Package
// catalogue has the rules (measured 2026-12-26).

import (
	"bytes"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// sshLibrary is one of them.
type sshLibrary struct {
	name, language string
	file           string // the file it is known by: the end of its path
	holds          string // something that is in it, in case another has that path
	version        func(folder string) string
	python         bool
}

var sshLibraries = []sshLibrary{
	{catalogue.Paramiko, "Python", "paramiko/transport.py", "_preferred_kex", pythonVersion("paramiko", "_version.py"), true},
	{catalogue.AsyncSSH, "Python", "asyncssh/kex_dh.py", "register_kex_alg", pythonVersion("asyncssh", "version.py"), true},
	{catalogue.NodeSSH2, "Node.js", "ssh2/lib/protocol/constants.js", "DEFAULT_KEX", textVersion("ssh2/package.json", `"version"\s*:\s*"(\d+)\.(\d+)\.(\d+)`), false},
	{catalogue.NetSSH, "Ruby", "net/ssh/transport/algorithms.rb", "DEFAULT_ALGORITHMS", textVersion("net/ssh/version.rb", `(?s)MAJOR\s*=\s*(\d+).*?MINOR\s*=\s*(\d+).*?TINY\s*=\s*(\d+)`), false},
}

// maxSSHLibrary is several times the size of the largest of these files.
const maxSSHLibrary = 2 << 20

// sshLibraryOf gives the library that a file belongs to, by its path, and the folder that
// its files are named from.
func sshLibraryOf(file string) (library sshLibrary, folder string, is bool) {
	file = filepath.ToSlash(file)
	for _, library := range sshLibraries {
		if folder, is := strings.CutSuffix(file, "/"+library.file); is {
			return library, folder, true
		}
	}
	return sshLibrary{}, "", false
}

// IsSSHLibrary says whether a file may be the one that such a library is known by.
func IsSSHLibrary(file string) bool {
	_, _, is := sshLibraryOf(file)
	return is
}

// IdentifySSHLibrary reads a file that IsSSHLibrary picked. found is false if it is
// something else with that name.
func IdentifySSHLibrary(file string) (result Found, found bool, err error) {
	library, folder, _ := sshLibraryOf(file)
	contents, err := regularfile.ReadLimit(file, maxSSHLibrary)
	if err != nil {
		return Found{}, false, err
	}
	if !bytes.Contains(contents, []byte(library.holds)) {
		return Found{}, false, nil
	}
	folder = filepath.FromSlash(folder)
	result = Found{Name: library.name, Version: library.version(folder), Path: file, Description: "SSH library for " + library.language}
	if library.python {
		result.BuiltWith = pythonCryptography(folder)
	}
	return result, true, nil
}

// textVersion reads a version from one of the library's files, by a pattern with its
// three numbers.
func textVersion(name, pattern string) func(folder string) string {
	numbers := regexp.MustCompile(pattern)
	return func(folder string) string {
		contents, err := regularfile.ReadWithin(folder, filepath.FromSlash(name), maxSSHLibrary)
		if err != nil {
			return ""
		}
		m := numbers.FindSubmatch(contents)
		if m == nil {
			return ""
		}
		return string(bytes.Join(m[1:], []byte(".")))
	}
}

// pythonVersion reads the version of a Python package from the name of the folder that
// describes it ("paramiko-5.1.0.dist-info"), or from a file of the package that says
// "(3, 5, 1)" or "'2.25.0'".
func pythonVersion(name, file string) func(folder string) string {
	inFile := textVersion(path.Join(name, file), `__version\w*\s*=\s*[('"]+(\d+)[., ]+(\d+)[., ]+(\d+)`)
	return func(folder string) string {
		if version := pythonPackage(folder, name); version != "" {
			return version
		}
		return inFile(folder)
	}
}

// pythonPackage gives the version of a package in a folder of them, "" if it is not there
// or two versions are.
func pythonPackage(folder, name string) string {
	entries, err := regularfile.ReadDir(folder)
	if err != nil {
		return ""
	}
	version := ""
	for _, entry := range entries {
		base := strings.ToLower(entry.Name())
		ending := path.Ext(base)
		rest, is := strings.CutPrefix(strings.TrimSuffix(base, ending), name+"-")
		if !is || ending != ".dist-info" && ending != ".egg-info" {
			continue
		}
		rest, _, _ = strings.Cut(rest, "-py") // "paramiko-3.4.0-py3.11.egg-info"
		if version != "" && version != rest {
			return ""
		}
		version = rest
	}
	return version
}

// pythonCryptography gives the version of the package "cryptography" in a folder of
// packages, and that of the OpenSSL that is built into it. A distribution's own package
// has none built in, and uses the system's.
func pythonCryptography(folder string) []string {
	version := pythonPackage(folder, "cryptography")
	if version == "" {
		return nil
	}
	parts := []string{catalogue.PythonCryptography + " " + version}
	const bindings = "cryptography/hazmat/bindings"
	entries, err := regularfile.ReadDir(filepath.Join(folder, filepath.FromSlash(bindings)))
	if err != nil {
		return parts
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "_rust.") {
			continue
		}
		contents, err := regularfile.ReadWithin(folder, filepath.Join(filepath.FromSlash(bindings), entry.Name()), regularfile.MaxProgram)
		if err != nil {
			continue
		}
		if match := embeddedVersionText.FindSubmatch(contents); match != nil {
			return append(parts, "OpenSSL "+string(match[1]))
		}
	}
	return parts
}
