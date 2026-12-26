package libfiles

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// suseConfig11 is the settings file of SUSE's OpenSSL 1.1.
const suseConfig11 = "openssl-1_1.cnf"

// Found is one library file found, with what was read from it.
type Found struct {
	// Name is the library's name ("OpenSSL", "OpenSSL FIPS provider"),
	// and Version the version read from the file ("" if it has none).
	Name    string
	Version string

	// Path is the real file, after following links: libcrypto.so.3 is a
	// link to libcrypto.so.3.5.9, and the latter is reported.
	Path string

	// Description is extra text from the file, such as "Red Hat
	// Enterprise Linux 9 - OpenSSL FIPS Provider", or "FIPS build".
	Description string

	// NoTLS: this copy of a TLS library has only its cryptography.
	// Description says why.
	NoTLS bool

	// What was seen in the file that the version does not tell: the
	// algorithms looked for and those that were there (marks), and what the
	// file was built with. Package catalogue says what follows from it.
	LookedFor   []string
	FoundInFile []string
	BuiltWith   []string

	// For OpenSSL only: where it keeps its configuration (OPENSSLDIR,
	// for example "/etc/pki/tls", holding openssl.cnf) and its provider
	// modules (MODULESDIR).
	OpenSSLDir string
	ModulesDir string
	// OpenSSLConfig is the name of its settings file in that folder: "openssl.cnf", or
	// another in SUSE's OpenSSL 1.1, which can be installed beside OpenSSL 3.
	OpenSSLConfig string

	// FollowsFIPSMode: this OpenSSL reads the kernel's FIPS switch
	// (/proc/sys/crypto/fips_enabled) itself, as Red Hat's does. In FIPS
	// mode it then loads the fips and base providers whatever openssl.cnf
	// says, and uses the fips provider's algorithms.
	FollowsFIPSMode bool
}

// Text inside OpenSSL's libcrypto saying where its files are.
var (
	openSSLDirText = regexp.MustCompile(`OPENSSLDIR: "([^"]*)"`)
	modulesDirText = regexp.MustCompile(`MODULESDIR: "([^"]*)"`)
	fipsBuildText  = regexp.MustCompile(`OpenSSL \d+\.\d+\.\d+[a-z]{0,2} +FIPS`)
	providerText   = regexp.MustCompile(`[A-Z][A-Za-z0-9 .-]{0,60}OpenSSL FIPS Provider`) // starts at a capital: "Red Hat ..."

	// bareVersionText is a version on its own, between two zero bytes
	// ("\x003.2.2\x00"): how an OpenSSL provider module stores the version
	// it reports. See providerVersion.
	bareVersionText = regexp.MustCompile(`\x00([0-9]\.[0-9]{1,2}\.[0-9]{1,2}[a-z]{0,2})\x00`)
)

// kernelFIPSSwitch is the Linux file saying whether FIPS mode is on. A
// libcrypto containing its name reads it itself (Red Hat's patch).
const kernelFIPSSwitch = "/proc/sys/crypto/fips_enabled"

// maxFileSize stops a huge file from being read whole. Library files are
// a few megabytes; anything over this is not one of them.
const maxFileSize = 256 << 20

// Find finds the cryptographic libraries in the library folders (see
// Folders) under root ("/" for this machine; tests give a folder of sample
// files). Problems (unreadable files) are returned as text and do not stop
// the search.
func Find(root string) (found []Found, problems []string) {
	found = []Found{}
	problems = []string{}
	seen := map[string]bool{} // real paths already reported

	for _, folder := range Folders(root) {
		entries, err := os.ReadDir(folder)
		if err != nil {
			continue // a folder that does not exist is normal
		}
		for _, entry := range entries {
			for _, library := range libraries {
				if !matchesAny(entry.Name(), library.Files) {
					continue
				}
				candidate := filepath.Join(folder, entry.Name())
				path, err := filepath.EvalSymlinks(candidate)
				if err != nil {
					// Windows' "Sysnative" folder (see folders_windows.go)
					// can be read but not followed: keep the path as it is.
					if _, statErr := os.Stat(candidate); statErr != nil {
						break // a broken link
					}
					path = candidate
				}
				if seen[path] {
					break // a file already reported
				}
				result, isIt, err := readLibrary(path, library)
				if err != nil {
					problems = append(problems, fmt.Sprintf("could not read %s: %v", displayPath(path), err))
					break
				}
				if !isIt {
					continue // for example libcrypto without "LibreSSL": try the next entry (OpenSSL)
				}
				seen[path] = true
				result.Path = displayPath(path)
				found = append(found, result)
				break
			}
		}
	}

	// OpenSSL 3's provider modules, in the folder each libcrypto names.
	for _, library := range append([]Found{}, found...) {
		if library.ModulesDir == "" {
			continue
		}
		providers, providerProblems := findProviders(filepath.Join(root, library.ModulesDir), seen)
		found = append(found, providers...)
		problems = append(problems, providerProblems...)
	}

	sort.SliceStable(found, func(i, j int) bool {
		if found[i].Name != found[j].Name {
			return found[i].Name < found[j].Name
		}
		return found[i].Path < found[j].Path
	})
	return found, problems
}

// MatchesName says whether a file name is one of the libraries' names, so
// the disk search reads only files that may be libraries.
func MatchesName(name string) bool {
	for _, library := range libraries {
		if matchesAny(name, library.Files) {
			return true
		}
	}
	return false
}

// Identify reads one file found by the disk search (a real path, links
// already followed). found is false if it is not one of the libraries
// after all.
func Identify(path string) (result Found, found bool, err error) {
	name := filepath.Base(path)
	for _, library := range libraries {
		if !matchesAny(name, library.Files) {
			continue
		}
		result, isIt, err := readLibrary(path, library)
		if err != nil || isIt {
			return result, isIt, err
		}
	}
	return Found{}, false, nil
}

// IdentifyRunning reads a library that has been replaced on disk but is
// still running: path is the name it had, and readFrom a path through which
// its running copy can be read (Linux's /proc/<pid>/map_files/...). It is
// the same reading as Identify, so what comes back says what the old copy
// can do. Path in the result is the old name.
func IdentifyRunning(path, readFrom string) (result Found, found bool, err error) {
	name := filepath.Base(path)
	for _, library := range libraries {
		if !matchesAny(name, library.Files) {
			continue
		}
		result, isIt, err := readLibraryFrom(path, readFrom, library)
		if err != nil || isIt {
			return result, isIt, err
		}
	}
	return Found{}, false, nil
}

// IdentifyProviders lists the OpenSSL 3 provider modules in an
// ossl-modules folder found by the disk search. seen holds the real paths
// already reported, and is updated.
func IdentifyProviders(folder string, seen map[string]bool) ([]Found, []string) {
	return findProviders(folder, seen)
}

// readLibrary reads one candidate file. isIt is false if the file is not
// this library after all: not a program library file, or missing the
// version text the entry requires.
func readLibrary(path string, library libraryInfo) (result Found, isIt bool, err error) {
	return readLibraryFrom(path, path, library)
}

// readLibraryFrom is readLibrary for a file that is read from another path
// than the one it is named by (see IdentifyRunning).
func readLibraryFrom(path, readFrom string, library libraryInfo) (result Found, isIt bool, err error) {
	contents, err := readBinary(readFrom)
	if err != nil || contents == nil {
		return Found{}, false, err
	}

	result = Found{Name: library.Name, Path: path}
	if library.Version != nil {
		if match := library.Version.FindSubmatch(contents); match != nil {
			// The version is the first group that matched: a pattern
			// can have several ways of finding it (NSS).
			for _, group := range match[1:] {
				if len(group) > 0 {
					result.Version = string(group)
					break
				}
			}
		} else if library.RequireVersion {
			return Found{}, false, nil
		}
	}
	if library.Name == "NSS" && result.Version != "" && !nssVersionAgrees(result.Version, contents) {
		result.Version = ""
	}
	result.lookFor(contents)

	if library.Name == "OpenSSL" {
		if match := openSSLDirText.FindSubmatch(contents); match != nil {
			result.OpenSSLDir, result.OpenSSLConfig = string(match[1]), "openssl.cnf"
			if bytes.Contains(contents, []byte(suseConfig11)) {
				result.OpenSSLConfig = suseConfig11
			}
		}
		if match := modulesDirText.FindSubmatch(contents); match != nil {
			result.ModulesDir = string(match[1])
		}
		if fipsBuildText.Match(contents) {
			result.Description = "FIPS build" // Red Hat's OpenSSL 1.1.1 marks itself so
		}
		// Only OpenSSL 3 has providers (and so a ModulesDir).
		result.FollowsFIPSMode = result.ModulesDir != "" && bytes.Contains(contents, []byte(kernelFIPSSwitch))
	}
	if lacksLibssl(path) {
		result.Description, result.NoTLS = softwarereport.WithoutLibssl, true
	}
	return result, true, nil
}

// lacksLibssl says whether a Windows libcrypto.dll has no libssl.dll in its
// folder, and so no way to make a TLS connection. OpenSSH for Windows, both
// Microsoft's own and the Win32-OpenSSH download, ships LibreSSL's
// cryptography this way. Only the unversioned name is judged so: a
// libcrypto-3-x64.dll keeps its place as a TLS library. path is the
// library's own name, not where its contents were read from (see
// IdentifyRunning): only there are its neighbours.
func lacksLibssl(path string) bool {
	if !strings.EqualFold(filepath.Base(path), "libcrypto.dll") {
		return false
	}
	_, err := os.Stat(filepath.Join(filepath.Dir(path), "libssl.dll"))
	return errors.Is(err, fs.ErrNotExist)
}

// findProviders lists the OpenSSL 3 provider modules in a folder.
func findProviders(folder string, seen map[string]bool) (found []Found, problems []string) {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil, nil
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".so") && !strings.HasSuffix(entry.Name(), ".dll") && !strings.HasSuffix(entry.Name(), ".dylib") {
			continue
		}
		path, err := filepath.EvalSymlinks(filepath.Join(folder, entry.Name()))
		if err != nil || seen[path] {
			continue
		}
		contents, err := readBinary(path)
		if err != nil {
			problems = append(problems, fmt.Sprintf("could not read %s: %v", path, err))
			continue
		}
		if contents == nil {
			continue
		}
		seen[path] = true

		name, known := providerNames[providerKey(entry.Name())]
		if !known {
			name = "OpenSSL provider (" + entry.Name() + ")"
		}
		provider := Found{Name: name, Path: path}
		if match := providerText.Find(contents); match != nil {
			provider.Description = strings.TrimSpace(string(match)) // "Red Hat Enterprise Linux 9 - OpenSSL FIPS Provider"
		}
		if known && entry.Name() != "oqsprovider.so" {
			provider.Version = providerVersion(contents)
		}
		found = append(found, provider)
	}
	return found, problems
}

// providerKey turns a Windows or macOS provider module's name (fips.dll,
// fips.dylib) into the Linux one (fips.so), so all three are named from
// the same table.
func providerKey(name string) string {
	for _, suffix := range []string{".dll", ".dylib"} {
		if strings.HasSuffix(name, suffix) {
			return strings.TrimSuffix(name, suffix) + ".so"
		}
	}
	return name
}

// binaryMagic are the first bytes of program and library files: ELF
// (Linux, FreeBSD), PE ("MZ", Windows) and Mach-O (macOS; 64-bit, 32-bit
// and universal). A file without one is not a library, for example a
// text "linker script" that some systems name libsomething.so.
var binaryMagic = [][]byte{
	[]byte("\x7fELF"), []byte("MZ"),
	{0xcf, 0xfa, 0xed, 0xfe}, {0xce, 0xfa, 0xed, 0xfe}, {0xca, 0xfe, 0xba, 0xbe},
}

// readBinary reads a file if it is a program library file, or returns nil
// contents if it is not one.
func readBinary(path string) ([]byte, error) {
	// Check what it is before opening it: opening a named pipe waits
	// until something writes to it, which could stop the scan for good.
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileSize {
		return nil, err
	}
	file, err := regularfile.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	magic := make([]byte, 4)
	if _, err := io.ReadFull(file, magic); err != nil {
		return nil, nil
	}
	isBinary := false
	for _, m := range binaryMagic {
		if bytes.HasPrefix(magic, m) {
			isBinary = true
		}
	}
	if !isBinary {
		return nil, nil
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	// The limit again, as the file may have grown since it was looked at.
	data, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
	if err != nil || len(data) > maxFileSize {
		return nil, err
	}
	return data, nil
}

// companions begin the names of files that come with GnuTLS and are not GnuTLS itself:
// they use it, and have no version of their own. The pattern for the copies that Python
// packages ship ("libgnutls-1a2b.so.30") would match them.
var companions = []string{"libgnutls-dane", "libgnutls-openssl"}

// matchesAny says whether a file name matches one of the patterns.
func matchesAny(name string, patterns []string) bool {
	if slices.ContainsFunc(companions, func(start string) bool { return strings.HasPrefix(name, start) }) {
		return false
	}
	for _, pattern := range patterns {
		if matched, _ := filepath.Match(pattern, name); matched {
			return true
		}
	}
	return false
}

// providerVersion reads the version of one of OpenSSL's own provider
// modules (fips, legacy, default). The module holds it as a bare string
// such as "3.2.2", which is what it reports to OpenSSL; for the FIPS
// provider this is the FIPS module's own version, which can be older
// than the libcrypto beside it. A bare version could also be something
// else, so it is used only if the file holds exactly one (checked on
// AlmaLinux 10, Debian 13 and FreeBSD 15: always one); otherwise none is
// given.
func providerVersion(contents []byte) string {
	versions := map[string]bool{}
	for _, match := range bareVersionText.FindAllSubmatch(contents, -1) {
		versions[string(match[1])] = true
	}
	if len(versions) != 1 {
		return ""
	}
	for version := range versions {
		return version
	}
	return ""
}
