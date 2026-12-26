package signingkeys

// apt (Debian, Ubuntu and their family) checks each repository's index
// with OpenPGP keys. Which keys it trusts for a repository:
//
//   - the keyrings the repository names itself, with "signed-by" in a
//     one-line source (/etc/apt/sources.list, sources.list.d/*.list) or
//     "Signed-By:" in a newer .sources file, where the key can also be
//     written out in the file itself;
//   - otherwise, every keyring in /etc/apt/trusted.gpg and
//     /etc/apt/trusted.gpg.d/ (the older, global way).
//
// A repository marked as trusted ("[trusted=yes]", or "Trusted: yes" in a
// .sources file) is used whatever its signature, or with none at all.
//
// The other files in /usr/share/keyrings are not trusted unless a
// repository names them: Debian keeps there, for example, the keys it no
// longer uses (debian-archive-removed-keys.gpg).

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
)

// Keyring is a place a package manager takes trusted signing keys from.
type Keyring struct {
	// Manager is "apt", "rpm", "pkg", "apk", "pacman", "flatpak" or "ostree".
	Manager string
	// Path is the keyring file as the machine names it, "rpm database"
	// for rpm's imported keys, or for an apt key written out in a source
	// file "key written in FILE".
	Path string
	// Repositories are the repositories that use it ("https://deb.debian.org/debian
	// trixie", or an rpm or pkg repository's name). For apt's global
	// keyrings these are the repositories that name no keyring of their
	// own, and AllRepositories is true.
	Repositories    []string
	AllRepositories bool
	// Inline holds a key written out in a source file; other keyrings
	// are read from Path.
	Inline []byte
	// Fingerprint is set for FreeBSD pkg's trusted keys (pkg.go): their
	// files hold no key, only its SHA-256 fingerprint.
	Fingerprint string
	// Trusted are the fingerprints of the keys in the file that count, for a manager that
	// does not trust all of them (pacman). nil if every one counts.
	Trusted map[string]bool
	// Problem says why the file's keys cannot be given, "" if they can.
	Problem string
}

// aptSource is one repository line or stanza.
type aptSource struct {
	name     string   // URI and suite
	signedBy []string // keyring files named
	inline   []byte   // a key written in the file
	trusted  bool     // used without its signature being checked
	file     string
}

// AptKeyrings lists the keyrings apt trusts and the repositories each is
// used for, and the repositories whose signature does not matter to it
// ("trusted=yes"). root is "/" (or a folder of test files).
func AptKeyrings(root string) (keyrings []Keyring, unsigned []string) {
	sources := []aptSource{}
	sources = append(sources, readOneLineSources(root, "/etc/apt/sources.list")...)
	for _, file := range aptFiles(filepath.Join(root, "etc/apt/sources.list.d/*.list")) {
		sources = append(sources, readOneLineSources(root, machinePath(root, file))...)
	}
	for _, file := range aptFiles(filepath.Join(root, "etc/apt/sources.list.d/*.sources")) {
		sources = append(sources, readStanzaSources(root, machinePath(root, file))...)
	}

	named := map[string]int{} // a keyring file's place in keyrings
	withoutKeyring := []string{}
	for _, source := range sources {
		if source.trusted {
			unsigned = appendNew(unsigned, source.name)
		}
		switch {
		case source.inline != nil:
			keyrings = append(keyrings, Keyring{Manager: "apt", Path: "key written in " + source.file,
				Repositories: []string{source.name}, Inline: source.inline})
		case len(source.signedBy) > 0:
			for _, path := range source.signedBy {
				i, seen := named[path]
				if !seen {
					keyrings = append(keyrings, Keyring{Manager: "apt", Path: path})
					i = len(keyrings) - 1
					named[path] = i
				}
				keyrings[i].Repositories = appendNew(keyrings[i].Repositories, source.name)
			}
		default:
			withoutKeyring = appendNew(withoutKeyring, source.name)
		}
	}

	global := []string{}
	if exists(filepath.Join(root, "etc/apt/trusted.gpg")) {
		global = append(global, "/etc/apt/trusted.gpg")
	}
	for _, pattern := range []string{"*.gpg", "*.asc"} {
		for _, file := range aptFiles(filepath.Join(root, "etc/apt/trusted.gpg.d", pattern)) {
			global = append(global, machinePath(root, file))
		}
	}
	sort.Strings(global)
	for _, path := range global {
		keyrings = append(keyrings, Keyring{Manager: "apt", Path: path, Repositories: withoutKeyring, AllRepositories: true})
	}
	return keyrings, unsigned
}

// aptFiles lists the files matching a pattern that apt itself reads: it
// passes over a name that starts with a dot or has any character but
// letters, digits, "_", "-" and ".", such as an editor's copy.
func aptFiles(pattern string) []string {
	matches, _ := filepath.Glob(pattern)
	files := []string{}
	for _, match := range matches {
		name := filepath.Base(match)
		odd := strings.ContainsFunc(name, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_-.", r))
		})
		if !odd && !strings.HasPrefix(name, ".") {
			files = append(files, match)
		}
	}
	return files
}

// aptSwitch reads one of apt's yes-or-no values. known is false for a word
// that is neither, which apt passes over.
func aptSwitch(value string) (on, known bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "yes", "true", "with", "on", "enable", "1":
		return true, true
	case "no", "false", "without", "off", "disable", "0":
		return false, true
	}
	return false, false
}

// readOneLineSources reads a one-line source file:
//
//	deb [arch=amd64 signed-by=/usr/share/keyrings/x.gpg] https://example.com/apt stable main
func readOneLineSources(root, path string) []aptSource {
	data, err := regularfile.Read(filepath.Join(root, path))
	if err != nil {
		return nil
	}
	sources := []aptSource{}
	for _, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) < 3 || (fields[0] != "deb" && fields[0] != "deb-src") {
			continue
		}
		fields = fields[1:]
		source := aptSource{file: path}
		if strings.HasPrefix(fields[0], "[") {
			// The options run to the "]", which may be in a later field.
			options := []string{}
			for len(fields) > 0 {
				option := strings.Trim(fields[0], "[]")
				end := strings.HasSuffix(fields[0], "]")
				fields = fields[1:]
				if option != "" {
					options = append(options, option)
				}
				if end {
					break
				}
			}
			for _, option := range options {
				if value, found := strings.CutPrefix(option, "signed-by="); found {
					source.signedBy = keyringPaths(strings.Trim(value, `"`))
				}
				if value, found := strings.CutPrefix(option, "trusted="); found {
					source.trusted, _ = aptSwitch(strings.Trim(value, `"`))
				}
			}
		}
		fields = joinDiscName(fields)
		if len(fields) < 2 {
			continue
		}
		source.name = withoutLogin(fields[0]) + " " + fields[1]
		sources = append(sources, source)
	}
	return sources
}

// joinDiscName puts a CD's address back together. It holds the disc's name,
// spaces and all, in brackets: "cdrom:[Debian GNU/Linux 13 _Trixie_]/".
func joinDiscName(fields []string) []string {
	if len(fields) == 0 || !strings.HasPrefix(fields[0], "cdrom:[") {
		return fields
	}
	for i, field := range fields {
		if strings.Contains(field, "]") {
			return append([]string{strings.Join(fields[:i+1], " ")}, fields[i+1:]...)
		}
	}
	return fields
}

// readStanzaSources reads a .sources file: stanzas of "Field: value"
// lines, separated by blank lines. A value can go on over lines that
// start with a space; a line of just " ." is a blank line inside it
// (how a key written in the file keeps its blank line).
func readStanzaSources(root, path string) []aptSource {
	data, err := regularfile.Read(filepath.Join(root, path))
	if err != nil {
		return nil
	}
	sources := []aptSource{}
	fields := map[string]string{}
	last := ""
	finish := func() {
		on, known := aptSwitch(fields["enabled"])
		if (on || !known) && fields["uris"] != "" {
			suites := strings.Fields(fields["suites"])
			for _, uri := range strings.Fields(fields["uris"]) {
				source := aptSource{file: path, name: withoutLogin(uri)}
				source.trusted, _ = aptSwitch(fields["trusted"])
				if len(suites) > 0 {
					source.name += " " + suites[0]
				}
				signedBy := strings.TrimSpace(fields["signed-by"])
				if strings.Contains(signedBy, "BEGIN PGP") {
					source.inline = []byte(signedBy)
				} else {
					source.signedBy = keyringPaths(signedBy)
				}
				sources = append(sources, source)
			}
		}
		fields, last = map[string]string{}, ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case strings.HasPrefix(line, "#"):
		case strings.TrimSpace(line) == "":
			finish()
		case (line[0] == ' ' || line[0] == '\t') && last != "":
			text := strings.TrimSpace(line)
			if text == "." {
				text = ""
			}
			fields[last] += "\n" + text
		default:
			name, value, found := strings.Cut(line, ":")
			if found {
				last = strings.ToLower(strings.TrimSpace(name))
				fields[last] = strings.TrimSpace(value)
			}
		}
	}
	finish()
	return sources
}

// keyringPaths splits a signed-by value into keyring files. It can also
// hold key fingerprints, which name no file and are left out (the keys
// they name are then looked for in the global keyrings).
func keyringPaths(value string) []string {
	paths := []string{}
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		if strings.HasPrefix(part, "/") {
			paths = append(paths, part)
		}
	}
	return paths
}

// machinePath turns a path under root back into the machine's own name
// for it ("/etc/apt/trusted.gpg").
func machinePath(root, path string) string {
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return path
	}
	return "/" + filepath.ToSlash(relative)
}

// withoutLogin takes the user name and password out of a repository's address, and what
// follows a "?", which can hold a key. Private repositories have such addresses, and a
// report is passed on.
func withoutLogin(address string) string {
	scheme, rest, found := strings.Cut(address, "://")
	if !found {
		return address
	}
	rest, _, _ = strings.Cut(rest, "?")
	host, path, slash := strings.Cut(rest, "/")
	if at := strings.LastIndex(host, "@"); at >= 0 {
		host = host[at+1:]
	}
	if slash {
		path = "/" + path
	}
	return scheme + "://" + host + path
}

// exists says whether a file is there.
func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// appendNew adds a value to a list unless it is already in it.
func appendNew(list []string, value string) []string {
	for _, v := range list {
		if v == value {
			return list
		}
	}
	return append(list, value)
}
