// Package kerberosconf reads the settings about encryption types in the files of MIT
// Kerberos:
//
//	[libdefaults]                                   krb5.conf
//	permitted_enctypes = aes256-sha2 aes128-sha2
//
//	[realms]                                        a server's kdc.conf
//	EXAMPLE.COM = {
//	    supported_enctypes = aes256-cts:normal aes128-cts:normal
//	}
//
// How the files are read was tried 2026-12-26 with 1.19, 1.21 and 1.22:
//
//   - the first value of a setting in [libdefaults] is the one used, but in a realm the last
//     (and a server reads krb5.conf after its own file: see readServer);
//   - "include FILE" and "includedir FOLDER" count only at the very start of a line, wherever
//     it is. A file that is brought in starts outside any section, and the file it came from
//     then goes on in the section it was in;
//   - nothing counts before the first line that starts with "[", spaces before it included;
//   - "#" and ";" start a comment only at the start of a line.
package kerberosconf

import (
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/kerberosreport"
	"github.com/clavesight/clavesight/internal/scan/host/regularfile"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// ClientFiles are the settings of everything that uses Kerberos, a server too: the system's
// own, and those of FreeBSD's package.
var ClientFiles = []string{"/etc/krb5.conf", "/usr/local/etc/krb5.conf"}

// ServerFiles are a server's own: Red Hat's, Debian's and FreeBSD's.
var ServerFiles = []string{"/var/kerberos/krb5kdc/kdc.conf", "/etc/krb5kdc/kdc.conf", "/usr/local/var/krb5kdc/kdc.conf"}

const (
	maxFile  = 1 << 20
	maxFiles = 200 // files read for one of those above
	maxDepth = 10  // files that bring each other in
)

// Value is a setting that Kerberos uses, as written.
type Value struct {
	Name  string // one of kerberosreport's
	File  string
	Realm string // "" for a setting that is not a realm's
	// Server is true for one that only a server goes by.
	Server bool
	Text   string
}

// Read gives the settings about encryption types that are set under root: those of everything
// that uses Kerberos, then those of its servers.
func Read(root string) []Value { return ReadFrom(rooted(root)) }

// Files is where the files are read from, by the names that Kerberos knows them by.
type Files interface {
	// Locate gives where on this machine to read a file.
	Locate(name string) string
	// Names lists what is in a folder, in any order.
	Names(folder string) ([]string, error)
}

// rooted are the files under a root (see package rootfs).
type rooted string

func (r rooted) Locate(name string) string { return rootfs.Locate(string(r), name) }

func (r rooted) Names(folder string) ([]string, error) {
	entries, err := rootfs.ReadDir(string(r), folder)
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names, err
}

// ReadFrom is Read for files that are seen in another way, such as an image's.
func ReadFrom(files Files) []Value {
	found := []Value{}
	for _, file := range ClientFiles {
		lines := linesOf(files, file)
		for _, name := range []string{kerberosreport.Permitted, kerberosreport.Login, kerberosreport.Service} {
			if l := firstOf(lines, name); l != nil {
				found = append(found, Value{Name: name, File: l.file, Text: l.value})
			}
		}
	}
	for _, file := range ServerFiles {
		found = append(found, readServer(files, file)...)
	}
	return found
}

// readServer gives the settings of the server that has this file of its own, none if it is not
// there: a krb5.conf often has a server's settings in it on machines that are none.
//
// A server reads its own file and then krb5.conf, as if they were one. The first value in
// [libdefaults] is thus its own file's, but a realm's last is krb5.conf's (tried 2026-12-26
// with 1.21 on Debian 13 and AlmaLinux 9).
func readServer(files Files, file string) []Value {
	own := linesOf(files, file)
	if len(own) == 0 {
		return nil
	}
	found := []Value{}
	if l := firstOf(own, kerberosreport.Permitted); l != nil {
		found = append(found, Value{Name: l.name, File: l.file, Server: true, Text: l.value})
	}
	shared := linesOf(files, ClientFiles[0])
	if strings.HasPrefix(file, "/usr/local/") { // only FreeBSD's package reads the second
		shared = append(shared, linesOf(files, ClientFiles[1])...)
	}
	// The realms it serves: those in its file, and the default one. krb5.conf can name others.
	serves := map[string]bool{}
	for _, l := range own {
		if realm := l.realm(); realm != "" {
			serves[realm] = true
		}
	}
	all := append(own, shared...)
	if l := firstOf(all, "default_realm"); l != nil {
		serves[l.value] = true
	}
	first := len(found)
	for _, l := range all {
		realm := l.realm()
		if !serves[realm] || l.name != kerberosreport.Keys && l.name != kerberosreport.MasterKey {
			continue
		}
		value := Value{Name: l.name, File: l.file, Realm: realm, Server: true, Text: l.value}
		same := slices.IndexFunc(found[first:], func(v Value) bool { return v.Name == value.Name && v.Realm == value.Realm })
		if same >= 0 {
			found[first+same] = value
		} else {
			found = append(found, value)
		}
	}
	return found
}

// Permits gives the file with the permitted_enctypes that the system's own Kerberos uses, ""
// if none sets it. A server's own does not count.
func Permits(root string) string {
	for _, value := range Read(root) {
		if value.Name == kerberosreport.Permitted && !value.Server {
			return value.File
		}
	}
	return ""
}

// Reads says whether Kerberos reads a file with this name in a folder that its settings
// bring in: letters, digits, dashes and underscores, or anything ending in ".conf".
func Reads(name string) bool {
	if strings.HasSuffix(name, ".conf") {
		return !strings.HasPrefix(name, ".")
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		return r != '-' && r != '_' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	})
}

// line is a setting, and the section and groups it is in.
type line struct {
	file, name, value string
	in                []string
}

// realm is the realm that a setting is for, "" if it is not a realm's.
func (l line) realm() string {
	if len(l.in) == 2 && l.in[0] == "realms" {
		return l.in[1]
	}
	return ""
}

// firstOf gives the first setting with a name in [libdefaults], nil if there is none.
func firstOf(lines []line, name string) *line {
	for i, l := range lines {
		if l.name == name && slices.Equal(l.in, []string{"libdefaults"}) {
			return &lines[i]
		}
	}
	return nil
}

// linesOf gives the settings of a file, with those of the files it brings in at their place.
func linesOf(files Files, file string) []line {
	r := &reader{from: files}
	r.read(file, 0)
	return r.lines
}

type reader struct {
	from  Files
	files int
	lines []line
}

// read adds the settings of a file, and of those it brings in at their place.
func (r *reader) read(file string, depth int) {
	if depth > maxDepth || r.files >= maxFiles {
		return
	}
	r.files++
	data, err := regularfile.ReadLimit(r.from.Locate(file), maxFile)
	if err != nil {
		return
	}
	in := []string{} // the section, then the groups
	for text := range strings.Lines(string(data)) {
		text = strings.TrimRight(text, " \t\r\n")
		if name, is := broughtIn(text, "include"); is {
			r.read(name, depth+1)
			continue
		}
		if folder, is := broughtIn(text, "includedir"); is {
			r.readFolder(folder, depth+1)
			continue
		}
		if len(in) == 0 && !strings.HasPrefix(text, "[") {
			continue
		}
		text = strings.TrimLeft(text, " \t")
		switch {
		case text == "" || text[0] == '#' || text[0] == ';':
		case text[0] == '[':
			section, _, _ := strings.Cut(text[1:], "]")
			in = []string{section}
		case text[0] == '}':
			if len(in) > 1 {
				in = in[:len(in)-1]
			}
		default:
			name, value, _ := strings.Cut(text, "=")
			// "*" after a name keeps other files from adding to it.
			name, value = strings.TrimSuffix(strings.TrimSpace(name), "*"), strings.TrimSpace(value)
			if strings.HasPrefix(value, "{") {
				in = append(in[:len(in):len(in)], name)
				continue
			}
			if strings.HasPrefix(value, `"`) {
				value, _, _ = strings.Cut(value[1:], `"`)
			}
			r.lines = append(r.lines, line{file: file, name: name, value: value, in: in})
		}
	}
}

// readFolder reads the files of a folder that count, by name.
func (r *reader) readFolder(folder string, depth int) {
	names, err := r.from.Names(folder)
	if err != nil {
		return
	}
	slices.Sort(names)
	for _, name := range names {
		if Reads(name) {
			r.read(path.Join(folder, name), depth)
		}
	}
}

// broughtIn gives the full name after "include" or "includedir".
func broughtIn(text, word string) (string, bool) {
	rest, is := strings.CutPrefix(text, word)
	if !is || rest == "" || rest[0] != ' ' && rest[0] != '\t' {
		return "", false
	}
	name := strings.TrimSpace(rest)
	return path.Clean(name), path.IsAbs(name)
}
