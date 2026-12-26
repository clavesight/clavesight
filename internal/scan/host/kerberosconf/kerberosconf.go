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
//   - the first value of a setting in [libdefaults] is the one used, but in a realm the last;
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
	Realm string
	Text  string
}

// Read gives the settings about encryption types that are set under root.
func Read(root string) []Value {
	found := []Value{}
	for _, file := range ClientFiles {
		r := &reader{root: root}
		r.read(file, 0)
		for _, name := range []string{kerberosreport.Permitted, kerberosreport.Login, kerberosreport.Service} {
			at := slices.IndexFunc(r.lines, func(l line) bool { return l.name == name && slices.Equal(l.in, []string{"libdefaults"}) })
			if at >= 0 {
				found = append(found, Value{Name: name, File: r.lines[at].file, Text: r.lines[at].value})
			}
		}
	}
	for _, file := range ServerFiles {
		r := &reader{root: root}
		r.read(file, 0)
		first := len(found)
		for _, l := range r.lines {
			if len(l.in) != 2 || l.in[0] != "realms" || l.name != kerberosreport.Keys && l.name != kerberosreport.MasterKey {
				continue
			}
			value := Value{Name: l.name, File: l.file, Realm: l.in[1], Text: l.value}
			same := slices.IndexFunc(found[first:], func(v Value) bool { return v.Name == value.Name && v.Realm == value.Realm })
			if same >= 0 {
				found[first+same] = value
			} else {
				found = append(found, value)
			}
		}
	}
	return found
}

// Permits gives the file with the permitted_enctypes that the system's own Kerberos uses, ""
// if none sets it.
func Permits(root string) string {
	for _, value := range Read(root) {
		if value.Name == kerberosreport.Permitted {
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

type reader struct {
	root  string
	files int
	lines []line
}

// read adds the settings of a file, and of those it brings in at their place.
func (r *reader) read(file string, depth int) {
	if depth > maxDepth || r.files >= maxFiles {
		return
	}
	r.files++
	data, err := rootfs.ReadFile(r.root, file, maxFile)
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
	entries, err := rootfs.ReadDir(r.root, folder) // sorted by name
	if err != nil {
		return
	}
	for _, entry := range entries {
		if Reads(entry.Name()) {
			r.read(path.Join(folder, entry.Name()), depth)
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
