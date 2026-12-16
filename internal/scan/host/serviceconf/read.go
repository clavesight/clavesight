// Package serviceconf reads the configuration files of services: web, mail,
// database, directory and others, on Linux and FreeBSD. It gives their
// lines, as a word and its values, to whatever wants to know what a service
// is told to do.
//
// Only the configuration is read, nothing is run. The services' own rules
// are followed only as far as they have mattered:
//
//   - include lines are read where they stand (a relative name is under the
//     main file's folder, and may hold wildcards);
//   - macros are replaced where a service has them (Exim);
//   - a service that is configured is not necessarily running: the caller
//     checks that separately.
package serviceconf

import (
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// Layout says where one service's configuration is and how its lines are
// read.
type Layout struct {
	Name     string
	Programs []string // process names, to tell whether it is running
	// Port is the port it listens on, for a service whose program name
	// tells nothing.
	Port int

	// Files are the main configuration files.
	Files []File
	// Include are the words (lower case) that start a line naming more
	// files to read. IncludesLast reads those files after the file that
	// names them, not where the line stands: for a service where the last
	// setting wins and the include lines are at the end of the file in
	// practice (Debian's postgresql.conf and my.cnf both end that way).
	Include      []string
	IncludesLast bool

	// Continued: a line that starts with a space or tab carries on the one
	// before it (Postfix).
	Continued bool
	// Several: one value may name several things, separated by commas or
	// spaces (Postfix's lists).
	Several bool
	// Sections: lines count only under a "[section]" whose name starts with
	// one of these (include lines count anywhere). Empty means every line
	// counts.
	Sections []string
	// Macros: names written in capitals are macros defined in the file
	// ("MAIN_TLS_CERTIFICATE = CONFDIR/exim.crt") and are replaced where
	// used. A value still holding an undefined one is left out.
	Macros bool
	// LDIF: lines are "name: value", as in OpenLDAP's cn=config.
	LDIF bool
	// JoinWords: a setting is written as two words ("tls certfile = ..." in
	// Samba) and is read as one, "tls_certfile".
	JoinWords bool
}

// File is a main configuration file of a service.
type File struct {
	Glob string // may hold wildcards
	Base string // the folder relative names are under; "" for the file's own
}

// Line is one setting of a configuration file.
type Line struct {
	Word   string   // the first word, in lower case
	Values []string // what follows it, without quotes, "=" or a final ";"
	Number int      // its line in the file, from 1
}

// Config is one configuration of a service found on the machine: a main file
// and the files it includes.
type Config struct {
	Main string // the main configuration file
	Base string // the folder relative names are under

	root   string
	layout Layout
	seen   map[string]bool
	macros map[string]string
}

const (
	// maxIncludeDepth stops files that include each other.
	maxIncludeDepth = 8
	// maxFiles is the most configuration files read for one service.
	maxFiles = 500
	// maxFile is the largest configuration file read.
	maxFile = 1 << 20
)

// Open finds the service's configurations under root: one for each main
// file there.
func (l Layout) Open(root string) []*Config {
	configs := []*Config{}
	for _, file := range l.Files {
		for _, path := range rootfs.Glob(root, file.Glob) {
			base := file.Base
			if base == "" {
				base = filepath.ToSlash(filepath.Dir(path))
			}
			configs = append(configs, &Config{Main: path, Base: base, root: root, layout: l, seen: map[string]bool{}})
		}
	}
	return configs
}

// File is the configuration that starts at one named file, for a file the
// service reads without being told to (PostgreSQL's postgresql.auto.conf).
func (l Layout) File(root, path string) *Config {
	return &Config{Main: path, Base: filepath.ToSlash(filepath.Dir(path)), root: root, layout: l, seen: map[string]bool{}}
}

// Read reads the main file and the files it includes, and calls visit once
// for each file read, with that file's lines. A file is visited after the
// files it includes, unless the layout has IncludesLast.
func (c *Config) Read(visit func(path string, lines []Line)) {
	c.read(c.Main, 0, visit)
}

// read reads one configuration file, and the files it includes.
func (c *Config) read(path string, depth int, visit func(string, []Line)) {
	if depth > maxIncludeDepth || c.seen[path] || len(c.seen) >= maxFiles {
		return
	}
	c.seen[path] = true
	data, err := rootfs.ReadFile(c.root, path, maxFile)
	if err != nil || data == nil {
		return
	}
	lines := strings.Split(string(data), "\n")
	if c.layout.Continued {
		joinContinued(lines)
	}
	if c.layout.LDIF {
		joinFolded(lines)
	}
	if c.layout.Macros {
		c.readMacros(lines)
	}
	var found []Line
	var later []string // included files to read after this one
	section := ""
	for number, line := range lines {
		if c.layout.LDIF {
			line = strings.Replace(line, ": ", " ", 1)
		}
		if c.layout.JoinWords {
			line = joinFirstWords(line)
		}
		word, values := splitLine(line, c.layout.Several)
		if word == "" {
			continue
		}
		include := slices.Contains(c.layout.Include, word)
		if len(c.layout.Sections) > 0 {
			if strings.HasPrefix(word, "[") {
				section = strings.Trim(word, "[]")
				continue
			}
			if !include && !inSections(section, c.layout.Sections) {
				continue
			}
		}
		if c.layout.Macros {
			values = c.replaceMacros(values)
		}
		if !include {
			found = append(found, Line{Word: word, Values: values, Number: number + 1})
			continue
		}
		for _, value := range values {
			for _, match := range c.Expand(value) {
				if c.layout.IncludesLast {
					later = append(later, match)
				} else {
					c.read(match, depth+1, visit)
				}
			}
		}
	}
	visit(path, found)
	for _, match := range later {
		c.read(match, depth+1, visit)
	}
}

// Absolute makes a file name found in the configuration into a path: a name
// without a folder is under Base. A name with a variable in it gives "".
func (c *Config) Absolute(name string) string {
	if strings.Contains(name, "$") {
		return ""
	}
	if strings.HasPrefix(name, "/") {
		return filepath.ToSlash(filepath.Clean(name))
	}
	return filepath.ToSlash(filepath.Join(c.Base, name))
}

// Expand turns an include value or a file value into the files it names:
// wildcards are expanded and a folder is read as every file in it. A name
// that matches nothing is given as it is, so it can be reported as missing.
func (c *Config) Expand(value string) []string {
	name := c.Absolute(value)
	if name == "" {
		return nil
	}
	matches := rootfs.Glob(c.root, name)
	files := []string{}
	for _, match := range matches {
		info, err := rootfs.Stat(c.root, match)
		if err != nil {
			continue
		}
		if info.IsDir() {
			entries, _ := rootfs.ReadDir(c.root, match)
			for _, entry := range entries {
				if !entry.IsDir() {
					files = append(files, match+"/"+entry.Name())
				}
			}
			continue
		}
		files = append(files, match)
	}
	if len(matches) == 0 {
		files = append(files, name)
	}
	return files
}

// joinContinued puts each line that carries another on onto the end of that
// one, and leaves it empty, so that line numbers stay as they were. Comments
// and empty lines in between do not end a setting.
func joinContinued(lines []string) {
	last := -1
	for i, line := range lines {
		text := strings.TrimSpace(line)
		switch {
		case text == "" || strings.HasPrefix(text, "#"):
		case last >= 0 && (line[0] == ' ' || line[0] == '\t'):
			lines[last] += " " + text
			lines[i] = ""
		default:
			last = i
		}
	}
}

// joinFolded undoes LDIF's folding of long lines: a line that starts with one
// space is the rest of the one before, with that space taken off. Lines stay
// where they were, so that line numbers do not change.
func joinFolded(lines []string) {
	last := -1
	for i, line := range lines {
		if rest, folded := strings.CutPrefix(line, " "); folded && last >= 0 {
			lines[last] = strings.TrimSuffix(lines[last], "\r") + rest
			lines[i] = ""
		} else {
			last = i
		}
	}
}

// joinFirstWords turns "tls certfile = /x" into "tls_certfile = /x": the
// first two words of a setting written as two (Samba's) become one.
func joinFirstWords(line string) string {
	fields := strings.SplitN(strings.TrimSpace(line), " ", 3)
	if len(fields) < 3 || strings.HasPrefix(fields[0], "#") || strings.HasPrefix(fields[0], ";") ||
		strings.Contains(fields[0], "=") || strings.HasPrefix(fields[1], "=") {
		return line
	}
	return fields[0] + "_" + fields[1] + " " + fields[2]
}

// splitLine splits a line of a configuration file into its first word
// (lower case) and the values after it. Comments, a trailing ";", quotes,
// "=" between the two and the "<" Dovecot puts before a file name are
// removed. several: a value may be a list separated by commas or spaces.
func splitLine(line string, several bool) (word string, values []string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", nil
	}
	if comment := strings.Index(line, " #"); comment >= 0 {
		line = line[:comment]
	}
	line = strings.TrimSuffix(strings.TrimSpace(line), ";")
	end := strings.IndexAny(line, " \t=")
	if end < 0 {
		return strings.ToLower(line), nil
	}
	word = strings.ToLower(line[:end])
	rest := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line[end:]), "="))
	rest = strings.TrimPrefix(rest, "<")
	separators := " \t"
	if several {
		separators = " \t,"
	}
	for _, value := range strings.FieldsFunc(rest, func(r rune) bool { return strings.ContainsRune(separators, r) }) {
		values = append(values, strings.Trim(value, `"',`))
	}
	return word, values
}

// inSections says whether a section name starts with one of the names
// ("mariadb-10.6" is a MariaDB section).
func inSections(section string, names []string) bool {
	for _, name := range names {
		if strings.HasPrefix(section, name) {
			return true
		}
	}
	return false
}

// macroName is how a macro is written: capitals, digits and underscores.
var macroName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// readMacros notes the macros a file defines ("CONFDIR = /etc/exim4"; the
// line's first word has been put in lower case, so only the shape is
// checked here and the name is kept in capitals).
func (c *Config) readMacros(lines []string) {
	if c.macros == nil {
		c.macros = map[string]string{}
	}
	for _, line := range lines {
		name, _, found := strings.Cut(strings.TrimSpace(line), "=")
		name = strings.TrimSpace(name)
		if found && macroName.MatchString(name) {
			_, values := splitLine(line, false)
			// The first definition counts: Debian's later ones are
			// inside ".ifndef", which the user's own value defeats.
			if _, defined := c.macros[name]; len(values) > 0 && !defined {
				c.macros[name] = values[0]
			}
		}
	}
}

// replaceMacros puts each macro's value where its name is used, and drops
// a value that still holds the name of a macro that is not defined.
func (c *Config) replaceMacros(values []string) []string {
	kept := []string{}
	for _, value := range values {
		for round := 0; round < 4; round++ { // a macro may use another
			for _, name := range c.macroNames() {
				value = strings.ReplaceAll(value, name, c.macros[name])
			}
		}
		if !macroUse.MatchString(value) {
			kept = append(kept, value)
		}
	}
	return kept
}

// macroNames lists the macros longest first, so that one that starts with
// another's name (MAIN_TLS_CERTIFICATE, MAIN_TLS) is replaced whole.
func (c *Config) macroNames() []string {
	names := make([]string, 0, len(c.macros))
	for name := range c.macros {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if len(names[i]) != len(names[j]) {
			return len(names[i]) > len(names[j])
		}
		return names[i] < names[j]
	})
	return names
}

// macroUse finds a macro name left in a value: a word of capitals, at least
// four letters, at the start of the value or after a slash is not one.
var macroUse = regexp.MustCompile(`(^|[^A-Za-z0-9_.-])[A-Z][A-Z0-9_]{3,}($|[^A-Za-z0-9_.-])`)
