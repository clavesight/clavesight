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
//   - macros are replaced where a service has them (Exim, eximtext.go);
//   - a part that is known to be switched off is left out (Apache, ProFTPD);
//   - a service that is configured is not necessarily running: the caller
//     checks that separately.
package serviceconf

import (
	"errors"
	"io/fs"
	"iter"
	"path/filepath"
	"slices"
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
	// NamedFolder is how the names end of the files that count in a folder that the
	// service was told of when it was started. "" if it takes files only.
	NamedFolder string
	// Program is the file of the running program that was told of the files to read, and
	// named are those files: see named.go. Both are empty for the usual places.
	Program string
	named   []string
	// namedBase is the folder that names in those files start from, "" for that of the first.
	namedBase string
	// started is the folder that program was started in, for a service where names in the
	// files start from there: see folderOptions. "" if it is another, or not known.
	started string
	// given are the settings of that program's command line, which win over the files, and
	// defined the names it defines for conditions (nil: not known). envoy is Envoy's.
	given   []Given
	defined []string
	envoy   *EnvoyConfig
	// Include are the words (lower case) that start a line naming more
	// files to read.
	Include []string

	// Continued: a line that starts with a space or tab carries on the one
	// before it (Postfix).
	Continued bool
	// Backslash: a line that ends in "\" carries on onto the next one
	// (Apache).
	Backslash bool
	// Commas: a line that ends in "," carries on onto the next one (Caddy's
	// site addresses).
	Commas bool
	// Semicolons: a setting ends at ";", "{" or "}", whatever its lines
	// (nginx; see nginxtext.go).
	Semicolons bool
	// Lighttpd: the file is in lighttpd's own language (see lighttpdtext.go).
	Lighttpd bool
	// Lua: the file is written in Lua (see luatext.go). A setting in a table
	// (ssl = {...}) has a Block with the table's name.
	Lua bool
	// FolderFiles is how the names end of the files that count when a folder
	// is included (".cnf" for MySQL), so that a "tls.cnf.bak" does not. Empty
	// means every file.
	FolderFiles string
	// Several: one value may name several things, separated by commas or
	// spaces (Postfix's lists).
	Several bool
	// Sections: lines count only under a "[section]" whose name starts with
	// one of these (include lines count anywhere). Empty means every line
	// counts.
	Sections []string
	// Exim: the file is Exim's, with macros and parts that count only if one is defined
	// (see eximtext.go).
	Exim bool
	// Own are names that Exim itself defines (true) or does not, as far as is known.
	Own map[string]bool
	// LDIF: lines are "name: value", as in OpenLDAP's cn=config.
	LDIF bool
	// JoinWords: a setting is written as two words ("tls certfile = ..." in
	// Samba) and is read as one, "tls_certfile".
	JoinWords bool
	// Blocks says how the file groups settings in blocks, so that each Line
	// knows which one it is in (see Line.Block). BlocksNone, the usual, keeps
	// no track.
	Blocks BlockStyle
	// Conditions: the file has parts that count only if a name is defined, and this says how
	// distributions start the service, which can define names too (conditions.go). Empty if
	// every part counts.
	Conditions []Start
	// Modules says how the service names its modules, for the parts that count only if one
	// is loaded. nil if it has none, and only with Conditions.
	Modules *Modules
}

// BlockStyle is how a configuration file writes blocks of settings.
type BlockStyle int

const (
	// BlocksNone: the file has none, or they are not wanted.
	BlocksNone BlockStyle = iota
	// BlocksBraces: "server {" opens a block and "}" closes it (nginx).
	BlocksBraces
	// BlocksTags: "<VirtualHost *:443>" opens one and "</VirtualHost>"
	// closes it (Apache).
	BlocksTags
	// BlocksSections: "[name]" opens one, which lasts to the next "[name]"
	// (stunnel). Lines before the first are in none.
	BlocksSections
)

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

	// Block is the innermost block the line is in, nil outside any (and
	// always, for a layout without Blocks). A line that opens a block is
	// outside it, and the line that closes one is inside. A line of an
	// included file is in the block that holds the include line.
	Block *Block

	// Adds says that the values are put after those the setting has already
	// ("+=", lighttpd only).
	Adds bool

	// place is where the line comes among all those of its configuration,
	// in the order the service reads them (see Config.InOrder).
	place int
}

// Block is a group of settings in a configuration file: an nginx "server",
// an Apache "VirtualHost".
type Block struct {
	// ID is different for each block read, so that the lines of two blocks
	// of the same name ("server" twice) are not taken for one.
	ID int
	// Name is the block's word in lower case ("server", "virtualhost"), and
	// Args what follows it ("*:443" for an Apache VirtualHost; nginx's
	// "location" has its path).
	Name string
	Args []string
	// Parent is the block that holds this one, nil for one at the top.
	Parent *Block
}

// Enclosing gives the closest block, this one or one around it, with the
// name given (in lower case), nil if there is none. It may be called on nil.
func (b *Block) Enclosing(name string) *Block {
	for ; b != nil; b = b.Parent {
		if b.Name == name {
			return b
		}
	}
	return nil
}

// Config is one configuration of a service found on the machine: a main file
// and the files it includes.
type Config struct {
	Main string // the main configuration file
	Base string // the folder relative names are under

	more     []string // files read after the main one, as part of the same configuration
	root     string
	layout   Layout
	seen     map[inclusion]bool  // what has been read already
	files    map[string]bool     // the files read, by path
	reading  map[string]bool     // the files being read now, each included by the one before
	expanded map[string][]string // what each include line's name stands for
	repeated int                 // the size of the files read more than once
	macros   map[string]string   // lighttpd's variables
	exim     *eximMacros
	blocksID int // the last Block.ID given
	lines    int // how many lines have been read, for Line.place

	conditions *conditions // nil if the layout has none
}

// inclusion is a file read as part of a block. Sites often share a file ("include
// tls.conf;" in each), and its settings then count for every one of them. A second time
// in the same block changes nothing.
type inclusion struct {
	path  string
	block int // the Block.ID, 0 for none
}

// newConfig is the configuration that starts at a file.
func newConfig(root string, layout Layout, main, base string) *Config {
	config := &Config{Main: main, Base: base, root: root, layout: layout,
		seen: map[inclusion]bool{}, files: map[string]bool{}, reading: map[string]bool{}, expanded: map[string][]string{}}
	if len(layout.Conditions) > 0 {
		config.conditions = newConditions(root, main, layout.Conditions)
		if layout.defined != nil {
			config.conditions = &conditions{names: map[string]defined{}, others: no, given: config.conditions.given}
			for _, name := range layout.defined {
				config.conditions.names[name] = yes
			}
		}
		if layout.Modules != nil {
			config.conditions.modules = newModuleState(root, main, layout, config.conditions.given.modules)
		}
		for _, file := range config.conditions.given.also {
			if _, err := rootfs.Stat(root, file); err == nil {
				config.more = append(config.more, file)
			}
		}
	}
	return config
}

const (
	// maxIncludeDepth stops files that include each other.
	maxIncludeDepth = 8
	// maxFiles is the most configuration files read for one service.
	maxFiles = 500
	// maxFile is the largest configuration file read.
	maxFile = 1 << 20
	// maxRepeated is how much is read again of files that several blocks include, each
	// time counted as minRepeated at least. It is enough for 16,000 sites with a small
	// file each, and stops files made to include each other without end.
	maxRepeated = 8 << 20
	minRepeated = 512
	// maxBlockDepth is the deepest nesting of blocks followed: a file with
	// more has its deeper blocks counted as the one at this depth.
	maxBlockDepth = 32
)

// Overrides says whether the program was given settings that win over its files.
func (l Layout) Overrides() bool { return len(l.given) > 0 || l.defined != nil }

// Open finds the service's configurations under root: one for each main
// file there. Files that it was told of when it was started are one together.
func (l Layout) Open(root string) []*Config {
	configs := []*Config{}
	if len(l.named) > 0 {
		if l.caddyJSON(root) != nil {
			return configs // read by caddyjson.go
		}
		config := l.File(root, l.named[0])
		config.more = append(slices.Clone(l.named[1:]), config.more...)
		if l.namedBase != "" {
			config.Base = l.namedBase
		}
		return append(configs, config)
	}
	for _, file := range l.Files {
		for _, path := range rootfs.Glob(root, file.Glob) {
			base := file.Base
			if base == "" {
				base = filepath.ToSlash(filepath.Dir(path))
			}
			configs = append(configs, newConfig(root, l, path, base))
		}
	}
	if len(configs) == 0 && len(l.given) > 0 { // these are all there is
		configs = append(configs, newConfig(root, l, CommandLine, "/"))
	}
	return configs
}

// File is the configuration that starts at one named file, for a file the
// service reads without being told to (PostgreSQL's postgresql.auto.conf).
func (l Layout) File(root, path string) *Config {
	return newConfig(root, l, path, filepath.ToSlash(filepath.Dir(path)))
}

// Read reads the main file and the files it includes, and calls visit once
// for each file read, with that file's lines. A file is visited after the
// files it includes: where the last value of a setting wins, use InOrder. Of a file
// that several blocks include, only the first is told here; InOrder has them all.
func (c *Config) Read(visit func(path string, lines []Line)) {
	visited := map[string]bool{}
	c.readAll(func(path string, lines []Line) {
		if !visited[path] {
			visited[path] = true
			visit(path, lines)
		}
	})
}

// readAll reads the main file and any that belong with it, one after another. What was given
// on the command line comes last, as if it stood in a file of its own.
func (c *Config) readAll(visit func(string, []Line)) {
	if c.Main != CommandLine {
		c.read(c.Main, 0, nil, visit)
	}
	for _, file := range c.more {
		c.read(file, 0, nil, visit)
	}
	if len(c.layout.given) == 0 {
		return
	}
	lines := []Line{}
	for _, given := range c.layout.given {
		c.lines++
		line := Line{Word: given.Name, place: c.lines}
		if given.Value != "" {
			line.Values = []string{given.Value}
		}
		lines = append(lines, line)
	}
	visit(CommandLine, lines)
}

// PlacedLine is a line and the file it is in.
type PlacedLine struct {
	Path string
	Line
}

// InOrder gives the lines of the main file and of the files it includes in
// the order the service reads them, an included file where the line that
// names it stands. A setting after that line wins over the included file's,
// and one before it does not (tried with Dovecot 2.3.21 and MariaDB;
// PostgreSQL's manual says the same). The lines of a file that several blocks include
// are there once for each.
func (c *Config) InOrder() []PlacedLine {
	all := []PlacedLine{}
	c.readAll(func(path string, lines []Line) {
		for _, line := range lines {
			all = append(all, PlacedLine{Path: path, Line: line})
		}
	})
	slices.SortFunc(all, func(a, b PlacedLine) int { return a.place - b.place })
	return all
}

// read reads one configuration file, and the files it includes. block is
// the block the include line was in, for a file read because of one.
func (c *Config) read(path string, depth int, block *Block, visit func(string, []Line)) {
	as := inclusion{path: path}
	if block != nil {
		as.block = block.ID
	}
	again := c.files[path]
	if depth > maxIncludeDepth || c.seen[as] || c.reading[path] ||
		!again && len(c.files) >= maxFiles || again && c.repeated >= maxRepeated {
		if !again {
			c.conditions.unread()
		}
		return
	}
	c.seen[as], c.files[path], c.reading[path] = true, true, true
	defer delete(c.reading, path)
	data, err := rootfs.ReadFile(c.root, path, maxFile)
	if again {
		c.repeated += max(len(data), minRepeated)
	}
	if err != nil || data == nil {
		if !errors.Is(err, fs.ErrNotExist) { // one that is not there loads nothing
			c.conditions.unread()
		}
		return
	}
	lines := strings.Split(string(data), "\n")
	if c.layout.Continued {
		joinContinued(lines)
	}
	if c.layout.Backslash {
		joinBackslashed(lines)
	}
	if c.layout.Commas {
		joinCommas(lines)
	}
	if c.layout.LDIF {
		joinFolded(lines)
	}
	var found []Line
	section := ""
	var open parts
	for entry := range c.settings(string(data), lines) {
		word, values := entry.word, entry.values
		if c.conditions != nil && c.conditions.follow(&open, word, values) {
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
		if !include {
			c.lines++
			line := Line{Word: word, Values: values, Number: entry.number, Block: block, Adds: entry.adds, place: c.lines}
			if entry.table != nil {
				if entry.table.ID == 0 { // the first setting of the table
					c.blocksID++
					entry.table.ID = c.blocksID
				}
				line.Block = entry.table
			}
			if c.layout.Blocks != BlocksNone {
				block = c.trackBlocks(&line, block)
			}
			found = append(found, line)
			continue
		}
		within := block
		if entry.table != nil {
			within = entry.table
		}
		for _, value := range values {
			matches, known := c.expanded[value]
			if !known { // looked up once, however many sites include it
				if matches = c.Expand(value); matches == nil {
					c.conditions.unread() // its name has a variable in it
				}
				c.expanded[value] = matches
			}
			for _, match := range matches {
				c.read(match, depth+1, within, visit)
			}
		}
	}
	visit(path, found)
}

// settings splits a file into its settings. text is the file, and lines the
// same with the lines that carry on already joined.
func (c *Config) settings(text string, lines []string) iter.Seq[setting] {
	if c.layout.Exim {
		return c.eximSettings(lines)
	}
	return slices.Values(c.allSettings(text, lines))
}

// allSettings is settings for a file whose settings do not depend on the files it includes.
func (c *Config) allSettings(text string, lines []string) []setting {
	if c.layout.Semicolons {
		return nginxSettings(text)
	}
	if c.layout.Lua {
		return luaSettings(text)
	}
	if c.layout.Lighttpd {
		if c.macros == nil {
			c.macros = map[string]string{}
		}
		return lighttpdSettings(text, c.macros)
	}
	settings := []setting{}
	for number, line := range lines {
		if c.layout.LDIF {
			line = strings.Replace(line, ": ", " ", 1)
		}
		if c.layout.JoinWords {
			line = joinFirstWords(line)
		}
		if word, values := splitLine(line, c.layout.Several); word != "" {
			settings = append(settings, setting{word: word, values: values, number: number + 1})
		}
	}
	return settings
}

// trackBlocks looks at a line for the start or end of a block, and gives the
// block that holds the lines after it. line.Block is changed to the
// block just closed for a closing line, so that the line is inside it; an
// opening line stays outside what it opens.
func (c *Config) trackBlocks(line *Line, block *Block) *Block {
	if c.layout.Blocks == BlocksSections {
		if name, opens := strings.CutPrefix(line.Word, "["); opens {
			// A section is never inside another.
			c.blocksID++
			return &Block{ID: c.blocksID, Name: strings.TrimSuffix(name, "]")}
		}
		return block
	}
	opens, name, args, closes := blockMark(c.layout.Blocks, line.Word, line.Values)
	switch {
	case closes:
		return parentOrSame(block)
	case opens && depthOf(block) < maxBlockDepth:
		c.blocksID++
		return &Block{ID: c.blocksID, Name: name, Args: args, Parent: block}
	}
	return block
}

// parentOrSame is the block around b, nil at the top. A closing line with
// no block open (a file's stray "}") leaves things as they are.
func parentOrSame(b *Block) *Block {
	if b == nil {
		return nil
	}
	return b.Parent
}

// depthOf counts the blocks around and including b.
func depthOf(b *Block) int {
	n := 0
	for ; b != nil; b = b.Parent {
		n++
	}
	return n
}

// blockMark says whether a line (as splitLine gives it) opens a block, with
// its name and arguments, or closes one.
func blockMark(style BlockStyle, word string, values []string) (opens bool, name string, args []string, closes bool) {
	switch style {
	case BlocksBraces:
		switch {
		case word == "}":
			return false, "", nil, true
		case strings.HasSuffix(word, "{") && len(values) == 0: // "server{"
			return true, strings.TrimSuffix(word, "{"), nil, false
		case len(values) > 0 && values[len(values)-1] == "{": // "server {", "location /a {"
			return true, word, values[:len(values)-1], false
		}
	case BlocksTags:
		switch {
		case strings.HasPrefix(word, "</"):
			return false, "", nil, true
		case strings.HasPrefix(word, "<"):
			name = strings.TrimSuffix(strings.TrimPrefix(word, "<"), ">")
			args = slices.Clone(values)
			if n := len(args); n > 0 {
				// The ">" that ends the tag is on the last word.
				if args[n-1] = strings.Trim(strings.TrimSuffix(args[n-1], ">"), `"'`); args[n-1] == "" {
					args = args[:n-1]
				}
			}
			return true, name, args, false
		}
	}
	return false, "", nil, false
}

// Absolute makes a file name found in the configuration into a path: a name
// without a folder is under Base. A name with a variable in it gives "".
func (c *Config) Absolute(name string) string {
	if strings.Contains(name, "$") || c.layout.Exim && leftMacro.MatchString(name) {
		return ""
	}
	if strings.HasPrefix(name, "/") {
		return filepath.ToSlash(filepath.Clean(name))
	}
	return filepath.ToSlash(filepath.Join(c.Base, name))
}

// Expand turns an include value or a file value into the files it names:
// wildcards are expanded and a folder is read as every file in it (those of
// the layout's FolderFiles). As in a shell, a wildcard does not match a hidden
// file. A name that matches nothing is given as it is, so it can be reported as
// missing.
func (c *Config) Expand(value string) []string {
	name := c.Absolute(value)
	if name == "" {
		return nil
	}
	matches := rootfs.Glob(c.root, name)
	files := []string{}
	hidden := strings.HasPrefix(filepath.Base(name), ".")
	for _, match := range matches {
		if !hidden && strings.HasPrefix(filepath.Base(match), ".") {
			continue
		}
		info, err := rootfs.Stat(c.root, match)
		if err != nil {
			continue
		}
		if info.IsDir() {
			entries, _ := rootfs.ReadDir(c.root, match)
			for _, entry := range entries {
				if !entry.IsDir() && strings.HasSuffix(entry.Name(), c.layout.FolderFiles) {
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

// joinBackslashed puts a line that ends in "\" and the lines that carry it
// on together, and leaves those empty, so that line numbers stay as they
// were.
func joinBackslashed(lines []string) {
	first := -1
	for i, line := range lines {
		text, carries := strings.CutSuffix(strings.TrimRight(line, "\r"), "\\")
		switch {
		case first >= 0:
			lines[first] += " " + strings.TrimSpace(text)
			lines[i] = ""
		case carries:
			first = i
			lines[i] = text
		}
		if !carries {
			first = -1
		}
	}
}

// joinCommas puts a line that ends in "," and the ones that carry it on
// together, and leaves those empty, so that line numbers stay as they were.
func joinCommas(lines []string) {
	first := -1
	for i, line := range lines {
		text := strings.TrimSpace(withoutComment(line))
		switch {
		case text == "":
			continue
		case first >= 0:
			lines[first] += " " + text
			lines[i] = ""
		case strings.HasSuffix(text, ","):
			first = i
			lines[i] = text
		}
		if !strings.HasSuffix(text, ",") {
			first = -1
		}
	}
}

// withoutComment takes off a comment: a "#" that starts the line or follows a
// space or tab, and what comes after it.
func withoutComment(line string) string {
	for i := range line {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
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
	line = strings.TrimSuffix(strings.TrimSpace(withoutComment(line)), ";")
	end := strings.IndexAny(line, " \t=")
	if end < 0 {
		return strings.ToLower(line), nil
	}
	word = strings.ToLower(line[:end])
	rest := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line[end:]), "="))
	if !strings.HasPrefix(rest, "<=") { // Postfix's "<=TLSv1.2" is a value
		rest = strings.TrimPrefix(rest, "<")
	}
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
