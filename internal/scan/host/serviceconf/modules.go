package serviceconf

// The parts of a file that count only if a module is loaded: "<IfModule mod_ssl.c>" of
// Apache and ProFTPD. A part is passed over only if it is certain that the server has not got
// the module: a setting that is wrongly left out would hide a fault.
//
// A module is loaded by a "LoadModule" line before the part, or is built into the program,
// whose file then has its name. Tried 2026-12-26 with Apache 2.4 (Debian 13, the official
// image) and ProFTPD 1.3.8 (Debian 13), and for what is built in on AlmaLinux too: names have
// capitals, "!" turns the condition round, and a part before the "LoadModule" line does not
// count, also when Apache really starts, though it reads its settings twice.

import (
	"bytes"
	"maps"
	"path"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// Modules says how a service names its modules.
type Modules struct {
	// Identifiers: "ssl_module" is a name of "mod_ssl.c" too (Apache).
	Identifiers bool
	// Needs is how the name of a module starts that the service cannot do without, "" for
	// none. Until the files load one, modules may be loaded from elsewhere, as by
	// SUSE's start script (suse.go).
	Needs string
	// BuiltIn gives the text that shows, in the program, that a module may be built in.
	BuiltIn func(name string) string
}

// apacheModules are Apache's. The program holds the source name of each it has built in, and
// of no other.
var apacheModules = &Modules{Identifiers: true, Needs: "mpm_", BuiltIn: func(name string) string { return "mod_" + name + ".c" }}

// proftpdModules are ProFTPD's. Its program also names modules that it has not got, among
// them "mod_tls.c", but only one with the TLS module has that one's version ("mod_tls/2.9.2").
var proftpdModules = &Modules{BuiltIn: func(name string) string {
	if name == "tls" {
		return "mod_tls/"
	}
	return "mod_" + name
}}

// name gives a module's name as a condition has it, without what is always there: "ssl" for
// "mod_ssl.c" and "ssl_module". ok is false for one in another form.
func (m *Modules) name(text string) (name string, ok bool) {
	if name, ok = strings.CutPrefix(text, "mod_"); ok {
		name, ok = strings.CutSuffix(name, ".c")
	} else if m.Identifiers {
		name, ok = strings.CutSuffix(text, "_module")
	}
	return name, ok && name != "" && !strings.Contains(name, "$")
}

// maxServerProgram is far more than the size of these programs.
const maxServerProgram = 64 << 20

// moduleState follows the modules as a configuration is read.
type moduleState struct {
	*Modules
	loaded map[string]defined
	needed bool // what Needs names is loaded
	// unsure is set once a part of the configuration could not be read: it may load any.
	unsure bool

	program func() []byte // the server's program, nil if it is not known
}

// newModuleState starts with the modules that a script loads (nil if the files load them all).
// The program is that which runs, or the one that belongs with the main file.
func newModuleState(root, main string, layout Layout, given map[string]defined) *moduleState {
	loaded := map[string]defined{}
	maps.Copy(loaded, given)
	var contents []byte
	read := false
	return &moduleState{Modules: layout.Modules, loaded: loaded, needed: given != nil, program: func() []byte {
		if read {
			return contents
		}
		read = true
		for _, file := range serverPrograms(main, layout) {
			if data, err := rootfs.ReadFile(root, file, maxServerProgram); err == nil && data != nil {
				contents = append(contents, data...) // more than one is rare; either may be meant
			}
		}
		return contents
	}}
}

// serverPrograms gives the files that the server's program can be.
func serverPrograms(main string, layout Layout) []string {
	if layout.Program != "" {
		return []string{layout.Program}
	}
	folder := path.Join(path.Dir(path.Dir(main)), "bin") // built by hand, and Apache's own image
	switch {
	case strings.HasPrefix(main, "/etc/"):
		folder = "/usr/sbin"
	case strings.HasPrefix(main, "/usr/local/etc/"):
		folder = "/usr/local/sbin"
	}
	files := []string{}
	for _, name := range layout.Programs {
		files = append(files, path.Join(folder, name))
	}
	return files
}

// load takes in a "LoadModule" line, which is in a part of this state: "ssl_module
// modules/mod_ssl.so", or "mod_tls.c".
func (m *moduleState) load(values []string, state defined) {
	names := []string{}
	if name, ok := m.name(values[0]); ok {
		names = append(names, name)
	}
	if len(values) > 1 { // the file can have another name than the module
		if name, ok := m.name(strings.TrimSuffix(path.Base(values[1]), ".so") + ".c"); ok {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		m.unsure = true
	}
	for _, name := range names {
		m.loaded[name] = max(m.loaded[name], state)
		m.needed = m.needed || state == yes && m.Needs != "" && strings.HasPrefix(name, m.Needs)
	}
}

// has says whether the server has a module.
func (m *moduleState) has(text string) defined {
	name, ok := m.name(text)
	switch {
	case !ok:
		return maybe
	case m.loaded[name] != no:
		return m.loaded[name]
	case m.unsure || m.Needs != "" && !m.needed:
		return maybe
	}
	program := m.program()
	if len(program) == 0 || bytes.Contains(program, []byte(m.BuiltIn(name))) {
		return maybe
	}
	return no
}
