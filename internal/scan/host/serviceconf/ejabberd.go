package serviceconf

// ejabberd's settings, a chat (XMPP) server's, which are YAML. A value can be the
// name of a macro, which is how Debian's package gives its TLS options:
//
//	define_macro:
//	  TLS_OPTIONS:
//	    - "no_sslv3"
//	c2s_protocol_options: TLS_OPTIONS
//
// A macro can also be written "@HOST@", inside a longer value too. Macros set in the
// environment are not read.
//
// "include_config_file" names more files, for all settings or some ("allow_only",
// "disallow"). Tried with 26.12 on 2026-12-26: a list in both files is joined, whichever
// comes first, and a macro of either can be used in both, whatever may be included. A
// relative name is looked for in the folder of ejabberd's database, where it is started.

import (
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// Ejabberd is where its files are. They are not read as lines, but by EjabberdConfigs.
// Its program is Erlang's, as RabbitMQ's is.
var Ejabberd = Layout{Name: servicereport.Ejabberd, Programs: []string{"beam.smp"}}

// ejabberdFiles are the settings of the distributions' packages, of ejabberd's own
// installer and image, and of FreeBSD's package, each with its database's folder.
var ejabberdFiles = []struct{ path, database string }{
	{"/etc/ejabberd/ejabberd.yml", "/var/lib/ejabberd"},
	{"/opt/ejabberd/conf/ejabberd.yml", "/opt/ejabberd/database"},
	{"/usr/local/etc/ejabberd/ejabberd.yml", "/var/spool/ejabberd"},
}

// EjabberdSetting is one setting, a value or a list of them.
type EjabberdSetting struct {
	Keys   []string // "host_config", "a.example", "c2s_protocol_options"
	Values []string // with each macro replaced
	Line   int
}

// EjabberdConfig is the settings of one file, in order.
type EjabberdConfig struct {
	Path     string
	Settings []EjabberdSetting
}

// EjabberdConfigs reads the files that are there, and those that they include.
func EjabberdConfigs(root string) []EjabberdConfig {
	found := []EjabberdConfig{}
	for _, file := range ejabberdFiles {
		r := &ejabberdReader{root: root, database: file.database, seen: map[string]bool{}, macros: map[string][]string{}}
		r.read(file.path, func(string) bool { return true })
		for i := range r.paths {
			found = append(found, EjabberdConfig{Path: r.paths[i], Settings: r.withoutMacros(r.settings[i])})
		}
	}
	return found
}

// ejabberdReader reads a file and those it includes.
type ejabberdReader struct {
	root, database string
	seen           map[string]bool

	paths    []string
	settings [][]keyedSetting // of each path

	macros map[string][]string
	order  []string // the macros' names
}

// read reads one file. counts says which settings of it count, by their first key.
func (r *ejabberdReader) read(file string, counts func(name string) bool) {
	if r.seen[file] || len(r.paths) >= maxFiles {
		return
	}
	r.seen[file] = true
	text, there := proxyFile(r.root, file)
	if !there {
		return
	}
	settings, more, rules := []keyedSetting{}, []string{}, map[string][]string{}
	for _, s := range yamlSettings(text) {
		switch {
		case s.unread || len(s.keys) == 0:
		case s.keys[0] == "define_macro":
			if len(s.keys) == 2 {
				r.macros[s.keys[1]] = s.values
				r.order = append(r.order, s.keys[1])
			}
		case s.keys[0] == "include_config_file":
			names := s.values
			if len(s.keys) > 1 {
				names = s.keys[1:2]
			}
			more = append(more, names...)
			if len(s.keys) == 3 { // the file's name, "allow_only" or "disallow"
				rules[s.keys[1]+" "+s.keys[2]] = s.values
			}
		case counts(s.keys[0]):
			settings = append(settings, s)
		}
	}
	r.paths, r.settings = append(r.paths, file), append(r.settings, settings)
	for _, name := range more {
		full := name
		if !strings.HasPrefix(full, "/") {
			full = path.Join(r.database, name)
		}
		allowed, limited := rules[name+" allow_only"]
		r.read(full, func(setting string) bool {
			return counts(setting) && (!limited || slices.Contains(allowed, setting)) && !slices.Contains(rules[name+" disallow"], setting)
		})
	}
}

// withoutMacros gives the settings with each macro replaced. A value with one that is not
// defined is left out.
func (r *ejabberdReader) withoutMacros(all []keyedSetting) []EjabberdSetting {
	macros, order := r.macros, r.order
	found := []EjabberdSetting{}
	for _, s := range all {
		values := []string{}
		for _, value := range s.values {
			if whole, is := macros[value]; is {
				values = append(values, whole...)
				continue
			}
			for _, macro := range order {
				if len(macros[macro]) == 1 {
					value = strings.ReplaceAll(value, "@"+macro+"@", macros[macro][0])
				}
			}
			if strings.Count(value, "@") < 2 {
				values = append(values, value)
			}
		}
		found = append(found, EjabberdSetting{Keys: s.keys, Values: values, Line: s.line})
	}
	return found
}

// domains gives the chat domains the file names.
func (c EjabberdConfig) domains() []string {
	names := []string{}
	for _, s := range c.Settings {
		if len(s.Keys) == 1 && s.Keys[0] == "hosts" {
			names = append(names, s.Values...)
		}
	}
	return names
}

// EjabberdCertificates gives the certificates of "certfiles", whose names can be
// patterns ("/etc/letsencrypt/live/*/*.pem"). A key may be in the same file or in
// another of them: ejabberd finds which belongs to which, so none is named here.
func EjabberdCertificates(root string) []NamedCertificate {
	found := []NamedCertificate{}
	for _, config := range EjabberdConfigs(root) {
		for _, s := range config.Settings {
			if len(s.Keys) != 1 || s.Keys[0] != "certfiles" {
				continue
			}
			for _, name := range s.Values {
				if !strings.HasPrefix(name, "/") {
					continue
				}
				for _, file := range rootfs.Glob(root, name) {
					named := NamedCertificate{Config: config.Path, Certificate: file}
					if len(found) < maxFiles && !slices.Contains(found, named) {
						found = append(found, named)
					}
				}
			}
		}
	}
	return found
}
