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
// environment, and files that include_config_file names, are not read.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
)

// Ejabberd is where its files are. They are not read as lines, but by EjabberdConfigs.
// Its program is Erlang's, as RabbitMQ's is.
var Ejabberd = Layout{Name: servicereport.Ejabberd, Programs: []string{"beam.smp"}}

// ejabberdFiles are the settings of the distributions' packages, of ejabberd's own
// installer and image, and of FreeBSD's package.
var ejabberdFiles = []string{"/etc/ejabberd/ejabberd.yml", "/opt/ejabberd/conf/ejabberd.yml", "/usr/local/etc/ejabberd/ejabberd.yml"}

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

// EjabberdConfigs reads the files that are there.
func EjabberdConfigs(root string) []EjabberdConfig {
	found := []EjabberdConfig{}
	for _, file := range ejabberdFiles {
		if text, ok := proxyFile(root, file); ok {
			found = append(found, EjabberdConfig{Path: file, Settings: ejabberdSettings(text)})
		}
	}
	return found
}

// ejabberdSettings gives the settings of a file, without its macros. A value with a
// macro that is not defined there is left out.
func ejabberdSettings(text string) []EjabberdSetting {
	all := yamlSettings(text)
	macros, order := map[string][]string{}, []string{}
	for _, s := range all {
		if !s.unread && len(s.keys) == 2 && s.keys[0] == "define_macro" {
			macros[s.keys[1]] = s.values
			order = append(order, s.keys[1])
		}
	}
	found := []EjabberdSetting{}
	for _, s := range all {
		if s.unread || len(s.keys) == 0 || s.keys[0] == "define_macro" {
			continue
		}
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
