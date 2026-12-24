package servicesettings

// What nginx and Apache share: how a directive is read. Every block counts.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// commands are the OpenSSL commands kept from a setting that hands one over
// ("SSLOpenSSLConfCmd Groups X25519").
var commands = []string{"groups", "curves", "maxprotocol", "minprotocol", "ciphersuites", "cipherstring"}

// webServer says which directives of one server are read.
type webServer struct {
	layout   serviceconf.Layout
	settings []string // the words (lower case) that are kept
	command  string   // the word that hands a command to OpenSSL
}

// read lists the server's settings, if it is installed. Every block counts.
func (s webServer) read(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	if !installed(root, s.layout.Programs) {
		return found
	}
	for _, config := range s.layout.Open(root) {
		config.Read(func(path string, lines []serviceconf.Line) {
			for _, line := range lines {
				if setting, ok := s.setting(line); ok {
					setting.File = path
					found = append(found, setting)
				}
			}
		})
	}
	return found
}

// setting makes a report's setting of a line, if it is one that is kept.
func (s webServer) setting(line serviceconf.Line) (servicereport.Setting, bool) {
	values := []string{}
	for _, value := range line.Values {
		if value = strings.Trim(value, `"'`); value != "" {
			values = append(values, value)
		}
	}
	kept := slices.Contains(s.settings, line.Word) ||
		line.Word == s.command && len(values) > 1 && slices.Contains(commands, strings.ToLower(values[0]))
	if !kept || len(values) == 0 {
		return servicereport.Setting{}, false
	}
	return servicereport.Setting{Service: s.layout.Name, Programs: s.layout.Programs,
		Line: line.Number, Name: line.Word, Value: strings.Join(values, " ")}, true
}
