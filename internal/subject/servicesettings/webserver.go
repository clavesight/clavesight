package servicesettings

// What nginx and Apache share: how a directive is read, and the OpenSSL
// commands that either can hand on.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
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
func (s webServer) read(root string) []hostreport.ServiceSetting {
	found := []hostreport.ServiceSetting{}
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
func (s webServer) setting(line serviceconf.Line) (hostreport.ServiceSetting, bool) {
	// nginx allows more than one directive on a line: stop at the first ";".
	values := []string{}
	for _, value := range line.Values {
		before, _, ended := strings.Cut(value, ";")
		if before = strings.Trim(before, `"'`); before != "" {
			values = append(values, before)
		}
		if ended {
			break
		}
	}
	kept := slices.Contains(s.settings, line.Word) ||
		line.Word == s.command && len(values) > 1 && slices.Contains(commands, strings.ToLower(values[0]))
	if !kept || len(values) == 0 {
		return hostreport.ServiceSetting{}, false
	}
	return hostreport.ServiceSetting{Service: s.layout.Name, Programs: s.layout.Programs,
		Line: line.Number, Name: line.Word, Value: strings.Join(values, " ")}, true
}

// commandRestriction judges an OpenSSL command handed on by a directive: its
// name and value ("Groups prime256v1").
func commandRestriction(text string) (why, fix string) {
	command, value, _ := strings.Cut(text, " ")
	if strings.Contains(value, "$") {
		return "", ""
	}
	switch strings.ToLower(command) {
	case "groups", "curves":
		return groupList(value)
	case "maxprotocol":
		if slices.Contains(belowTLS13, strings.ToLower(value)) {
			return noTLS13, "set it to `TLSv1.3`, or remove the line"
		}
	}
	return "", ""
}
