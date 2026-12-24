package servicesettings

// OpenVPN, as a server or a client. A setting may start with "--", as on the command
// line. "ecdh-curve" does nothing with OpenSSL 3 (OpenVPN says so when it starts), so
// it is not read.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// openVPNSettings are the settings kept.
var openVPNSettings = []string{"tls-groups", "tls-version-min", "tls-version-max", "tls-cipher", "tls-ciphersuites"}

// readOpenVPN gives the TLS settings of each of OpenVPN's configurations: one
// file is one server or client.
func readOpenVPN(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.OpenVPN
	if !installed(root, layout.Programs) {
		return found
	}
	for _, config := range layout.Open(root) {
		values := effective{}
		for _, line := range config.InOrder() {
			s := settingOf(line)
			s.Name = strings.TrimPrefix(s.Name, "--")
			// Each takes one value. What follows is a comment (";" starts one
			// too) or "or-highest", which says what to do if the library lacks
			// the version.
			s.Value, _, _ = strings.Cut(s.Value, " ")
			values[s.Name] = s
		}
		if _, static := values["secret"]; static {
			continue // a key both sides have: no TLS
		}
		at, set := values["local"]
		for _, name := range openVPNSettings {
			if s, written := values[name]; written {
				s.Service, s.Programs, s.LocalOnly = layout.Name, layout.Programs, set && localOnly(at.Value)
				found = append(found, s)
			}
		}
	}
	return found
}
