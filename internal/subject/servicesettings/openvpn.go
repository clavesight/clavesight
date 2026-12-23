package servicesettings

// OpenVPN, as a server or a client. With no setting it uses OpenSSL's own
// lists, so only what is written can rule ML-KEM out. Tried with 2.7.10 on
// FreeBSD (OpenSSL 3.5), a server and a client of each kind:
//
//   - "tls-groups" and "tls-version-max" decide for the side they are on,
//     whichever that is. Given twice, the last counts.
//   - "ecdh-curve" does nothing with OpenSSL 3 (it says so when it starts), so
//     it is not read.
//   - A setting may start with "--", as on the command line.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// openVPNSettings are the settings kept.
var openVPNSettings = []string{"tls-groups", "tls-version-min", "tls-version-max", "tls-cipher", "tls-ciphersuites"}

var openVPN = service{
	names: []string{serviceconf.OpenVPN.Name},
	read:  readOpenVPN,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		switch s.Name {
		case "tls-groups":
			return groupList(s.Value)
		case "tls-version-max":
			if slices.Contains(belowTLS13, "tlsv"+s.Value) || s.Value == "1.0" {
				return noTLS13, "set it to `1.3`, or remove the line"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name == "tls-version-min" {
			return []string{"TLSv" + s.Value}
		}
		return nil
	},
}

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
