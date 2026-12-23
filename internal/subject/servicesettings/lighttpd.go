package servicesettings

// lighttpd. What its TLS allows is given to OpenSSL in one setting, a list of
// commands and values:
//
//	ssl.openssl.ssl-conf-cmd = ("MinProtocol" => "TLSv1.2", "Groups" => "P-256")
//
// Tried with 1.4.76 (AlmaLinux 10) and 1.4.85 (FreeBSD 15.1): both accept
// ML-KEM with no setting, and "Groups", "Curves" and "MaxProtocol" rule it out
// when they leave it out. The older "ssl.ec-curve" changes nothing in either,
// so it is not read.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// lighttpdCommand is the setting that hands commands to OpenSSL.
const lighttpdCommand = "ssl.openssl.ssl-conf-cmd"

var lighttpd = service{
	names: []string{serviceconf.Lighttpd.Name},
	read:  readLighttpd,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if s.Name != lighttpdCommand {
			return "", ""
		}
		if command, value, _ := strings.Cut(s.Value, " "); strings.EqualFold(command, "Protocol") {
			if slices.Contains(opensslProtocols(value), "TLSv1.3") {
				return "", ""
			}
			return noTLS13, "allow `TLSv1.3`, or remove it"
		}
		return commandRestriction(s.Value)
	},
	versions: func(s servicereport.Setting) []string {
		command, value, _ := strings.Cut(s.Value, " ")
		switch {
		case s.Name != lighttpdCommand:
		case strings.EqualFold(command, "MinProtocol"):
			return []string{value}
		case strings.EqualFold(command, "Protocol"):
			// Those named, not those left on by saying nothing about them.
			return versionsOn(strings.ReplaceAll(value, ",", " "), false)
		}
		return nil
	},
}

// opensslProtocols gives the versions left on by OpenSSL's "Protocol" command:
// all are on to begin with, and each word switches one on, or off with "-"
// ("-ALL, TLSv1.2, TLSv1.3").
func opensslProtocols(value string) []string {
	return versionsOn("all "+strings.ReplaceAll(value, ",", " "), false)
}

// readLighttpd gives the TLS settings of a lighttpd that has TLS on.
func readLighttpd(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.Lighttpd
	if !installed(root, layout.Programs) {
		return found
	}
	for _, config := range layout.Open(root) {
		kept := []servicereport.Setting{}
		tls, bound, reachable := false, false, false
		for _, line := range config.InOrder() {
			switch {
			case len(line.Values) == 0:
			case line.Word == "ssl.engine":
				tls = tls || strings.EqualFold(line.Values[0], "enable")
			case line.Word == "server.bind":
				bound, reachable = true, reachable || !localOnly(line.Values[0])
			case strings.HasPrefix(line.Word, `$server["socket"]`):
				reachable = reachable || !localBind(line.Values[0])
			case line.Word == "ssl.cipher-list":
				s := settingOf(line)
				kept = append(kept, s)
			case line.Word == lighttpdCommand:
				// Pairs: a command and its value.
				for i := 0; i+1 < len(line.Values); i += 2 {
					if name := strings.ToLower(line.Values[i]); slices.Contains(commands, name) || name == "protocol" {
						s := settingOf(line)
						s.Value = line.Values[i] + " " + line.Values[i+1]
						kept = append(kept, s)
					}
				}
			}
		}
		if !tls {
			continue
		}
		for _, s := range kept {
			s.Service, s.Programs, s.LocalOnly = layout.Name, layout.Programs, bound && !reachable
			found = append(found, s)
		}
	}
	return found
}
