package servicesettings

// lighttpd. What its TLS allows is given to OpenSSL in one setting, a list of commands
// and values, and each is listed as a setting. The older "ssl.ec-curve" changes nothing
// (tried with 1.4.76 and 1.4.85), so it is not read.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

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
			case line.Word == servicereport.LighttpdCommand:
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
