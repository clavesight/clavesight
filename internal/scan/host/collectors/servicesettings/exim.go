package servicesettings

// Exim built with OpenSSL. One built with GnuTLS ignores both settings read here.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// readExim gives the TLS settings of an Exim that offers TLS. Only the main
// section of its configuration counts: what follows "begin" is for routers,
// transports and the rest.
func readExim(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.Exim
	if !installed(root, layout.Programs) {
		return found
	}
	if usesGnuTLS(root, programFiles(root, layout.Programs)) {
		return found // it ignores both settings
	}
	// Macros are not replaced: a group name such as X25519MLKEM768 looks
	// like one that was never defined, and would be dropped.
	layout.Macros = false
	for _, config := range layout.Open(root) {
		values := effective{}
		for _, line := range config.InOrder() {
			if line.Word == "begin" {
				break
			}
			values[line.Word] = settingOf(line)
		}
		// Offered to every client unless the list of hosts is emptied.
		if hosts, set := values["tls_advertise_hosts"]; set && hosts.Value == "" {
			continue
		}
		listen, set := values["local_interfaces"]
		local := set && eximLocalOnly(listen.Value)
		for _, name := range []string{"tls_eccurve", "openssl_options"} {
			if s, set := values[name]; set && s.Value != "" {
				s.Service, s.Programs, s.LocalOnly = layout.Name, layout.Programs, local
				found = append(found, s)
			}
		}
	}
	return found
}

// eximLocalOnly is localOnly for Exim's lists, which are separated by ":",
// or by another character named first ("<; 127.0.0.1 ; ::1"). The reader has
// taken the "<" off; ";" is the character in use.
func eximLocalOnly(value string) bool {
	separator := ":"
	if rest, found := strings.CutPrefix(value, ";"); found {
		separator, value = ";", rest
	}
	addresses := slices.DeleteFunc(strings.Split(value, separator), func(a string) bool { return strings.TrimSpace(a) == "" })
	for i := range addresses {
		addresses[i] = strings.TrimSpace(addresses[i])
	}
	return len(addresses) > 0 && localOnly(strings.Join(addresses, ","))
}
