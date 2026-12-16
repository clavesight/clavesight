package servicesettings

// Dovecot. Its own defaults leave ML-KEM to OpenSSL, so only what is written
// can rule it out. A setting given twice takes its last value; one made for a
// single address or name in a block is treated the same way.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// readDovecot gives the TLS settings of a Dovecot that has TLS on.
func readDovecot(root string) []hostreport.ServiceSetting {
	found := []hostreport.ServiceSetting{}
	layout := serviceconf.Dovecot
	if !installed(root, layout.Programs) {
		return found
	}
	for _, config := range layout.Open(root) {
		values := effective{}
		values.add(config, func(word string) string { return word })
		if strings.EqualFold(values["ssl"].Value, "no") {
			continue
		}
		listen, set := values["listen"]
		local := set && localOnly(listen.Value)
		for _, name := range []string{"ssl_curve_list", "ssl_min_protocol", "ssl_cipher_list"} {
			// Set to nothing means the default.
			if s, set := values[name]; set && s.Value != "" {
				s.Service, s.Programs, s.LocalOnly = layout.Name, layout.Programs, local
				found = append(found, s)
			}
		}
	}
	return found
}
