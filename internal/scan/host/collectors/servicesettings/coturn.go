package servicesettings

// coturn, the relay of many video call systems.

import (
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// readCoturn gives the TLS settings of a coturn that has a certificate, and
// has not switched off both TLS and DTLS.
func readCoturn(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.Coturn
	if !installed(root, layout.Programs) {
		return found
	}
	for _, config := range layout.Open(root) {
		kept, addresses := []servicereport.Setting{}, ""
		on := map[string]bool{}
		for _, line := range config.InOrder() {
			on[line.Word] = true
			switch line.Word {
			case "listening-ip": // one address a line
				addresses += " " + lineValue(line.Line)
			case "ec-curve-name", "cipher-list":
				s := settingOf(line)
				s.Service, s.Programs = layout.Name, layout.Programs
				kept = append(kept, s)
			}
		}
		if !on["cert"] || on["no-tls"] && on["no-dtls"] {
			continue
		}
		for _, s := range kept {
			s.LocalOnly = on["listening-ip"] && localOnly(addresses)
			found = append(found, s)
		}
	}
	return found
}
