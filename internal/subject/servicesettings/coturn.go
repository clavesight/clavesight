package servicesettings

// coturn, the relay of many video call systems. Its "ec-curve-name" takes one
// curve, and one it has a number for: an ML-KEM name is refused ("unknown curve
// name") and classical key exchange is used, so any value rules ML-KEM out.
//
// Tried with 4.19.2 (AlmaLinux 10) and FreeBSD 15.1's release. With no setting
// both accept ML-KEM, though the help says that the default is prime256v1.

import (
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

var coturn = service{
	names: []string{serviceconf.Coturn.Name},
	read:  readCoturn,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if s.Name == "ec-curve-name" {
			return "sets one classical curve, and takes no ML-KEM name", "remove the line"
		}
		return "", ""
	},
	versions: func(servicereport.Setting) []string { return nil },
}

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
