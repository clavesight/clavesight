package servicesettings

// Caddy: the "tls" block of a site, or of a piece that sites import.
//
//	example.com {
//	    tls {
//	        protocols tls1.2 tls1.3
//	        curves x25519mlkem768 x25519
//	    }
//	}
//
// "curves" given twice adds up; the last "protocols" counts.
//
// Not read: what Caddy sends on to other servers ("tls_curves"), and settings
// kept as JSON.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// readCaddy gives the TLS settings of each "tls" block.
func readCaddy(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.Caddy
	if !installed(root, layout.Programs) {
		return found
	}
	for _, config := range layout.Open(root) {
		lines := config.InOrder()
		// The addresses each site listens on ("bind"), and those of the sites
		// that do not say ("default_bind", among the global options).
		binds, usual := map[*serviceconf.Block]string{}, ""
		for _, line := range lines {
			switch {
			case line.Word == "bind":
				binds[line.Block] += " " + strings.Join(line.Values, " ")
			case line.Word == "default_bind" && line.Block != nil && line.Block.Name == "":
				usual = strings.Join(line.Values, " ")
			}
		}
		// Where in found a setting of a block is: one written twice is one.
		type place struct {
			block *serviceconf.Block
			name  string
		}
		places := map[place]int{}
		for _, line := range lines {
			if line.Block == nil || line.Block.Name != "tls" {
				continue
			}
			switch line.Word {
			case "curves", "protocols", "ciphers":
			default:
				continue
			}
			s := settingOf(line)
			addresses := binds[line.Block.Parent]
			if addresses == "" {
				addresses = usual
			}
			s.Service, s.Programs, s.LocalOnly = layout.Name, layout.Programs, addresses != "" && localOnly(addresses)
			at, again := places[place{line.Block, line.Word}]
			switch {
			case !again:
				places[place{line.Block, line.Word}] = len(found)
				found = append(found, s)
			case line.Word == "protocols":
				found[at] = s
			default:
				found[at].Value = strings.TrimSpace(found[at].Value + " " + s.Value)
			}
		}
	}
	return found
}
