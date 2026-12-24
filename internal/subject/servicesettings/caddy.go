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
// Tried with 2.11.9 (FreeBSD 15.1): it accepts ML-KEM with nothing set, and
// "curves" rules it out when it names none. "protocols" gives the lowest
// version and then the highest, so only a second word can switch TLS 1.3 off.
// "curves" given twice adds up; the last "protocols" counts. Caddy does not
// start with a name it does not know, and knows them in lower case only:
// x25519mlkem768 from 2.10 (its source), and not secp256r1mlkem768.
//
// Not read: what Caddy sends on to other servers ("tls_curves"), and settings
// kept as JSON.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

var caddy = service{
	names: []string{serviceconf.Caddy.Name},
	read:  readCaddy,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if strings.Contains(s.Value, "{") {
			return "", "" // "{$CURVES}" or "{args[0]}", known only when Caddy runs
		}
		switch s.Name {
		case "curves":
			if s.Value != "" && !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, "remove the line, or add `x25519mlkem768` to it if Caddy is 2.10 or later (an older one does not start with that name)"
			}
		case "protocols":
			if words := strings.Fields(s.Value); len(words) > 1 && words[1] != "tls1.3" {
				return noTLS13, "make its second version `tls1.3`, or remove the line"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name != "protocols" {
			return nil
		}
		// "tls1.2 tls1.2" is one version.
		return slices.Compact(strings.Fields(strings.ReplaceAll(s.Value, "tls", "TLSv")))
	},
}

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
