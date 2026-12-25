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
// Each site has settings of its own, whatever others share its port. A site with none that
// a wider one covers (":443", "*.example.com") takes the wider one's (tried 2026-12-25 with
// Caddy 2.10). In 2.10, a site with several ports can have its settings on one of them
// only; in 2.11 they are on all, and they are taken to be.
//
// Not read: what Caddy sends on to other servers ("tls_curves"), a piece imported
// inside a "tls" block, and settings kept as JSON.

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
		users := caddyUsers(lines)
		// Where in kept a setting of a block is: one written twice is one.
		type place struct {
			block *serviceconf.Block
			name  string
		}
		type kept struct {
			placedSetting
			block *serviceconf.Block
		}
		places, all := map[place]int{}, []*kept{}
		for _, line := range lines {
			if line.Block == nil || line.Block.Name != "tls" {
				continue
			}
			switch line.Word {
			case "curves", "protocols", "ciphers":
			default:
				continue
			}
			s := &kept{placedSetting{Setting: settingOf(line)}, serviceconf.CaddyTop(line.Block)}
			s.Service, s.Programs = layout.Name, layout.Programs
			at, again := places[place{line.Block, line.Word}]
			switch {
			case !again:
				places[place{line.Block, line.Word}] = len(all)
				all = append(all, s)
			case line.Word == "protocols":
				all[at] = s
			default:
				all[at].Value = strings.TrimSpace(all[at].Value + " " + s.Value)
			}
		}
		for _, s := range all {
			s.usedAt = users.of(s.block, 0)
			s.place(users.unused(s.block, 0))
			found = append(found, s.Setting)
		}
	}
	return found
}

// caddyUses says where the blocks of a Caddyfile take TLS: a site at its own addresses,
// and a piece ("(name)") at those of the sites that import it.
type caddyUses struct {
	sites     map[*serviceconf.Block]caddyPlace
	importers map[string][]*serviceconf.Block // by the piece's name in lower case, "(name)"
	// unsure says that something imported is named only when Caddy runs.
	unsure bool
}

// caddyPlace is where one site is.
type caddyPlace struct {
	listening
	tls bool
}

// maxCaddyImports is how deep pieces that import pieces are followed.
const maxCaddyImports = 8

// caddyUsers finds them.
func caddyUsers(lines []serviceconf.PlacedLine) caddyUses {
	uses := caddyUses{sites: map[*serviceconf.Block]caddyPlace{}, importers: map[string][]*serviceconf.Block{}}
	// The addresses each site listens on ("bind"), and those of the sites
	// that do not say ("default_bind", among the global options).
	binds, usual := map[*serviceconf.Block]string{}, ""
	for _, line := range lines {
		switch {
		case len(line.Values) == 0:
		case line.Word == "import": // outside any block too
			name := "(" + strings.ToLower(line.Values[0]) + ")"
			uses.importers[name] = append(uses.importers[name], serviceconf.CaddyTop(line.Block))
			uses.unsure = uses.unsure || strings.Contains(name, "{")
		case line.Block == nil:
		case line.Word == "bind":
			binds[line.Block] += " " + strings.Join(line.Values, " ")
		case line.Word == "default_bind" && line.Block.Name == "":
			usual = strings.Join(line.Values, " ")
		}
	}
	for _, site := range serviceconf.CaddySites(lines) {
		addresses := binds[site.Block]
		if addresses == "" {
			addresses = usual
		}
		at := caddyPlace{tls: len(site.Addresses) > 0 || site.Unsure}
		at.unsure, at.local = site.Unsure, addresses != "" && localOnly(addresses)
		for _, address := range site.Addresses {
			at.ports = append(at.ports, address.Port)
		}
		uses.sites[site.Block] = at
	}
	return uses
}

// of gives the addresses that use the settings in an outermost block.
func (u caddyUses) of(block *serviceconf.Block, depth int) []listening {
	if at, site := u.sites[block]; site && at.tls {
		return []listening{at.listening}
	}
	used := []listening{}
	if block == nil || depth > maxCaddyImports {
		return used
	}
	for _, importer := range u.importers[block.Name] {
		for _, at := range u.of(importer, depth+1) {
			at.unsure = at.unsure || u.unsure
			used = append(used, at)
		}
	}
	return used
}

// unused says why nothing uses the settings in an outermost block, "" if that is not sure.
func (u caddyUses) unused(block *serviceconf.Block, depth int) string {
	if block == nil || u.unsure || depth > maxCaddyImports {
		return ""
	}
	if _, site := u.sites[block]; site {
		return servicereport.UnusedNoTLS
	}
	if !strings.HasPrefix(block.Name, "(") {
		return "" // a file of one site without its braces, or a route
	}
	// A piece is as unused as what imports it.
	why := servicereport.UnusedNotImported
	for _, importer := range u.importers[block.Name] {
		switch u.unused(importer, depth+1) {
		case "":
			return ""
		case servicereport.UnusedNoTLS:
			why = servicereport.UnusedNoTLS
		}
	}
	return why
}
