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
// What a site imports is put in it first (see serviceconf/caddyimport.go), so the settings
// here are always in the site itself, or in a piece that nothing imports.
//
// The connections to the servers behind Caddy are in caddyservers.go.
//
// Settings kept as JSON have the same meaning and other names (serviceconf/caddyjson.go).

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// readCaddy gives the TLS settings of each "tls" block.
func readCaddy(root string, layout serviceconf.Layout) []servicereport.Setting {
	found := []servicereport.Setting{}
	if len(programFilesOf(root, layout)) == 0 {
		return found
	}
	for _, config := range layout.Open(root) {
		file := serviceconf.ReadCaddy(config)
		sites := caddyPlaces(file)
		inside := caddyLines{}
		for _, line := range file.Lines {
			if line.Block != nil {
				inside[line.Block] = append(inside[line.Block], line)
			}
		}
		done := map[*serviceconf.Block]bool{}
		for _, line := range file.Lines {
			if line.Block == nil || line.Block.Name != "tls" || done[line.Block] {
				continue
			}
			done[line.Block] = true
			top := serviceconf.CaddyTop(line.Block)
			for _, s := range inside.settings(line.Block, "curves", "protocols", "ciphers") {
				placed := placedSetting{Setting: s, usedAt: sites.of(top)}
				placed.Service, placed.Programs = layout.Name, layout.Programs
				placed.place(sites.unused(top))
				found = append(found, placed.Setting)
			}
		}
		found = append(found, caddyServers(file.Lines, inside, sites)...)
	}
	return append(joinCopies(found), caddyJSON(root, layout)...)
}

// caddyJSON gives the settings of a Caddy that has them as JSON.
func caddyJSON(root string, layout serviceconf.Layout) []servicereport.Setting {
	found := []servicereport.Setting{}
	for _, option := range serviceconf.CaddyJSONOptions(root, layout) {
		s := placedSetting{Setting: servicereport.Setting{Service: layout.Name, Programs: layout.Programs, File: option.Path, Line: option.Line,
			Name: option.Name, Value: strings.Join(option.Values, " ")}}
		if option.Onward {
			s.LocalOnly = len(option.Servers) > 0 && !slices.ContainsFunc(option.Servers, func(server string) bool { return !caddyLocalServer(server) })
		} else {
			at := listening{local: len(option.Listen) > 0}
			for _, address := range option.Listen {
				port, plain := serviceconf.CaddyListen(address)
				switch {
				case strings.HasPrefix(plain, "unix"): // no port, and only for this machine
					continue
				case port == 0:
					at.unsure = true
				default:
					at.ports = append(at.ports, port)
				}
				at.local = at.local && !strings.HasPrefix(plain, ":") && localServer(plain)
			}
			if !option.Plain {
				s.usedAt = []listening{at}
			}
			s.place(servicereport.UnusedNoTLS)
		}
		found = append(found, s.Setting)
	}
	return found
}

// caddyLines are the lines directly inside each block of a Caddyfile.
type caddyLines map[*serviceconf.Block][]serviceconf.CaddyLine

// caddyReplaced are the settings of which the last counts. Any other adds up.
var caddyReplaced = []string{"protocols", "tls_curves"}

// settings gives those with these names of one block, such as "tls".
//
// A list written on several lines is one setting. Its place is then the first of the lines
// in the block itself, which may be an "import": two sites can add different things to
// one piece, and a setting is told from others by its place.
func (c caddyLines) settings(block *serviceconf.Block, names ...string) []servicereport.Setting {
	found, at := []servicereport.Setting{}, map[string]int{}
	lists := [][]string{}                // the values of each of found
	owners := []serviceconf.CaddyPlace{} // and its line in the block
	for _, line := range c[block] {
		if !slices.Contains(names, line.Word) {
			continue
		}
		s := settingOf(line.PlacedLine)
		i, again := at[line.Word]
		switch {
		case !again:
			at[line.Word] = len(found)
			found, lists, owners = append(found, s), append(lists, []string{s.Value}), append(owners, line.Own)
		case slices.Contains(caddyReplaced, line.Word):
			found[i], lists[i] = s, []string{s.Value}
		default:
			lists[i] = append(lists[i], s.Value)
			found[i].File, found[i].Line = owners[i].Path, owners[i].Number
		}
	}
	for i := range found {
		found[i].Value = strings.TrimSpace(strings.Join(lists[i], " "))
	}
	return found
}

// caddyUses says where the sites of a Caddyfile take TLS.
type caddyUses struct {
	sites map[*serviceconf.Block]caddyPlace
	// unsure says that not everything that is imported is known.
	unsure bool
}

// caddyPlace is where one site is.
type caddyPlace struct {
	listening
	tls bool
}

// caddyPlaces finds them.
func caddyPlaces(file serviceconf.CaddyFile) caddyUses {
	uses := caddyUses{sites: map[*serviceconf.Block]caddyPlace{}, unsure: file.Unsure}
	// The addresses each site listens on ("bind"), and those of the sites
	// that do not say ("default_bind", among the global options).
	binds, usual := map[*serviceconf.Block]string{}, ""
	for _, line := range file.Lines {
		switch {
		case len(line.Values) == 0 || line.Block == nil:
		case line.Word == "bind":
			binds[line.Block] += " " + strings.Join(line.Values, " ")
		case line.Word == "default_bind" && line.Block.Name == "":
			usual = strings.Join(line.Values, " ")
		}
	}
	for _, site := range serviceconf.CaddySites(file.Lines) {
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
func (u caddyUses) of(block *serviceconf.Block) []listening {
	if at := u.sites[block]; at.tls {
		return []listening{at.listening}
	}
	return nil
}

// unused says why nothing uses the settings in an outermost block, "" if that is not sure.
func (u caddyUses) unused(block *serviceconf.Block) string {
	if _, site := u.sites[block]; site && !u.unsure {
		return servicereport.UnusedNoTLS
	}
	return u.notImported(block)
}

// notImported is why a setting that any site can use has no effect: it is in a piece that
// none imports. It is "" for one in a site, or if that is not sure.
func (u caddyUses) notImported(block *serviceconf.Block) string {
	if u.unsure || !strings.HasPrefix(block.Name, "(") {
		return ""
	}
	return servicereport.UnusedNotImported
}
