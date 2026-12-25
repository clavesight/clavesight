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
// A piece can also be imported inside a "tls" block, and its lines then stand where the
// "import" does (tried 2026-12-25 with 2.11.9, "caddy adapt"):
//
//	(modern) {
//	    curves x25519mlkem768 x25519
//	}
//	example.com {
//	    tls {
//	        import modern
//	    }
//	}
//
// The connections to the servers behind Caddy are in caddyservers.go.
//
// Not read: settings kept as JSON, and the block that an "import" line can hand to a piece ("{block}"). What it hands over as
// words ("{args[0]}") is shown as written, and not judged.

import (
	"slices"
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
		inside := linesInside(lines)
		done := map[*serviceconf.Block]bool{}
		for _, line := range lines {
			if line.Block == nil || line.Block.Name != "tls" || done[line.Block] {
				continue
			}
			done[line.Block] = true
			top := serviceconf.CaddyTop(line.Block)
			for _, s := range inside.settings(line.Block, "curves", "protocols", "ciphers") {
				placed := placedSetting{Setting: s, usedAt: users.of(top)}
				placed.Service, placed.Programs = layout.Name, layout.Programs
				placed.place(users.unused(top))
				found = append(found, placed.Setting)
			}
		}
		found = append(found, caddyServers(lines, inside, users)...)
	}
	return joinCopies(found)
}

// caddyLines are the lines directly inside each block of a Caddyfile.
type caddyLines struct {
	of map[*serviceconf.Block][]serviceconf.PlacedLine
	// pieces are the blocks to import, by name in lower case, "(name)".
	pieces map[string][]*serviceconf.Block
	// left is how many more lines are taken from pieces, for the whole file. It stops pieces
	// made to import each other many times over.
	left int
}

// maxCaddyLines is the most lines taken from pieces for one Caddyfile.
const maxCaddyLines = 20000

// maxCaddyImports is how deep pieces that import pieces are followed in a "tls" block.
const maxCaddyImports = 8

// linesInside sorts the lines of a Caddyfile by block.
func linesInside(lines []serviceconf.PlacedLine) *caddyLines {
	inside := &caddyLines{of: map[*serviceconf.Block][]serviceconf.PlacedLine{},
		pieces: map[string][]*serviceconf.Block{}, left: maxCaddyLines}
	for _, line := range lines {
		block := line.Block
		if block == nil {
			continue
		}
		if len(inside.of[block]) == 0 && block.Parent == nil && strings.HasPrefix(block.Name, "(") {
			inside.pieces[block.Name] = append(inside.pieces[block.Name], block)
		}
		inside.of[block] = append(inside.of[block], line)
	}
	return inside
}

// caddyReplaced are the settings of which the last counts. Any other adds up.
var caddyReplaced = []string{"protocols", "tls_curves"}

// settings gives those with these names of one block, such as "tls", with those of the
// pieces imported in it.
//
// A list written on several lines is one setting. Its place is then the first of the lines
// in the block itself, which may be an "import": two sites can add different things to
// one piece, and a setting is told from others by its place.
func (c *caddyLines) settings(block *serviceconf.Block, names ...string) []servicereport.Setting {
	found, at := []servicereport.Setting{}, map[string]int{}
	owners := []serviceconf.PlacedLine{} // the block's own line for each of found
	for _, own := range c.of[block] {
		for _, line := range c.expand(own, 0) {
			if !slices.Contains(names, line.Word) {
				continue
			}
			s := settingOf(line)
			i, again := at[line.Word]
			switch {
			case !again:
				at[line.Word] = len(found)
				found, owners = append(found, s), append(owners, own)
			case slices.Contains(caddyReplaced, line.Word):
				found[i] = s
			default:
				found[i].Value = strings.TrimSpace(found[i].Value + " " + s.Value)
				found[i].File, found[i].Line = owners[i].Path, owners[i].Number
			}
		}
	}
	return found
}

// expand gives the lines that a line stands for: those of a piece for one that imports it,
// and otherwise itself. (The lines of an imported file are in the block already.)
func (c *caddyLines) expand(line serviceconf.PlacedLine, depth int) []serviceconf.PlacedLine {
	if line.Word != "import" || len(line.Values) == 0 {
		return []serviceconf.PlacedLine{line}
	}
	lines := []serviceconf.PlacedLine{}
	if depth >= maxCaddyImports {
		return lines
	}
	for _, piece := range c.pieces[pieceName(line.Values[0])] {
		for _, inner := range c.of[piece] {
			if c.left <= 0 {
				return lines
			}
			c.left--
			lines = append(lines, c.expand(inner, depth+1)...)
		}
	}
	return lines
}

// pieceName is the name of the block that "import name" stands for, as the reader gives
// it: in lower case.
func pieceName(name string) string {
	return "(" + strings.ToLower(name) + ")"
}

// caddyUses says where the blocks of a Caddyfile take TLS: a site at its own addresses,
// and a piece ("(name)") at those of the sites that import it.
type caddyUses struct {
	sites     map[*serviceconf.Block]caddyPlace
	importers map[string][]*serviceconf.Block // by pieceName; nil for a line outside any block
	// unsure says that something imported is named only when Caddy runs.
	unsure bool
}

// caddyPlace is where one site is.
type caddyPlace struct {
	listening
	tls bool
}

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
			name, importer := pieceName(line.Values[0]), serviceconf.CaddyTop(line.Block)
			if !slices.Contains(uses.importers[name], importer) {
				uses.importers[name] = append(uses.importers[name], importer)
			}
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

// from gives an outermost block and all that import it, directly or by way of other pieces.
// circular says that it imports itself, which Caddy does not start with.
func (u caddyUses) from(block *serviceconf.Block) (all []*serviceconf.Block, circular bool) {
	all = []*serviceconf.Block{block}
	for i := 0; i < len(all); i++ { // all grows on the way
		if all[i] == nil || !strings.HasPrefix(all[i].Name, "(") {
			continue
		}
		for _, importer := range u.importers[all[i].Name] {
			circular = circular || importer == block
			if !slices.Contains(all, importer) {
				all = append(all, importer)
			}
		}
	}
	return all, circular
}

// of gives the addresses that use the settings in an outermost block.
func (u caddyUses) of(block *serviceconf.Block) []listening {
	used := []listening{}
	all, _ := u.from(block)
	for _, one := range all {
		if at, site := u.sites[one]; site && at.tls {
			at.unsure = at.unsure || u.unsure && one != block
			used = append(used, at.listening)
		}
	}
	return used
}

// unused says why nothing uses the settings in an outermost block, "" if that is not sure.
func (u caddyUses) unused(block *serviceconf.Block) string {
	all, circular := u.from(block)
	if u.unsure || circular {
		return ""
	}
	why := servicereport.UnusedNotImported
	for _, one := range all {
		if _, site := u.sites[one]; site {
			why = servicereport.UnusedNoTLS
		} else if one == nil || !strings.HasPrefix(one.Name, "(") {
			return "" // a file of one site without its braces, or a route
		}
	}
	return why
}
