package servicesettings

// What nginx and Apache share: how a directive is read, and which ports it is for.
//
// Both have settings for all sites and for one site, and several sites can share a port.
// The site's own setting then wins over the one for all. Some settings have to be known
// before the client has said which site it wants: for those, the first site of the port
// decides for all of them, whatever the others say. Which settings those are was tried
// 2026-12-25 with nginx 1.22 to 1.31 and Apache 2.4.72:
//
//   - the key exchange groups, and OpenSSL's MaxProtocol: always the first site's;
//   - nginx's ssl_protocols: the first site's before 1.29.2, and each site's own since;
//   - Apache's SSLProtocol: each site's own, and the first site's where one has none.
//
// nginx's stream section follows the rules of its web sites (tried with 1.25.4, 1.27.5 and
// 1.29.8; before 1.25.5 each server there has a port of its own), and in its mail section
// each server has a port of its own.
//
// Anything not tried, or not understood, is taken to count, so that nothing that
// holds a machine back is hidden.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// commands are the OpenSSL commands kept from a setting that hands one over
// ("SSLOpenSSLConfCmd Groups X25519").
var commands = []string{"groups", "curves", "maxprotocol", "minprotocol", "ciphersuites", "cipherstring"}

// commandKind starts the kind of a setting that is such a command.
const commandKind = "command "

// The commands that the first site of a port decides.
const (
	groupsKind      = commandKind + "groups"
	maxProtocolKind = commandKind + "maxprotocol"
)

// webServer says how the settings of one program are read.
type webServer struct {
	layout   serviceconf.Layout
	settings []string // the words (lower case) that are kept
	command  string   // the word that hands a command to OpenSSL
	// servers finds the sites.
	servers func([]serviceconf.PlacedLine) []serviceconf.WebServer
	// place says which site's block a line is in. For a setting for all sites that is the
	// block around them, nil if they are in none. known is false for a line in some other
	// block. conditional says that the line may not count, as it is in a block with a
	// condition.
	place func(*serviceconf.Block) (site *serviceconf.Block, conditional, known bool)
	// first are the kinds of setting that the first site of a port decides.
	first []string
	// commandsReplace says that a site with any command takes none of those for all
	// sites (nginx); otherwise each command is replaced by itself (Apache).
	commandsReplace bool
	// groups is the program's own setting for groups, which the command wins over.
	groups string
}

// webSetting is a setting and what is known of its use.
type webSetting struct {
	servicereport.Setting
	kind        string // what it sets: its word, or the command it hands over
	site        *serviceconf.Block
	conditional bool
	known       bool
	usedAt      []serviceconf.WebAddress
}

// webConfig is one configuration with its settings and sites.
type webConfig struct {
	webServer
	main    string // the main file
	lines   []serviceconf.PlacedLine
	found   []*webSetting
	servers []serviceconf.WebServer
}

// read lists the server's settings, if it is installed, with the ports they are for.
func (s webServer) read(root string) []*webConfig {
	configs := []*webConfig{}
	if len(programFilesOf(root, s.layout)) == 0 {
		return configs
	}
	for _, config := range s.layout.Open(root) {
		lines := config.InOrder()
		c := &webConfig{webServer: s, main: config.Main, lines: lines, servers: s.servers(lines)}
		for _, line := range lines {
			if setting, ok := s.setting(line); ok {
				c.found = append(c.found, setting)
			}
		}
		c.follow()
		configs = append(configs, c)
	}
	return configs
}

// setting makes a report's setting of a line, if it is one that is kept.
func (s webServer) setting(line serviceconf.PlacedLine) (*webSetting, bool) {
	values := []string{}
	for _, value := range line.Values {
		if value = strings.Trim(value, `"'`); value != "" {
			values = append(values, value)
		}
	}
	kept, kind := slices.Contains(s.settings, line.Word), line.Word
	if line.Word == s.command && len(values) > 1 {
		command := strings.ToLower(values[0])
		kept = slices.Contains(commands, command)
		if command == "curves" { // the same by its older name
			command = "groups"
		}
		kind = commandKind + command
	}
	if !kept || len(values) == 0 {
		return nil, false
	}
	found := &webSetting{kind: kind, Setting: servicereport.Setting{Service: s.layout.Name, Programs: s.layout.Programs,
		File: line.Path, Line: line.Number, Name: line.Word, Value: strings.Join(values, " ")}}
	found.site, found.conditional, found.known = s.place(line.Block)
	return found, true
}

// follow finds the ports each setting is for, and says why where there are none.
func (c *webConfig) follow() {
	kinds := []string{}
	for _, s := range c.found {
		if !slices.Contains(kinds, s.kind) {
			kinds = append(kinds, s.kind)
		}
	}
	for _, server := range c.servers {
		for _, address := range server.Addresses {
			for _, kind := range kinds {
				if !c.decides(server, address, kind) {
					continue
				}
				for _, s := range c.inUse(server.Block, kind) {
					s.usedAt = append(s.usedAt, address)
				}
			}
		}
	}
	for _, s := range c.found {
		if len(s.usedAt) > 0 {
			s.Ports, s.LocalOnly = portsOf(s.usedAt)
		} else {
			s.Unused = c.unused(s)
		}
	}
}

// decides says whether a site's settings of a kind are used at one of its addresses.
func (c *webConfig) decides(server serviceconf.WebServer, address serviceconf.WebAddress, kind string) bool {
	if address.Default || !slices.Contains(c.first, kind) {
		return true
	}
	// If the first site is there only on some condition, the others may come first.
	for _, other := range c.servers {
		for _, at := range other.Addresses {
			if at.Default && at.SameGroup(address) && other.Block != nil {
				_, conditional, _ := c.place(other.Block)
				return conditional
			}
		}
	}
	return true // the first takes no TLS there
}

// inUse gives the settings of a kind that a site uses: its last, or else the last of
// those for all sites. One with a condition does not hide the one before it.
func (c *webConfig) inUse(site *serviceconf.Block, kind string) []*webSetting {
	used := []*webSetting{}
	if kind == c.groups && len(c.inUse(site, groupsKind)) > 0 {
		return used
	}
	command := strings.HasPrefix(kind, commandKind)
	hidden := false
	levels := []*serviceconf.Block{site}
	if site != nil {
		levels = append(levels, around(site))
	}
	for _, level := range levels {
		for _, s := range slices.Backward(c.found) {
			if !s.known || s.site != level || hidden {
				continue
			}
			if s.kind == kind {
				used = append(used, s)
				hidden = !s.conditional
			}
		}
		if c.commandsReplace && command && slices.ContainsFunc(c.found, func(s *webSetting) bool {
			return s.known && s.site == level && strings.HasPrefix(s.kind, commandKind)
		}) {
			break
		}
	}
	return used
}

// around is the block with the settings for all sites of a site's kind: the section of an
// nginx server, and nil for Apache's virtual hosts, which may stand inside others
// that change nothing.
func around(site *serviceconf.Block) *serviceconf.Block {
	if site.Name == "server" {
		return site.Parent
	}
	return nil
}

// unused says why a setting is used nowhere, "" if that is not sure.
func (c *webConfig) unused(s *webSetting) string {
	if !s.known {
		return ""
	}
	if i := slices.IndexFunc(c.servers, func(server serviceconf.WebServer) bool { return server.Block == s.site }); i >= 0 && s.site != nil {
		switch {
		case c.servers[i].Unsure:
			return ""
		case len(c.servers[i].Addresses) == 0:
			return servicereport.UnusedNoTLS
		case !slices.ContainsFunc(c.servers[i].Addresses, func(a serviceconf.WebAddress) bool { return c.decides(c.servers[i], a, s.kind) }):
			return servicereport.UnusedOtherSite
		}
		return servicereport.UnusedReplaced
	}
	// One for all sites: every site has to be understood, and some take TLS.
	tls := false
	for _, server := range c.servers {
		if server.Block != nil && around(server.Block) != s.site {
			continue // of another section
		}
		if server.Unsure {
			return ""
		}
		tls = tls || len(server.Addresses) > 0
	}
	if !tls {
		return ""
	}
	return servicereport.UnusedReplaced
}

// hasTLS says whether a site that takes TLS was found.
func (c *webConfig) hasTLS() bool {
	return slices.ContainsFunc(c.servers, func(server serviceconf.WebServer) bool { return len(server.Addresses) > 0 })
}

// portsOf gives the ports of the addresses, in order, and whether only this machine can
// reach them.
func portsOf(addresses []serviceconf.WebAddress) (ports []int, local bool) {
	local = true
	for _, address := range addresses {
		ports = append(ports, address.Port)
		local = local && address.LocalOnly
	}
	slices.Sort(ports)
	return slices.Compact(ports), local
}

// settingsOf gives the settings of several configurations as the report has them.
func settingsOf(configs []*webConfig) []servicereport.Setting {
	found := []servicereport.Setting{}
	for _, c := range configs {
		for _, s := range c.found {
			found = append(found, s.Setting)
		}
	}
	return joinCopies(found)
}
