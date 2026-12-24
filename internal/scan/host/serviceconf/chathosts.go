package serviceconf

// The domains a chat (XMPP) server serves, from the settings of Prosody and
// ejabberd. A client names the domain before TLS starts, and the server ends the
// connection if the domain is not one of its own, so nothing can be learnt from the
// port without one. Each domain can have its own certificate and TLS settings.
//
// Tried 2026-12-24 with Prosody 13.0 (AlmaLinux 10) and ejabberd 26.12 (its image).

import "slices"

// The ports of XMPP. Only these are given names: a chat server on another port is
// not connected to, as neither the port nor the program ("lua", "beam.smp") says
// what it speaks.
var (
	xmppClientPorts = []int{5222, 5223} // 5223 is TLS from the first byte
	xmppServerPorts = []int{5269}
)

// chatSites gives the domains for each XMPP port.
func chatSites(root string) []site {
	sites := []site{}
	for _, config := range Prosody.Open(root) {
		domains, components := prosodyDomains(config)
		sites = append(sites,
			site{ports: xmppClientPorts, names: domains},
			site{ports: xmppServerPorts, names: slices.Concat(domains, components)})
	}
	for _, config := range EjabberdConfigs(root) {
		sites = append(sites, site{ports: slices.Concat(xmppClientPorts, xmppServerPorts), names: config.domains()})
	}
	return slices.DeleteFunc(sites, func(s site) bool { return len(s.names) == 0 })
}

// prosodyDomains gives the domains of Prosody's VirtualHost lines, and those of its
// Component lines (group chat and the like), which other servers can ask for and
// clients cannot. One with "enabled = false" after it is left out, as Prosody does.
func prosodyDomains(config *Config) (domains, components []string) {
	type host struct {
		name           string
		component, off bool
	}
	hosts := []*host{}
	current := map[string]*host{} // by file: an included one starts outside any host
	for _, line := range config.InOrder() {
		switch {
		case line.Block != nil || len(line.Values) == 0:
		case line.Word == "virtualhost" || line.Word == "component":
			h := &host{name: line.Values[0], component: line.Word == "component"}
			hosts = append(hosts, h)
			current[line.Path] = h
		case line.Word == "enabled" && current[line.Path] != nil:
			current[line.Path].off = line.Values[0] == "false"
		}
	}
	for _, h := range hosts {
		switch {
		case h.off:
		case h.component:
			components = append(components, h.name)
		default:
			domains = append(domains, h.name)
		}
	}
	return domains, components
}
