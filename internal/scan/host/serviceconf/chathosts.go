package serviceconf

// The domains a chat (XMPP) server serves, from the settings of Prosody and
// ejabberd. A client names the domain before TLS starts, and the server ends the
// connection if the domain is not one of its own, so nothing can be learnt from the
// port without one. Each domain can have its own certificate and TLS settings.
//
// Tried 2026-12-24 with Prosody 13.0 (AlmaLinux 10) and ejabberd 26.12 (its image).

import (
	"slices"
	"strings"
)

// The ports of XMPP. Only these are given names: a chat server on another port is
// not connected to, as neither the port nor the program ("lua", "beam.smp") says
// what it speaks.
var (
	xmppClientPorts = []int{5222, 5223} // 5223 is TLS from the first byte
	xmppServerPorts = []int{5269}
)

// ejabberdFiles are the settings of the distributions' packages, of ejabberd's own
// installer and image, and of FreeBSD's package.
var ejabberdFiles = []string{"/etc/ejabberd/ejabberd.yml", "/opt/ejabberd/conf/ejabberd.yml", "/usr/local/etc/ejabberd/ejabberd.yml"}

// chatSites gives the domains for each XMPP port.
func chatSites(root string) []site {
	sites := []site{}
	for _, config := range Prosody.Open(root) {
		domains, components := prosodyDomains(config)
		sites = append(sites,
			site{ports: xmppClientPorts, names: domains},
			site{ports: xmppServerPorts, names: slices.Concat(domains, components)})
	}
	for _, file := range ejabberdFiles {
		if text, ok := proxyFile(root, file); ok {
			sites = append(sites, site{ports: slices.Concat(xmppClientPorts, xmppServerPorts), names: ejabberdDomains(text)})
		}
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

// ejabberdDomains gives the "hosts" of an ejabberd.yml. One may be the name of a
// macro, defined in the same file:
//
//	define_macro:
//	  HOST: example.com
//	hosts:
//	  - HOST
//
// A macro can also be written "@HOST@", inside a longer name too.
func ejabberdDomains(text string) []string {
	names := []string{}
	macros := map[string]string{}
	for _, s := range yamlSettings(text) {
		switch {
		case s.unread:
		case len(s.keys) == 1 && s.keys[0] == "hosts":
			names = append(names, s.values...)
		case len(s.keys) == 2 && s.keys[0] == "define_macro" && len(s.values) == 1:
			macros[s.keys[1]] = s.values[0]
		}
	}
	for i, name := range names {
		if value, is := macros[name]; is {
			names[i] = value
			continue
		}
		for macro, value := range macros {
			names[i] = strings.ReplaceAll(names[i], "@"+macro+"@", value)
		}
	}
	// What is left is a macro set elsewhere, such as in the environment.
	return slices.DeleteFunc(names, func(name string) bool { return strings.Contains(name, "@") })
}
