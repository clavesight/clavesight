package serviceconf

// The host names a web server answers to on each of its TLS ports, read from
// nginx's "server" blocks, Apache's <VirtualHost> blocks, Caddy's sites, HAProxy's frontends, and the names in Traefik's and Envoy's
// files (proxytext.go).
//
// A web server with several sites on one port picks the site, and so the
// certificate and often the TLS settings, by the name the client sends
// (SNI). Connecting without a name, or with the machine's own, may reach only
// the default site, or be refused. These names are what a probe can send to
// see each site.
//
// Only names a client could send are given. Anything else is listed in
// Skipped, so that a report can say what was not tried:
//
//   - "_" and the empty name, which only mean "any other name";
//   - patterns (nginx's regular expressions "~..." and wildcards "*.example.com"),
//     which name no one host, and names built from variables ("$host");
//   - IP addresses, which cannot be sent as a name.
//
// nginx's ".example.com" means the domain and everything under it, so the
// domain itself is used.

import (
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// maxWebNames is the most names given for one port; the rest are noted in
// Skipped. A server with hundreds of sites would otherwise mean hundreds of
// connections.
const maxWebNames = 10

// WebPort is what a web server answers to on one port.
type WebPort struct {
	Port int
	// Names are the host names to send, in the order the configuration
	// gives them, once each.
	Names []string
	// Skipped says, for each name or kind of name that was left out, why.
	Skipped []string
}

// WebHosts reads nginx's and Apache's configurations under root and gives
// the names for each TLS port, in port order. A port with sites but no usable
// name has an empty list, so the caller knows the port has sites it could not
// name.
func WebHosts(root string) []WebPort {
	found := map[int]*WebPort{}
	for _, layout := range []Layout{Nginx, Apache, Caddy, HAProxy} {
		for _, config := range layout.Open(root) {
			var configured []site
			switch layout.Name {
			case Caddy.Name:
				configured = caddySites(config)
			case HAProxy.Name:
				configured = haproxySites(root, config)
			default:
				configured = sites(config, layout.Blocks == BlocksBraces)
			}
			for _, site := range configured {
				for _, port := range site.ports {
					entry := found[port]
					if entry == nil {
						entry = &WebPort{Port: port, Names: []string{}, Skipped: []string{}}
						found[port] = entry
					}
					entry.Add(site.names)
				}
			}
		}
	}
	for _, proxy := range [][]site{traefikSites(root), envoySites(root)} {
		for _, site := range proxy {
			for _, port := range site.ports {
				entry := found[port]
				if entry == nil {
					entry = &WebPort{Port: port, Names: []string{}, Skipped: []string{}}
					found[port] = entry
				}
				entry.Add(site.names)
			}
		}
	}
	result := []WebPort{}
	for _, entry := range found {
		result = append(result, *entry)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Port < result[j].Port })
	return result
}

// Add takes names, from one site or from a certificate, for the port.
func (p *WebPort) Add(names []string) {
	for _, name := range names {
		usable, why := usableName(name)
		switch {
		case why != "":
			p.skip(why)
		case usable == "": // "_" and the like: nothing to send, nothing to say
		case slices.Contains(p.Names, usable):
		case len(p.Names) >= maxWebNames:
			p.skip("more than " + strconv.Itoa(maxWebNames) + " names on the port, the rest were not tried")
		default:
			p.Names = append(p.Names, usable)
		}
	}
}

// Merge adds what another reading of the same port found: its names (within
// the limit) and the reasons for the ones it left out.
func (p *WebPort) Merge(other WebPort) {
	p.Add(other.Names)
	for _, why := range other.Skipped {
		p.skip(why)
	}
}

// skip notes a reason once.
func (p *WebPort) skip(why string) {
	if !slices.Contains(p.Skipped, why) {
		p.Skipped = append(p.Skipped, why)
	}
}

// usableName gives the host name to send for a name in a configuration, or
// says why there is none ("" for a name that needs no mention).
func usableName(name string) (usable, skipped string) {
	switch {
	case name == "" || name == "_" || name == `""`:
		return "", ""
	case strings.HasPrefix(name, "~"):
		return "", "a name that is a regular expression"
	case strings.Contains(name, "*"):
		return "", "a wildcard name"
	case strings.Contains(name, "$"):
		return "", "a name made from a variable"
	}
	name = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(name, "."), "."))
	switch {
	case name == "":
		return "", ""
	case net.ParseIP(strings.Trim(name, "[]")) != nil:
		return "", "an IP address, which cannot be sent as a name"
	case strings.ContainsAny(name, "/ \t\"'"):
		return "", "a name that is not a host name"
	}
	return name, ""
}

// site is one server block: the TLS ports it listens on and the names it
// answers to.
type site struct {
	ports []int
	names []string
}

// sites reads a configuration and gives its web sites that listen for TLS.
func sites(config *Config, nginx bool) []site {
	type collected struct {
		ports   []int
		names   []string
		sslOn   bool // Apache's "SSLEngine on"
		binding []int
	}
	byBlock := map[*Block]*collected{}
	order := []*Block{}
	config.Read(func(_ string, lines []Line) {
		for _, line := range lines {
			block := line.Block
			if block == nil || !isSiteBlock(block, nginx) {
				continue
			}
			c := byBlock[block]
			if c == nil {
				c = &collected{}
				byBlock[block] = c
				order = append(order, block)
				if !nginx { // the port is in the block's own line
					c.binding = apachePorts(block.Args)
				}
			}
			switch {
			case nginx && line.Word == "listen":
				if port, tls := nginxListen(line.Values); tls {
					c.ports = append(c.ports, port)
				}
			case nginx && line.Word == "server_name":
				c.names = append(c.names, line.Values...)
			case !nginx && (line.Word == "servername" || line.Word == "serveralias"):
				for _, value := range line.Values {
					c.names = append(c.names, withoutPort(value))
				}
			case !nginx && line.Word == "sslengine" && len(line.Values) > 0 && strings.EqualFold(line.Values[0], "on"):
				c.sslOn = true
			}
		}
	})
	result := []site{}
	for _, block := range order {
		c := byBlock[block]
		ports := c.ports
		if !nginx {
			// An Apache site is TLS if it says so or is on the usual port.
			for _, port := range c.binding {
				if c.sslOn || port == 443 {
					ports = append(ports, port)
				}
			}
		}
		if len(ports) > 0 {
			slices.Sort(ports)
			result = append(result, site{ports: slices.Compact(ports), names: c.names})
		}
	}
	return result
}

// isSiteBlock says whether a block is a web site: nginx's server in the
// http section (not the stream or mail ones), Apache's virtual host.
func isSiteBlock(block *Block, nginx bool) bool {
	if nginx {
		return block.Name == "server" && block.Parent != nil && block.Parent.Name == "http"
	}
	return block.Name == "virtualhost"
}

// nginxListen reads a listen line's values ("443 ssl http2", "[::]:8443 ssl",
// "192.0.2.1:443 ssl", "unix:/run/x"): the port, and whether it is TLS
// (ssl or quic is among the flags).
func nginxListen(values []string) (port int, tls bool) {
	if len(values) == 0 || strings.HasPrefix(values[0], "unix:") {
		return 0, false
	}
	for _, flag := range values[1:] {
		tls = tls || flag == "ssl" || flag == "quic"
	}
	address := values[0]
	if n, err := strconv.Atoi(address); err == nil { // just a port
		return n, tls && n > 0 && n < 65536
	}
	colon := strings.LastIndex(address, ":")
	if colon < 0 || strings.HasSuffix(address, "]") { // an address alone: port 80
		return 80, false
	}
	n, err := strconv.Atoi(address[colon+1:])
	return n, err == nil && tls && n > 0 && n < 65536
}

// apachePorts gives the ports of a <VirtualHost *:443 [::]:443> line.
func apachePorts(args []string) []int {
	ports := []int{}
	for _, arg := range args {
		if colon := strings.LastIndex(arg, ":"); colon >= 0 {
			if n, err := strconv.Atoi(arg[colon+1:]); err == nil && n > 0 && n < 65536 && !slices.Contains(ports, n) {
				ports = append(ports, n)
			}
		}
	}
	return ports
}

// withoutPort takes a ":443" off an Apache ServerName ("example.com:443").
func withoutPort(name string) string {
	if strings.HasPrefix(name, "[") { // an IPv6 address
		return name
	}
	if colon := strings.LastIndex(name, ":"); colon >= 0 {
		if _, err := strconv.Atoi(name[colon+1:]); err == nil {
			return name[:colon]
		}
	}
	return name
}
