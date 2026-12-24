package serviceconf

// The host names a web server answers to on each of its TLS ports, read from
// nginx's "server" blocks, Apache's <VirtualHost> blocks, Caddy's sites,
// HAProxy's frontends, and the names in Traefik's and Envoy's files
// (proxytext.go); and the domains of chat servers (chathosts.go).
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

// WebHosts reads the configurations of web and chat servers under root and gives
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
			case Nginx.Name:
				configured = nginxSites(config)
			default:
				configured = apacheSites(config)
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
	for _, sites := range [][]site{traefikSites(root), envoySites(root), chatSites(root)} {
		for _, site := range sites {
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
	case strings.ContainsAny(name, "/: \t\"'"):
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

// nginxListener is one listen line of a server.
type nginxListener struct {
	address string // with its port: two servers on one address share it
	port    int
	tls     bool
}

// nginxSites gives the servers of nginx's http section that take TLS. A server
// also takes it on an address where another server's listen line says "ssl"
// (tried with nginx 1.30), or, before 1.25.1, with "ssl on;".
func nginxSites(config *Config) []site {
	type server struct {
		listeners []nginxListener
		names     []string
		ssl       bool // "ssl on;"
	}
	servers, order := map[*Block]*server{}, []*server{}
	tls := map[string]bool{} // the addresses that some server has TLS on
	httpSSL := false         // "ssl on;" for every server
	config.Read(func(_ string, lines []Line) {
		for _, line := range lines {
			on := line.Word == "ssl" && len(line.Values) > 0 && line.Values[0] == "on"
			if line.Block != nil && line.Block.Name == "http" {
				httpSSL = httpSSL || on
			}
			if !isNginxSite(line.Block) {
				continue
			}
			s := servers[line.Block]
			if s == nil {
				s = &server{}
				servers[line.Block] = s
				order = append(order, s)
			}
			switch line.Word {
			case "ssl":
				s.ssl = on
			case "server_name":
				s.names = append(s.names, line.Values...)
			case "listen":
				if l, ok := nginxListen(line.Values); ok {
					s.listeners = append(s.listeners, l)
					tls[l.address] = tls[l.address] || l.tls
				}
			}
		}
	})
	result := []site{}
	for _, s := range order {
		ports := []int{}
		for _, l := range s.listeners {
			if tls[l.address] || s.ssl || httpSSL {
				ports = append(ports, l.port)
			}
		}
		if len(ports) > 0 {
			slices.Sort(ports)
			result = append(result, site{ports: slices.Compact(ports), names: s.names})
		}
	}
	return result
}

// isNginxSite says whether a block is a web site: a server in the http
// section, not the stream or mail ones.
func isNginxSite(block *Block) bool {
	return block != nil && block.Name == "server" && block.Parent != nil && block.Parent.Name == "http"
}

// nginxListen reads a listen line's values ("443 ssl http2", "[::]:8443 ssl",
// "192.0.2.1:443 ssl"). It is TLS if ssl or quic is among the flags. ok is
// false for a socket file, and for what is not a port.
func nginxListen(values []string) (l nginxListener, ok bool) {
	if len(values) == 0 || strings.HasPrefix(values[0], "unix:") {
		return nginxListener{}, false
	}
	address := values[0]
	if _, err := strconv.Atoi(address); err == nil { // just a port
		address = "*:" + address
	} else if !strings.Contains(address, ":") || strings.HasSuffix(address, "]") {
		address += ":80" // an address alone
	}
	port, err := strconv.Atoi(address[strings.LastIndex(address, ":")+1:])
	if err != nil || port < 1 || port > 65535 {
		return nginxListener{}, false
	}
	tls := slices.ContainsFunc(values[1:], func(flag string) bool { return flag == "ssl" || flag == "quic" })
	return nginxListener{address: address, port: port, tls: tls}, true
}

// apacheSites gives Apache's virtual hosts that take TLS: "SSLEngine on" in
// the host or for the whole server, or, if nothing is said, a port whose Listen
// line ends in "https", as 443 does by itself (tried with Apache 2.4.72).
func apacheSites(config *Config) []site {
	type host struct {
		ports  []int
		names  []string
		engine string
	}
	hosts, order := map[*Block]*host{}, []*host{}
	https := map[int]bool{443: true}
	engine := "" // the whole server's
	config.Read(func(_ string, lines []Line) {
		for _, line := range lines {
			value := ""
			if len(line.Values) > 0 {
				value = line.Values[0]
			}
			// The host may hold others, such as <IfModule>.
			block := line.Block.Enclosing("virtualhost")
			if block == nil {
				switch line.Word {
				case "sslengine":
					engine = value
				case "listen":
					for _, port := range apachePorts([]string{":" + value}) {
						if len(line.Values) > 1 {
							https[port] = strings.EqualFold(line.Values[1], "https")
						}
					}
				}
				continue
			}
			h := hosts[block]
			if h == nil {
				h = &host{ports: apachePorts(block.Args)}
				hosts[block] = h
				order = append(order, h)
			}
			switch line.Word {
			case "servername", "serveralias":
				for _, name := range line.Values {
					if _, after, found := strings.Cut(name, "://"); found {
						name = after // "https://www.example.com:443"
					}
					h.names = append(h.names, withoutPort(name))
				}
			case "sslengine":
				h.engine = value
			}
		}
	})
	result := []site{}
	for _, h := range order {
		if h.engine == "" {
			h.engine = engine
		}
		ports := []int{}
		for _, port := range h.ports {
			if strings.EqualFold(h.engine, "on") || h.engine == "" && https[port] {
				ports = append(ports, port)
			}
		}
		if len(ports) > 0 {
			slices.Sort(ports)
			result = append(result, site{ports: ports, names: h.names})
		}
	}
	return result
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
