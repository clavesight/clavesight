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
// name. named are the files that running services were told of, which are read as well.
func WebHosts(root string, named Named) []WebPort {
	found := map[int]*WebPort{}
	layouts, sitesOfEnvoy := []Layout{}, envoySites(root, Envoy)
	for _, layout := range []Layout{Nginx, Apache, Caddy, HAProxy} {
		layouts = append(append(layouts, layout), named.Layouts(root, layout)...)
	}
	for _, layout := range named.Layouts(root, Envoy) {
		sitesOfEnvoy = append(sitesOfEnvoy, envoySites(root, layout)...)
	}
	for _, layout := range layouts {
		for _, config := range layout.Open(root) {
			var configured []site
			switch layout.Name {
			case Caddy.Name:
				configured = caddySites(config)
			case HAProxy.Name:
				configured = haproxySites(root, config)
			case Nginx.Name:
				configured = webSites(nginxWeb(NginxServers(config.InOrder())))
			default:
				configured = webSites(ApacheServers(config.InOrder()))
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
	sitesOfCaddy := []site{}
	for _, layout := range named.Layouts(root, Caddy) {
		if file := layout.caddyJSON(root); file != nil {
			sitesOfCaddy = append(sitesOfCaddy, file.sites()...)
		}
	}
	for _, sites := range [][]site{sitesOfCaddy, traefikSites(root, named), sitesOfEnvoy, chatSites(root)} {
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

// webSites gives the servers that take TLS, as sites.
func webSites(servers []WebServer) []site {
	result := []site{}
	for _, s := range servers {
		ports := []int{}
		for _, address := range s.Addresses {
			ports = append(ports, address.Port)
		}
		// What Apache serves outside its virtual hosts has no block, and no name here.
		if len(ports) > 0 && s.Block != nil {
			slices.Sort(ports)
			result = append(result, site{ports: slices.Compact(ports), names: s.Names})
		}
	}
	return result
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
