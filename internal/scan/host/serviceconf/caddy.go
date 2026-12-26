package serviceconf

// Caddy's sites, for WebHosts. A Caddyfile starts each site with its
// addresses, then a block:
//
//	example.com, www.example.com {
//	    ...
//	}
//	https://shop.example.com:8443,
//	blog.example.com {
//	    ...
//	}
//
// Caddy gets its certificates by itself, so no certificate file names the
// sites: this is the only place their names are written down. A site is TLS
// unless its address starts with "http://" or its port is the one for plain HTTP
// (80, or the global option http_port). Its port is the one after the
// name, or 443 (or the global option https_port).
//
// Not read: a Caddyfile of one site written without its braces, a whole site
// on one line. Settings kept as JSON are in caddyjson.go.

import (
	"net"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// The ports Caddy serves TLS and plain HTTP on unless told otherwise.
const (
	defaultHTTPSPort = 443
	defaultHTTPPort  = 80
)

// Caddy is where the Caddyfile is.
var Caddy = Layout{
	Name: servicereport.Caddy, Programs: []string{"caddy"},
	Files:  []File{{Glob: "/etc/caddy/Caddyfile"}, {Glob: "/usr/local/etc/caddy/Caddyfile"}},
	Blocks: BlocksBraces, Commas: true, Backslash: true, // its imports are in caddyimport.go
}

// CaddySite is one site block of a Caddyfile.
type CaddySite struct {
	Block *Block
	// Addresses are those it takes TLS on; none if it takes no TLS. Each has the name of
	// a site in Host, "" for any.
	Addresses []WebAddress
	// Unsure says that it has an address that is known only when Caddy runs.
	Unsure bool
}

// CaddyTop is the outermost block around a line: a site, a piece to import or the
// global options. It is nil outside any.
func CaddyTop(block *Block) *Block {
	for block != nil && block.Parent != nil {
		block = block.Parent
	}
	return block
}

// CaddySnippet says whether an outermost block is a reusable piece: "(snippet)" or
// "&(route)".
func CaddySnippet(block *Block) bool {
	return strings.HasPrefix(block.Name, "(") || strings.HasPrefix(block.Name, "&(")
}

// CaddySites gives the sites of a Caddyfile.
func CaddySites(lines []CaddyLine) []CaddySite {
	httpsPort, httpPort := defaultHTTPSPort, defaultHTTPPort
	seen, order := map[*Block]bool{}, []*Block{}
	for _, line := range lines {
		top := CaddyTop(line.Block)
		if top == nil {
			continue
		}
		if top.Name == "" && line.Block == top && len(line.Values) > 0 {
			// The global options block, which has no address.
			if port, err := strconv.Atoi(line.Values[0]); err == nil && port > 0 && port < 65536 {
				switch line.Word {
				case "https_port":
					httpsPort = port
				case "http_port":
					httpPort = port
				}
			}
		}
		if !seen[top] {
			seen[top] = true
			order = append(order, top)
		}
	}
	sites := []CaddySite{}
	for _, block := range order {
		if block.Name == "" || CaddySnippet(block) || block.Name == "tls" { // the last is part of a site without its braces
			continue
		}
		site := CaddySite{Block: block}
		for _, address := range append([]string{block.Name}, block.Args...) {
			address = strings.Trim(address, ",")
			if name, port, ok := caddyAddress(address, httpsPort, httpPort); ok {
				site.Addresses = append(site.Addresses, WebAddress{Host: name, Port: port})
			} else if strings.ContainsAny(address, "{}") {
				site.Unsure = true
			}
		}
		sites = append(sites, site)
	}
	return sites
}

// caddySites gives the TLS sites of a Caddyfile, one for each address.
func caddySites(config *Config) []site {
	result := []site{}
	for _, one := range CaddySites(ReadCaddy(config).Lines) {
		for _, address := range one.Addresses {
			entry := site{ports: []int{address.Port}}
			if address.Host != "" {
				entry.names = []string{address.Host}
			}
			result = append(result, entry)
		}
	}
	return result
}

// caddyAddress reads one site address: the host name (empty if it has none,
// as ":8443" or "https://") and the TLS port. ok is false for a plain HTTP
// site, and for an address that uses a placeholder, which is only known when
// Caddy runs.
func caddyAddress(address string, httpsPort, httpPort int) (name string, port int, ok bool) {
	if address == "" || strings.ContainsAny(address, "{}") || strings.HasPrefix(address, "http://") {
		return "", 0, false
	}
	address, secure := strings.CutPrefix(address, "https://")
	address, _, _ = strings.Cut(address, "/") // a path is for requests, not for TLS
	port = httpsPort
	if host, text, err := net.SplitHostPort(address); err == nil {
		number, err := strconv.Atoi(text)
		if err != nil || number <= 0 || number > 65535 {
			return "", 0, false
		}
		if number == httpPort && !secure {
			return "", 0, false
		}
		address, port = host, number
	}
	return address, port, true
}
