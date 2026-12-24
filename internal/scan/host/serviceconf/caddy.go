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
// on one line, and JSON configuration.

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
	Files:   []File{{Glob: "/etc/caddy/Caddyfile"}, {Glob: "/usr/local/etc/caddy/Caddyfile"}},
	Include: []string{"import"}, Blocks: BlocksBraces, Commas: true, Backslash: true,
}

// caddySites gives the TLS sites of a Caddyfile, one for each address.
func caddySites(config *Config) []site {
	httpsPort, httpPort := defaultHTTPSPort, defaultHTTPPort
	topOf := func(b *Block) *Block {
		for b.Parent != nil {
			b = b.Parent
		}
		return b
	}
	blocks, order := map[*Block]bool{}, []*Block{}
	config.Read(func(_ string, lines []Line) {
		for _, line := range lines {
			if line.Block == nil {
				continue
			}
			top := topOf(line.Block)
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
			if !blocks[top] {
				blocks[top] = true
				order = append(order, top)
			}
		}
	})
	result := []site{}
	for _, block := range order {
		// "(snippet)" and "&(route)" are reusable pieces, and an empty name the
		// global options.
		if block.Name == "" || strings.HasPrefix(block.Name, "(") || strings.HasPrefix(block.Name, "&(") {
			continue
		}
		for _, address := range append([]string{block.Name}, block.Args...) {
			if name, port, ok := caddyAddress(strings.Trim(address, ","), httpsPort, httpPort); ok {
				entry := site{ports: []int{port}}
				if name != "" {
					entry.names = []string{name}
				}
				result = append(result, entry)
			}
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
