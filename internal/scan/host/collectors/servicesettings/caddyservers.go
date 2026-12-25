package servicesettings

// The connections Caddy makes to the servers behind it:
//
//	example.com {
//	    reverse_proxy https://192.0.2.1 {
//	        transport http {
//	            tls_curves x25519mlkem768 x25519
//	        }
//	    }
//	}
//
// Tried 2026-12-25 with 2.11.9, by asking the server behind it: Caddy offers ML-KEM with
// nothing set, "tls_curves" is all it offers where it is set, and the last one counts. The
// setting switches TLS on by itself, even where the server's address has no "https://".
// It is Caddy's only setting of this kind: there is none for versions or cipher suites.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// caddyProxies are the directives with servers behind them that take a "transport" block.
var caddyProxies = []string{"reverse_proxy", "forward_auth"}

// caddyServers gives the settings for the servers behind Caddy. One for servers on this
// machine only is marked so.
func caddyServers(lines []serviceconf.PlacedLine, inside *caddyLines, users caddyUses) []servicereport.Setting {
	found := []servicereport.Setting{}
	done := map[*serviceconf.Block]bool{}
	for _, line := range lines {
		block := line.Block
		if block == nil || block.Name != "transport" || done[block] {
			continue
		}
		done[block] = true
		for _, s := range inside.settings(block, "tls_curves") {
			s.Service, s.Programs = serviceconf.Caddy.Name, serviceconf.Caddy.Programs
			s.LocalOnly = inside.localServers(block.Parent)
			s.Unused = users.notImported(serviceconf.CaddyTop(block))
			found = append(found, s)
		}
	}
	return found
}

// localServers says whether every server of a "reverse_proxy" block is on this machine.
// Servers that are found when Caddy runs, or may be named in a piece, are taken not to be.
func (c *caddyLines) localServers(proxy *serviceconf.Block) bool {
	if proxy == nil || !slices.Contains(caddyProxies, proxy.Name) {
		return false // a piece with the "transport" block alone
	}
	servers := proxy.Args
	if len(servers) > 0 && strings.IndexAny(servers[0], "/*@") == 0 {
		servers = servers[1:] // which requests it is for
	}
	servers = slices.Clone(servers)
	for _, line := range c.of[proxy] {
		switch line.Word {
		case "to":
			servers = append(servers, line.Values...)
		case "dynamic", "import":
			return false
		}
	}
	return len(servers) > 0 && !slices.ContainsFunc(servers, func(server string) bool { return !caddyLocalServer(server) })
}

// caddyLocalServer says whether the address of a server behind Caddy is on this machine:
// "localhost:8443", "https://127.0.0.1", ":8443", "unix//run/app.sock".
func caddyLocalServer(address string) bool {
	if _, after, has := strings.Cut(address, "://"); has {
		address = after
	}
	return strings.HasPrefix(address, "unix/") || strings.HasPrefix(address, "unix+") ||
		strings.HasPrefix(address, ":") || localServer(address)
}

// notImported is why a setting that any site can use has no effect: it is in a piece that
// none imports. It is "" if one does, or if that is not sure.
func (u caddyUses) notImported(block *serviceconf.Block) string {
	all, circular := u.from(block)
	if u.unsure || circular || slices.ContainsFunc(all, func(one *serviceconf.Block) bool {
		return one == nil || !strings.HasPrefix(one.Name, "(")
	}) {
		return ""
	}
	return servicereport.UnusedNotImported
}
