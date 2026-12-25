package servicesettings

// The connections nginx makes to the servers behind it, with TLS where the address says so:
//
//	http {
//	    proxy_ssl_protocols TLSv1.2 TLSv1.3;            (everything in this section)
//	    upstream shop { server 192.0.2.1:443; }
//	    server {
//	        location / {
//	            proxy_ssl_conf_command Groups X25519;   (this location)
//	            proxy_pass https://shop;
//	        }
//	    }
//	}
//
// The settings of the nearest block count, and those of a block around it only where it has
// none of the kind. Any "conf_command" there replaces all those further out. gRPC and uwsgi
// have the same settings under their own names. In the stream section "proxy_ssl on"
// switches TLS on, and "proxy_pass" has an address alone.
//
// Tried 2026-12-25 with nginx 1.31.11, by asking the server behind it. What nginx does with
// no line for the versions was tried with 1.22, 1.23.3 and 1.23.4, and with AlmaLinux 9's
// 1.20.1: before 1.23.4 it does not offer TLS 1.3, and Red Hat's change to that is for
// its visitors only.
//
// Only settings that some connection with TLS uses are kept. One to an address that is
// known when nginx runs ("proxy_pass $target") is taken to be such a one, to another machine.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// nginxOnward is one of nginx's modules that connect to other servers.
type nginxOnward struct {
	prefix string // of its settings
	scheme string // that starts an address with TLS
}

var nginxOnwards = []nginxOnward{{"proxy", "https://"}, {"grpc", "grpcs://"}, {"uwsgi", "suwsgi://"}}

// nginxServers gives the settings for the servers behind nginx, and the versions it offers
// them where no line says so and it is too old to offer TLS 1.3. version is "" if unknown.
func nginxServers(main string, lines []serviceconf.PlacedLine, version string, old bool) []servicereport.Setting {
	upstreams := nginxUpstreams(lines)
	found := []servicereport.Setting{}
	for _, onward := range nginxOnwards {
		reader := webServer{layout: serviceconf.Nginx, place: nginxPlace, command: onward.prefix + "_ssl_conf_command",
			settings: []string{onward.prefix + "_ssl_protocols", onward.prefix + "_ssl_ciphers"}}
		blocks, all := map[*serviceconf.Block][]*webSetting{}, []*webSetting{}
		switches := map[*serviceconf.Block]string{} // "proxy_ssl on"
		for _, line := range lines {
			if s, kept := reader.setting(line); kept {
				blocks[line.Block], all = append(blocks[line.Block], s), append(all, s)
			}
			if line.Word == onward.prefix+"_ssl" && len(line.Values) > 0 {
				switches[line.Block] = strings.ToLower(line.Values[0])
			}
		}
		used, away := map[*webSetting]bool{}, map[*webSetting]bool{}
		without, withoutAway := false, false // a connection with no line for the versions
		for _, line := range lines {
			if line.Word != onward.prefix+"_pass" || len(line.Values) == 0 || line.Block == nil {
				continue
			}
			address, tls := onward.address(line, switches)
			if !tls {
				continue
			}
			local, versions := upstreams.local(line.Block, address), false
			for _, s := range nginxNearest(blocks, line.Block) {
				used[s], away[s] = true, away[s] || !local
				versions = versions || s.kind == onward.prefix+"_ssl_protocols"
			}
			if !versions {
				without, withoutAway = true, withoutAway || !local
			}
		}
		for _, s := range all {
			if used[s] {
				s.LocalOnly = !away[s]
				found = append(found, s.Setting)
			}
		}
		if without && old {
			found = append(found, servicereport.Setting{Service: serviceconf.Nginx.Name, Programs: serviceconf.Nginx.Programs, File: main,
				Name: onward.prefix + "_ssl_protocols", Value: nginxOldVersions, Version: version, Default: true, LocalOnly: !withoutAway})
		}
	}
	return found
}

// address gives where a "pass" line connects to, without what comes before the name of the
// server, and whether it does so with TLS.
func (o nginxOnward) address(line serviceconf.PlacedLine, switches map[*serviceconf.Block]string) (address string, tls bool) {
	address = strings.Trim(line.Values[0], `"'`)
	if top := nginxSection(line.Block); top == nil || top.Name != "http" {
		for block := line.Block; block != nil; block = block.Parent {
			if value, set := switches[block]; set {
				return address, value == "on"
			}
		}
		return address, false
	}
	if len(address) >= len(o.scheme) && strings.EqualFold(address[:len(o.scheme)], o.scheme) {
		return address[len(o.scheme):], true
	}
	return address, strings.HasPrefix(address, "$")
}

// nginxSection is the outermost block around a block: "http", "stream".
func nginxSection(block *serviceconf.Block) *serviceconf.Block {
	for block != nil && block.Parent != nil {
		block = block.Parent
	}
	return block
}

// nginxNearest gives the settings that a connection made in a block uses: for each kind the
// last one in the nearest block that has any, and all the commands from one block.
func nginxNearest(blocks map[*serviceconf.Block][]*webSetting, block *serviceconf.Block) []*webSetting {
	used := map[string]*webSetting{}
	order, commands := []*webSetting{}, false
	for ; block != nil; block = block.Parent {
		here := false
		for _, s := range slices.Backward(blocks[block]) {
			isCommand := strings.HasPrefix(s.kind, commandKind)
			if used[s.kind] != nil || isCommand && commands {
				continue
			}
			used[s.kind], here = s, here || isCommand
			order = append(order, s)
		}
		commands = commands || here
	}
	return order
}

// nginxUpstreamSet has the servers of each group ("upstream shop { server ...; }"), by the
// section it is in and its name in lower case.
type nginxUpstreamSet map[*serviceconf.Block]map[string][]string

// nginxUpstreams finds them.
func nginxUpstreams(lines []serviceconf.PlacedLine) nginxUpstreamSet {
	found := nginxUpstreamSet{}
	for _, line := range lines {
		block := line.Block
		if line.Word != "server" || len(line.Values) == 0 || block == nil || block.Name != "upstream" || len(block.Args) == 0 {
			continue
		}
		section, name := nginxSection(block), strings.ToLower(block.Args[0])
		if found[section] == nil {
			found[section] = map[string][]string{}
		}
		found[section][name] = append(found[section][name], line.Values[0])
	}
	return found
}

// local says whether an address in a "pass" line of a block is on this machine: that of a
// server, or the name of a group with all its servers here.
func (u nginxUpstreamSet) local(block *serviceconf.Block, address string) bool {
	if rest, socket := strings.CutPrefix(address, "unix:"); socket {
		return strings.HasPrefix(rest, "/")
	}
	address, _, _ = strings.Cut(address, "/")
	servers, group := u[nginxSection(block)][strings.ToLower(address)]
	if !group {
		return localServer(address)
	}
	return !slices.ContainsFunc(servers, func(server string) bool {
		return !strings.HasPrefix(server, "unix:") && !localServer(server)
	})
}
