package servicesettings

// Apache.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// readApache lists the settings of Apache, for all sites and in virtual hosts.
func readApache(root string, layout serviceconf.Layout) []servicereport.Setting {
	return settingsOf(webServer{layout: layout, settings: []string{"sslprotocol", "sslciphersuite"},
		command: "sslopensslconfcmd", servers: serviceconf.ApacheServers, place: apachePlace,
		first: []string{groupsKind, maxProtocolKind}}.read(root))
}

// apachePlace is webServer.place for Apache. Its blocks with a condition may stand
// anywhere. <IfModule> for the TLS module itself is none, as without it no
// setting would count.
func apachePlace(block *serviceconf.Block) (site *serviceconf.Block, conditional, known bool) {
	for ; block != nil; block = block.Parent {
		switch {
		case block.Name == "virtualhost":
			site = block
		case block.Name == "ifmodule" && len(block.Args) == 1 && slices.Contains([]string{"mod_ssl.c", "ssl_module"}, block.Args[0]):
		case strings.HasPrefix(block.Name, "if"), block.Name == "macro":
			conditional = true
		default:
			return nil, false, false // <Directory> and the like
		}
	}
	return site, conditional, true
}
