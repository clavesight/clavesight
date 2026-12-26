package servicesettings

// nginx. Before 1.23.4 what it does with no ssl_protocols line depends on the version
// and on who built it (see package subject/servicesettings), so both are looked at.
// The connections to the servers behind it are in nginxservers.go.

import (
	"regexp"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/util/vercmp"
)

// nginxOldVersions are the versions a configuration with no ssl_protocols
// line offers before 1.23.4.
const nginxOldVersions = "TLSv1 TLSv1.1 TLSv1.2"

// nginxVersionText is the version as the program holds it.
var nginxVersionText = regexp.MustCompile(`nginx/([0-9]+\.[0-9]+\.[0-9]+)`)

// maxProgram is the largest program searched for a version.
const maxProgram = 32 << 20

// readNginx gives nginx's TLS settings, and its default where that rules
// TLS 1.3 out.
func readNginx(root string, layout serviceconf.Layout) []servicereport.Setting {
	version := nginxVersion(root, layout)
	server := webServer{layout: layout, settings: []string{"ssl_protocols", "ssl_ecdh_curve", "ssl_ciphers"},
		command: "ssl_conf_command", servers: serviceconf.NginxServers, place: nginxPlace,
		first: []string{"ssl_ecdh_curve", groupsKind, maxProtocolKind}, commandsReplace: true, groups: "ssl_ecdh_curve"}
	if version != "" && vercmp.Before(version, 1, 29, 2) {
		server.first = append(server.first, "ssl_protocols")
	}
	configs := server.read(root)
	found := settingsOf(configs)
	for _, config := range configs {
		found = append(found, joinCopies(nginxServers(config.main, config.lines, version, version != "" && vercmp.Before(version, 1, 23, 4)))...)
	}
	if !vercmp.Before(version, 1, 23, 4) || redHatFamily(root) {
		return found
	}
	for _, config := range configs {
		if ports, local, without := config.withoutProtocols(root); without {
			found = append(found, servicereport.Setting{Service: server.layout.Name, Programs: server.layout.Programs, File: config.main,
				Name: "ssl_protocols", Value: nginxOldVersions, Version: version, Default: true, Ports: ports, LocalOnly: local})
		}
	}
	return found
}

// nginxPlace is webServer.place for nginx, whose http, stream and mail sections each have
// settings and servers of their own.
func nginxPlace(block *serviceconf.Block) (site *serviceconf.Block, conditional, known bool) {
	section := block
	if block != nil && block.Name == "server" {
		section = block.Parent
	}
	known = section != nil && section.Parent == nil && slices.Contains([]string{"http", "stream", "mail"}, section.Name)
	return block, false, known
}

// withoutProtocols says whether there is TLS with no ssl_protocols line for it, and on
// which ports.
func (c *webConfig) withoutProtocols(root string) (ports []int, local, without bool) {
	const kind = "ssl_protocols"
	if c.hasTLS() {
		at := []serviceconf.WebAddress{}
		for _, server := range c.servers {
			for _, address := range server.Addresses {
				if c.decides(server, address, kind) && len(c.inUse(server.Block, kind)) == 0 {
					at = append(at, address)
				}
			}
		}
		ports, local = portsOf(at)
		return ports, local, len(at) > 0
	}
	// No site was understood: a certificate tells that there is TLS.
	written := slices.ContainsFunc(c.found, func(s *webSetting) bool { return s.kind == kind })
	tls := false
	for _, config := range c.layout.Open(root) {
		if config.Main == c.main {
			tls = slices.ContainsFunc(config.InOrder(), func(l serviceconf.PlacedLine) bool { return l.Word == "ssl_certificate" })
		}
	}
	return nil, false, tls && !written
}

// nginxVersion is the version of the program, "" if it cannot be read.
func nginxVersion(root string, layout serviceconf.Layout) string {
	for _, program := range programFilesOf(root, layout) {
		data, err := rootfs.ReadFile(root, program, maxProgram)
		if found := nginxVersionText.FindSubmatch(data); err == nil && found != nil {
			return string(found[1])
		}
	}
	return ""
}

// redHatFamily says whether the system is Red Hat or built from it.
func redHatFamily(root string) bool {
	data, err := rootfs.ReadFile(root, "/etc/os-release", maxVersionFile)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		name, value, _ := strings.Cut(line, "=")
		if name != "ID" && name != "ID_LIKE" {
			continue
		}
		words := strings.Fields(strings.Trim(value, `"'`))
		if slices.Contains(words, "rhel") || slices.Contains(words, "fedora") {
			return true
		}
	}
	return false
}
