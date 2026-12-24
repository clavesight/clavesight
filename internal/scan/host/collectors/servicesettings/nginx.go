package servicesettings

// nginx. Before 1.23.4 what it does with no ssl_protocols line depends on the version
// and on who built it (see package subject/servicesettings), so both are looked at.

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
func readNginx(root string) []servicereport.Setting {
	server := webServer{layout: serviceconf.Nginx, settings: []string{"ssl_protocols", "ssl_ecdh_curve", "ssl_ciphers"},
		command: "ssl_conf_command"}
	found := server.read(root)
	written := slices.ContainsFunc(found, func(s servicereport.Setting) bool { return s.Name == "ssl_protocols" })
	version := nginxVersion(root)
	if written || !vercmp.Before(version, 1, 23, 4) || redHatFamily(root) || !installed(root, server.layout.Programs) {
		return found
	}
	for _, config := range server.layout.Open(root) {
		tls := false
		config.Read(func(_ string, lines []serviceconf.Line) {
			tls = tls || slices.ContainsFunc(lines, func(l serviceconf.Line) bool { return l.Word == "ssl_certificate" })
		})
		if tls {
			found = append(found, servicereport.Setting{Service: server.layout.Name, Programs: server.layout.Programs,
				File: config.Main, Name: "ssl_protocols", Value: nginxOldVersions, Version: version, Default: true})
		}
	}
	return found
}

// nginxVersion is the installed version, "" if it cannot be read.
func nginxVersion(root string) string {
	for _, program := range programFiles(root, serviceconf.Nginx.Programs) {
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
