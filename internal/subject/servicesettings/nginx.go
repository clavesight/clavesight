package servicesettings

// nginx. Its defaults are the TLS library's, but for one: before 1.23.4,
// with no ssl_protocols line, it does not offer TLS 1.3. The Red Hat family's
// packages change that (tried: 1.20.1 on a RHEL 9 rebuild offers it; Debian
// 12's and Ubuntu 22.04's builds do not, though their own nginx.conf sets the
// line).

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

var nginx = service{
	names: []string{serviceconf.Nginx.Name},
	read:  readNginx,
	restriction: func(s hostreport.ServiceSetting, _ []hostreport.ServiceSetting) (why, fix string) {
		switch s.Name {
		case "ssl_conf_command":
			return commandRestriction(s.Value)
		case "ssl_ecdh_curve":
			return groupList(s.Value)
		case "ssl_protocols":
			if strings.Contains(s.Value, "$") || slices.ContainsFunc(strings.Fields(s.Value), func(v string) bool { return strings.EqualFold(v, "TLSv1.3") }) {
				return "", ""
			}
			if s.Default {
				return "leaves TLS 1.3 out, which post-quantum key exchange needs, as nginx does before 1.23.4",
					"add the line ssl_protocols TLSv1.2 TLSv1.3;"
			}
			return noTLS13, "allow TLSv1.3, or remove the line"
		}
		return "", ""
	},
	versions: func(s hostreport.ServiceSetting) []string {
		if s.Name == "ssl_protocols" {
			return strings.Fields(s.Value)
		}
		return nil
	},
}

// nginxOldVersions are the versions a configuration with no ssl_protocols
// line offers before 1.23.4.
const nginxOldVersions = "TLSv1 TLSv1.1 TLSv1.2"

// nginxVersionText is the version as the program holds it.
var nginxVersionText = regexp.MustCompile(`nginx/([0-9]+\.[0-9]+\.[0-9]+)`)

// maxProgram is the largest program searched for a version.
const maxProgram = 32 << 20

// readNginx gives nginx's TLS settings, and its default where that rules
// TLS 1.3 out.
func readNginx(root string) []hostreport.ServiceSetting {
	server := webServer{layout: serviceconf.Nginx, settings: []string{"ssl_protocols", "ssl_ecdh_curve", "ssl_ciphers"},
		command: "ssl_conf_command"}
	found := server.read(root)
	written := slices.ContainsFunc(found, func(s hostreport.ServiceSetting) bool { return s.Name == "ssl_protocols" })
	version := nginxVersion(root)
	if written || !olderThan(version, 1, 23, 4) || redHatFamily(root) || !installed(root, server.layout.Programs) {
		return found
	}
	for _, config := range server.layout.Open(root) {
		tls := false
		config.Read(func(_ string, lines []serviceconf.Line) {
			tls = tls || slices.ContainsFunc(lines, func(l serviceconf.Line) bool { return l.Word == "ssl_certificate" })
		})
		if tls {
			found = append(found, hostreport.ServiceSetting{Service: server.layout.Name, Programs: server.layout.Programs,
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

// olderThan says whether a version is known and comes before the one given.
func olderThan(version string, want ...int) bool {
	parts := strings.Split(version, ".")
	if len(parts) != len(want) {
		return false
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			return false
		}
		if n != want[i] {
			return n < want[i]
		}
	}
	return false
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
