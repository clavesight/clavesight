package servicesettings

// vsftpd. Builds spell the version switches differently, and both spellings are read
// (VsftpdVersions, in package subject/servicesettings).

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
	"github.com/clavesight/clavesight/internal/subject/servicesettings"
)

// readVsftpd gives the TLS settings of a vsftpd that has TLS on.
func readVsftpd(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.Vsftpd
	if !installed(root, layout.Programs) {
		return found
	}
	for _, config := range layout.Open(root) {
		values := effective{}
		values.add(config, nil)
		if !servicesettings.IsOn(values["ssl_enable"].Value) {
			continue // no TLS, the default
		}
		local := vsftpdLocalOnly(values)
		names := []string{}
		for name := range values {
			if _, version := servicesettings.VsftpdVersions[name]; version || name == "ssl_ciphers" || name == "ssl_ciphersuites" {
				names = append(names, name)
			}
		}
		slices.SortFunc(names, func(a, b string) int { return values[a].Line - values[b].Line })
		for _, name := range names {
			s := values[name]
			s.Service, s.Programs, s.LocalOnly = layout.Name, layout.Programs, local
			found = append(found, s)
		}
	}
	return found
}

// vsftpdLocalOnly says whether every protocol it listens on by itself is kept
// to this machine. Started by inetd, it says nothing about that.
func vsftpdLocalOnly(values effective) bool {
	listens := false
	for listen, address := range map[string]string{"listen": "listen_address", "listen_ipv6": "listen_address6"} {
		if !servicesettings.IsOn(values[listen].Value) {
			continue
		}
		listens = true
		if a := strings.TrimSpace(values[address].Value); a == "" || !localOnly(a) {
			return false
		}
	}
	return listens
}
