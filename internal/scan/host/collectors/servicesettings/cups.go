package servicesettings

// CUPS, the printing system. One line, "SSLOptions", sets its TLS, and the last counts: in
// cupsd.conf for the server, and in client.conf for what prints.

import (
	"net"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// readCUPS gives the TLS setting of a CUPS server, and that of its clients.
func readCUPS(root string) []servicereport.Setting {
	return append(readCUPSServer(root), readCUPSClient(root)...)
}

// readCUPSClient gives the setting of the programs that print. All of them use CUPS's
// library, so the setting counts where that is installed.
func readCUPSClient(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	libraries := cupsLibraries(root)
	if len(libraries) == 0 {
		return found
	}
	for _, config := range serviceconf.CUPSClient.Open(root) {
		var last *servicereport.Setting
		for _, line := range config.InOrder() {
			if line.Word == "ssloptions" && len(line.Values) > 0 {
				s := settingOf(line)
				last = &s
			}
		}
		if last != nil && !cupsNoEffect(root, *last, libraries) {
			last.Service, last.Programs = serviceconf.CUPSClient.Name, []string{}
			found = append(found, *last)
		}
	}
	return found
}

// cupsNoEffect says whether a setting is only "NoSystem", which is about GnuTLS and does
// nothing in a CUPS with OpenSSL. files are its program and library.
func cupsNoEffect(root string, s servicereport.Setting, files []string) bool {
	words := strings.Fields(s.Value)
	return len(words) == 1 && strings.EqualFold(words[0], "nosystem") && !usesGnuTLS(root, files)
}

func readCUPSServer(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	layout := serviceconf.CUPS
	programs := programFiles(root, layout.Programs)
	if len(programs) == 0 {
		return found
	}
	for _, config := range layout.Open(root) {
		var last *servicereport.Setting
		listens, reachable := false, false
		for _, line := range config.InOrder() {
			switch {
			case len(line.Values) == 0:
			case line.Word == "ssloptions":
				s := settingOf(line)
				last = &s
			case line.Word == "port" || line.Word == "sslport":
				listens, reachable = true, true
			case line.Word == "listen" || line.Word == "ssllisten":
				listens = true
				reachable = reachable || !cupsLocal(line.Values[0])
			}
		}
		if last == nil || cupsNoEffect(root, *last, append(programs, cupsLibraries(root)...)) {
			continue
		}
		last.Service, last.Programs, last.LocalOnly = layout.Name, layout.Programs, listens && !reachable
		found = append(found, *last)
	}
	return found
}

// cupsLocal says whether an address to listen on ("localhost:631",
// "/run/cups/cups.sock") is for this machine only.
func cupsLocal(address string) bool {
	if strings.HasPrefix(address, "/") {
		return true
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	return host != "" && localOnly(host)
}

// cupsLibraries are the files of CUPS's library, which does its TLS.
func cupsLibraries(root string) []string {
	return slices.Concat(rootfs.Glob(root, "/usr/lib*/libcups.so.2"), rootfs.Glob(root, "/usr/lib/*/libcups.so.2"), rootfs.Glob(root, "/usr/local/lib/libcups.so.2"))
}
