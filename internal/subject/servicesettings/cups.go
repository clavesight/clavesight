package servicesettings

// CUPS, the printing system. It takes its TLS from the machine's settings, and
// one line changes that:
//
//	SSLOptions NoSystem MaxTLS1.2
//
// Tried 2026-12-24 with 2.4.21 and GnuTLS 3.8.14 (Fedora 45): with no setting it
// follows the crypto policy, and has ML-KEM where that does. "NoSystem" leaves
// GnuTLS's own set, which has none, and a "MaxTLS" below 1.3 rules it out. The last
// line counts, and "None" takes back "NoSystem" (scheduler/conf.c of 2.4.12).

import (
	"net"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/rootfs"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

var cups = service{
	names: []string{serviceconf.CUPS.Name},
	read:  readCUPS,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		highest, noSystem := "", false
		for _, word := range strings.Fields(strings.ToLower(s.Value)) {
			switch {
			case strings.HasPrefix(word, "maxtls"):
				highest = strings.TrimPrefix(word, "maxtls")
			case word == "nosystem":
				noSystem = true
			case word == "none":
				noSystem = false
			}
		}
		switch {
		case highest != "" && highest != "1.3":
			return noTLS13, "take `MaxTLS" + highest + "` out of it"
		case noSystem:
			return "leaves the system's list for one with no ML-KEM group", "take `NoSystem` out of it"
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		on := []string{}
		for _, word := range strings.Fields(strings.ToLower(s.Value)) {
			if word == "allowssl3" {
				on = append(on, "sslv3")
			} else if version, is := strings.CutPrefix(strings.TrimPrefix(word, "min"), "tls"); is {
				on = append(on, "tlsv"+version)
			}
		}
		return on
	},
}

// readCUPS gives the TLS setting of a CUPS.
func readCUPS(root string) []servicereport.Setting {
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
		if last == nil {
			continue
		}
		// "NoSystem" is about GnuTLS, and does nothing in a CUPS with OpenSSL.
		if words := strings.Fields(last.Value); len(words) == 1 && strings.EqualFold(words[0], "nosystem") && !usesGnuTLS(root, append(programs, cupsLibraries(root)...)) {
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
