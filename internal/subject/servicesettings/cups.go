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
//
// Its clients have the same line in client.conf, and follow no other: neither file has a
// say in the other's side (tried 2026-12-26 with 2.4.21).

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var cups = service{
	names: []string{servicereport.CUPS, servicereport.CUPSClient},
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
