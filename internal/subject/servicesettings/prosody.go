package servicesettings

// Prosody, a chat (XMPP) server. Its settings are Lua tables:
//
//	ssl = { curveslist = { "X25519MLKEM768", "X25519" }, protocol = "tlsv1_2+" }
//
// "ssl" is for every port, and the likes of "c2s_direct_tls_ssl" and "https_ssl"
// are for one kind of port.
//
// Tried 2026-12-24 with 13.0.8 on OpenSSL 3.5 (FreeBSD). Prosody gives OpenSSL a
// list of groups of its own, which has no ML-KEM: with no setting there is no
// post-quantum key exchange, whatever tls_profile says. A curveslist with
// X25519MLKEM768 puts it right, as a table or as a text. "curve" changes nothing.
// A protocol without "+" is that version alone, and the option "no_tlsv1_3"
// switches TLS 1.3 off.
//
// On AlmaLinux 10 in FIPS mode OpenSSL refuses the whole list for the X25519 in it,
// and there is no TLS at all until curveslist names only what FIPS allows.

import (
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

const prosodyFix = "set `curveslist = { \"X25519MLKEM768\", \"X25519\", \"P-256\", \"P-384\" }` in the global `ssl` table (in FIPS mode, `{ \"SecP256r1MLKEM768\", \"P-256\", \"P-384\" }`), " + needsNewSSL

var prosody = service{
	names: []string{servicereport.Prosody},
	groups: func(s servicereport.Setting) string {
		if path.Ext(s.Name) == ".curveslist" {
			return s.Value
		}
		return ""
	},
	ciphers: func(s servicereport.Setting) string {
		if path.Ext(s.Name) == ".ciphers" {
			return s.Value
		}
		return ""
	},
	builtIn: map[string]string{servicereport.ProsodyList: ""},
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if s.Name == servicereport.ProsodyList {
			return "has no ML-KEM group", prosodyFix
		}
		switch path.Ext(s.Name) {
		case ".curveslist":
			if why, _ := groupList(s.Value); why != "" {
				return why, addMLKEM
			}
		case ".protocol":
			if slices.Contains([]string{"sslv2", "sslv3", "tlsv1", "tlsv1_1", "tlsv1_2"}, s.Value) {
				return noTLS13, "set it to `tlsv1_2+`, or remove it"
			}
		case ".options":
			if slices.Contains(strings.Fields(s.Value), "no_tlsv1_3") {
				return noTLS13, "take `no_tlsv1_3` out of it"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if path.Ext(s.Name) != ".protocol" {
			return nil
		}
		return []string{strings.ReplaceAll(strings.TrimSuffix(s.Value, "+"), "_", ".")}
	},
}
