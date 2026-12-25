package servicesettings

// HAProxy. A setting is either a default for every "bind" line with TLS
// ("ssl-default-bind-curves") or a word on one of those lines ("bind curves"). Those for
// the connections HAProxy makes to the servers behind it are the same words, after
// "ssl-default-server-", "default-server" or the word that names a server.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var haproxy = service{
	names: []string{servicereport.HAProxy},
	groups: func(s servicereport.Setting) string {
		if haproxyWord(s.Name) == "curves" {
			return s.Value
		}
		return ""
	},
	onward: func(name string) string {
		if strings.Contains(name, "server") {
			return "server"
		}
		return ""
	},
	ciphers: func(s servicereport.Setting) string {
		if haproxyWord(s.Name) == "ciphers" {
			return s.Value
		}
		return ""
	},
	restriction: haproxyRestriction,
	versions: func(s servicereport.Setting) []string {
		if haproxyWord(s.Name) == "ssl-min-ver" {
			return []string{s.Value}
		}
		return nil
	},
}

// haproxyWord is the word of a setting's name that says what it sets: "curves" for
// "bind curves", "server curves" and "ssl-default-server-curves".
func haproxyWord(name string) string {
	name = name[strings.LastIndex(name, " ")+1:]
	for _, start := range []string{"ssl-default-bind-", "ssl-default-server-"} {
		name = strings.TrimPrefix(name, start)
	}
	return name
}

// HAProxyFlags are the words with no value that switch TLS 1.3 off.
var HAProxyFlags = []string{"no-tlsv13", "force-sslv3", "force-tlsv10", "force-tlsv11", "force-tlsv12"}

// haproxyBelowTLS13 are the versions before TLS 1.3 as HAProxy spells them.
var haproxyBelowTLS13 = []string{"sslv3", "tlsv1.0", "tlsv1.1", "tlsv1.2"}

// haproxyRestriction is the restriction of HAProxy's settings.
func haproxyRestriction(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
	name := haproxyWord(s.Name)
	switch {
	case name == "curves":
		if !opensslrules.AllowsMLKEM(s.Value) {
			return noMLKEM, "remove it, or " + addMLKEM
		}
	case slices.Contains(HAProxyFlags, name),
		name == "ssl-max-ver" && slices.Contains(haproxyBelowTLS13, strings.ToLower(s.Value)):
		return noTLS13, "remove it"
	}
	return "", ""
}
