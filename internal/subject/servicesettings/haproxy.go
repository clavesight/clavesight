package servicesettings

// HAProxy. A setting is either a default for every "bind" line with TLS
// ("ssl-default-bind-curves") or a word on one of those lines ("bind curves").

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var haproxy = service{
	names:       []string{servicereport.HAProxy},
	restriction: haproxyRestriction,
	versions: func(s servicereport.Setting) []string {
		if strings.TrimPrefix(s.Name, "bind ") == "ssl-min-ver" {
			return []string{s.Value}
		}
		return nil
	},
}

// HAProxyFlags are the words with no value that switch TLS 1.3 off.
var HAProxyFlags = []string{"no-tlsv13", "force-sslv3", "force-tlsv10", "force-tlsv11", "force-tlsv12"}

// haproxyBelowTLS13 are the versions before TLS 1.3 as HAProxy spells them.
var haproxyBelowTLS13 = []string{"sslv3", "tlsv1.0", "tlsv1.1", "tlsv1.2"}

// haproxyRestriction is the restriction of HAProxy's settings.
func haproxyRestriction(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
	name, onBind := strings.CutPrefix(s.Name, "bind ")
	switch {
	case name == "ssl-default-bind-curves" || onBind && name == "curves":
		if !opensslrules.AllowsMLKEM(s.Value) {
			return noMLKEM, "remove it, or " + addMLKEM
		}
	case slices.Contains(HAProxyFlags, name),
		name == "ssl-max-ver" && slices.Contains(haproxyBelowTLS13, strings.ToLower(s.Value)):
		return noTLS13, "remove it"
	}
	return "", ""
}
