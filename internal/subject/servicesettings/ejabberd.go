package servicesettings

// ejabberd, a chat (XMPP) server. Its TLS is OpenSSL's, through a library of its own
// (fast_tls) and not Erlang's. It has no setting for groups, so only a version
// switched off matters:
//
//	c2s_protocol_options: ["no_sslv3", "no_tlsv1_3"]
//
// Tried 2026-12-24 with the official image of 26.12: X25519MLKEM768 is accepted on
// every port with nothing set. "c2s_" is for clients and "s2s_" for other servers, for
// all domains or for one in host_config; "protocol_options" and "ciphers" are a listener's own. In
// 26.12 those of a client listener do nothing unless tls_verify is on: by its code that
// is a slip, which 25.10 and earlier do not have, so they are reported.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var ejabberd = service{
	names: []string{servicereport.Ejabberd},
	ciphers: func(s servicereport.Setting) string {
		if strings.HasSuffix(s.Name, "ciphers") {
			return s.Value
		}
		return ""
	},
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		if strings.HasSuffix(s.Name, "protocol_options") && slices.Contains(ejabberdOptions(s.Value), "no_tlsv1_3") {
			return noTLS13, "take `no_tlsv1_3` out of it"
		}
		return "", ""
	},
	// The versions named are those switched off.
	versions: func(servicereport.Setting) []string { return nil },
}

// ejabberdOptions splits options, which can also be one text ("no_sslv3|no_tlsv1").
func ejabberdOptions(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '|' })
}
