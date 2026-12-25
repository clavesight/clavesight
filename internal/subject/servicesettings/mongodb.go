package servicesettings

// MongoDB. It uses OpenSSL's own list of groups and has no setting for them.
//
// Tried 2026-12-24 with the official image of 9.0.9: X25519MLKEM768 is accepted, and
// "disabledProtocols: TLS1_3" leaves TLS 1.2 alone.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var mongoDB = service{
	names:   []string{servicereport.MongoDB},
	ciphers: listIn("setparameter.opensslcipherconfig"),
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		off := strings.FieldsFunc(s.Value, func(r rune) bool { return r == ',' || r == ' ' })
		if strings.HasSuffix(strings.ToLower(s.Name), ".disabledprotocols") && slices.Contains(off, "TLS1_3") {
			return noTLS13, "take `TLS1_3` out of it, or remove the line"
		}
		return "", ""
	},
	// The versions named are those switched off.
	versions: func(servicereport.Setting) []string { return nil },
}
