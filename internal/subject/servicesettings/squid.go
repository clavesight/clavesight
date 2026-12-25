package servicesettings

// Squid, where it takes TLS connections itself. A setting's name is that of the port
// line and of the option on it ("https_port tls-dh").
//
// Tried with 6.10 (AlmaLinux 10) and 7.7 (FreeBSD 15.1): both accept ML-KEM
// with no option. "options=NO_TLSv1_3" rules it out, and so does a curve in
// "tls-dh=" ("tls-dh=prime256v1:/etc/squid/dh.pem"). A file alone there does
// not: it is for the older kind of key exchange.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/opensslrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var squid = service{
	names: []string{servicereport.Squid},
	ciphers: func(s servicereport.Setting) string {
		if strings.HasSuffix(s.Name, " cipher") {
			return s.Value
		}
		return ""
	},
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		_, option, _ := strings.Cut(s.Name, " ")
		switch option {
		case "options":
			words := strings.FieldsFunc(s.Value, func(r rune) bool { return r == ':' || r == ',' })
			if slices.ContainsFunc(words, func(w string) bool { return strings.EqualFold(w, "NO_TLSv1_3") }) {
				return noTLS13, "remove `NO_TLSv1_3` from it"
			}
		case "tls-dh":
			if curve, _, named := strings.Cut(s.Value, ":"); named && curve != "" && !opensslrules.AllowsMLKEM(curve) {
				return noMLKEM, "remove the curve and the colon after it"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if strings.HasSuffix(s.Name, " tls-min-version") {
			return []string{"TLSv" + s.Value}
		}
		return nil
	},
}
