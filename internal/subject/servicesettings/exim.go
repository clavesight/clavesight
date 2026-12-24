package servicesettings

// Exim built with OpenSSL. Its one curve setting looks each name up as an
// elliptic curve, so it can only take ML-KEM away: an ML-KEM name in it stops
// every TLS connection (tried with 4.100).

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var exim = service{
	names:       []string{servicereport.Exim},
	restriction: eximRestriction,
	// It only switches versions off.
	versions: func(servicereport.Setting) []string { return nil },
}

// eximRestriction is the restriction of Exim's settings.
func eximRestriction(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
	// A value that is a macro's name ("MAIN_CURVE"), or that Exim works out
	// for each connection ("${if ...}"), is not judged.
	if strings.Contains(s.Value, "_") && s.Value == strings.ToUpper(s.Value) || strings.Contains(s.Value, "$") {
		return "", ""
	}
	switch s.Name {
	case "tls_eccurve":
		if !strings.EqualFold(s.Value, "auto") {
			return noMLKEM + ": Exim takes elliptic curve names only, and an ML-KEM name stops TLS altogether",
				"remove the line, or set `tls_eccurve = auto`"
		}
	case "openssl_options":
		if slices.Contains(strings.Fields(strings.ToLower(s.Value)), "+no_tlsv1_3") {
			return noTLS13, "take +no_tlsv1_3 out of it"
		}
	}
	return "", ""
}
