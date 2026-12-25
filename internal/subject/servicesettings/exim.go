package servicesettings

// Exim. Built with OpenSSL, its one curve setting looks each name up as an
// elliptic curve, so it can only take ML-KEM away: an ML-KEM name in it stops
// every TLS connection (tried with 4.100). It is for the mail Exim takes: for the mail
// it sends, OpenSSL's own groups are used.
//
// Built with GnuTLS, tls_require_ciphers decides the versions and groups as well. "transport"
// comes before the name of one for the mail that Exim sends.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/gnutlsrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var exim = service{
	names:       []string{servicereport.Exim},
	restriction: eximRestriction,
	remark: func(s servicereport.Setting, all []servicereport.Setting) (text string, only bool) {
		if isEximPriority(s) {
			return priorityRemark(s, all)
		}
		return "", false // with OpenSSL it cannot be given ML-KEM by name
	},
	ciphers: func(s servicereport.Setting) string {
		if eximUnjudged(s.Value) {
			return ""
		}
		return listIn("tls_require_ciphers", "transport tls_require_ciphers")(s)
	},
	versions: func(s servicereport.Setting) []string {
		if isEximPriority(s) {
			return priorityVersions(s.Value)
		}
		return nil // openssl_options only switches versions off
	},
}

// eximUnjudged says whether a value is a macro's name ("MAIN_CURVE"), or one that Exim works
// out for each connection ("${if ...}").
func eximUnjudged(value string) bool {
	macro := strings.Contains(value, "_") && value == strings.ToUpper(value) && !strings.ContainsAny(value, ": ")
	return macro || strings.Contains(value, "$")
}

// isEximPriority says whether a setting is a GnuTLS priority string.
func isEximPriority(s servicereport.Setting) bool {
	return lastWord(s.Name) == "tls_require_ciphers" && !eximUnjudged(s.Value) && gnutlsrules.IsPriority(s.Value)
}

// eximRestriction is the restriction of Exim's settings.
func eximRestriction(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
	if eximUnjudged(s.Value) {
		return "", ""
	}
	if isEximPriority(s) {
		place := ""
		if s.Name != "tls_require_ciphers" {
			place = " in each transport that sends mail"
		}
		switch mlKEM, tls13 := gnutlsrules.Priority(s.Value); {
		case !tls13:
			return noTLS13, priorityTLS13
		case !mlKEM && s.Default:
			return noMLKEM, "set `tls_require_ciphers = " + servicereport.EximDefault + ":+GROUP-X25519-MLKEM768`" + place + ", if its GnuTLS is 3.8.8 or later and built with ML-KEM. Debian's and Ubuntu's are not, so far: TLS then fails, as they do not know the name"
		case !mlKEM:
			return noMLKEM, "add `:+GROUP-X25519-MLKEM768` at its end, if its GnuTLS is 3.8.8 or later and built with ML-KEM (another does not know the name, and TLS then fails)"
		}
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
