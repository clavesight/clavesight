package servicesettings

// What a setting does to post-quantum key exchange. It is worked out from
// the setting as written, each time, so that better rules reach saved
// results.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// Restriction is a setting that rules post-quantum key exchange out.
type Restriction struct {
	Setting hostreport.ServiceSetting
	Why     string // what it does
	Fix     string // what to change
}

// Counts says whether it counts against the machine: a service that takes
// local connections only has no traffic that can be recorded on the way.
func (r Restriction) Counts() bool { return !r.Setting.LocalOnly }

// Restrictions lists the settings in the report that rule it out. Which
// server or virtual host block wins is not worked out: each counts.
func Restrictions(report *hostreport.Report) []Restriction {
	found := []Restriction{}
	for _, s := range report.ServiceSettings {
		why, fix := restriction(s)
		if s.Service == serviceconf.Postfix.Name {
			// Its two group lists are judged together.
			why, fix = postfixRestriction(s, report.ServiceSettings)
		}
		if why != "" {
			found = append(found, Restriction{Setting: s, Why: why, Fix: fix})
		}
	}
	return found
}

// restriction says what a setting rules out, and how to change it; "" for a
// setting that does not. A value with a variable in it is not judged.
func restriction(s hostreport.ServiceSetting) (why, fix string) {
	name, value := s.Name, s.Value
	// A command handed to OpenSSL is judged by the command's own name.
	if name == "ssl_conf_command" || name == "sslopensslconfcmd" {
		command, rest, _ := strings.Cut(value, " ")
		name, value = strings.ToLower(command), rest
	}
	if why, fix, known := haproxyRestriction(s); known {
		return why, fix
	}
	if why, fix, known := eximRestriction(s); known {
		return why, fix
	}
	if why, fix, known := databaseRestriction(s); known {
		return why, fix
	}
	if strings.Contains(value, "$") {
		return "", ""
	}
	const groupFix = "add X25519MLKEM768 (or SecP256r1MLKEM768) to it, or remove the line"
	const versionFix = "allow TLSv1.3, or remove the line"
	switch name {
	case "ssl_ecdh_curve", "ssl_curve_list", "groups", "curves", "tlsecdhcurve", "tlsecname", "olctlsecname":
		if !allowsMLKEM(value) {
			return "allows no ML-KEM group", groupFix
		}
	case "ssl_protocols":
		if !slices.ContainsFunc(strings.Fields(value), func(v string) bool { return strings.EqualFold(v, "TLSv1.3") }) {
			return "switches TLS 1.3 off, which post-quantum key exchange needs", versionFix
		}
	case "sslprotocol", "tlsprotocol":
		if !slices.Contains(apacheVersions(value), "TLSv1.3") {
			return "switches TLS 1.3 off, which post-quantum key exchange needs", versionFix
		}
	case "maxprotocol":
		if slices.Contains([]string{"sslv3", "tlsv1", "tlsv1.1", "tlsv1.2"}, strings.ToLower(value)) {
			return "switches TLS 1.3 off, which post-quantum key exchange needs", "set it to TLSv1.3, or remove the line"
		}
	}
	return "", ""
}

// allowsMLKEM says whether an OpenSSL group list has an ML-KEM group, or
// stands for the library's own list ("auto" in nginx, "DEFAULT"). OpenSSL
// 3.5 allows "?" and "*" before a name and "-" to take a group out.
func allowsMLKEM(list string) bool {
	for _, name := range strings.FieldsFunc(list, func(r rune) bool { return r == ':' || r == '/' || r == ' ' }) {
		name = strings.ToLower(strings.TrimLeft(name, "?*"))
		if strings.HasPrefix(name, "-") {
			continue
		}
		if name == "auto" || name == "default" || strings.Contains(name, "mlkem") {
			return true
		}
	}
	return false
}

// apacheAll is what Apache's "all" stands for.
var apacheAll = []string{"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}

// apacheVersions gives the versions an SSLProtocol value leaves on: a name
// or "+name" adds one, "-name" takes one away.
func apacheVersions(value string) []string {
	on := []string{}
	for _, word := range strings.Fields(value) {
		remove := strings.HasPrefix(word, "-")
		word = strings.TrimLeft(word, "+-")
		names := []string{word}
		// ProFTPD's "SSLv23" means every version too.
		if strings.EqualFold(word, "all") || strings.EqualFold(word, "sslv23") {
			names = apacheAll
		}
		for _, name := range names {
			i := slices.IndexFunc(on, func(v string) bool { return strings.EqualFold(v, name) })
			switch {
			case remove && i >= 0:
				on = slices.Delete(on, i, i+1)
			case !remove && i < 0:
				// Spelt as Apache documents it, for the comparisons.
				if k := slices.IndexFunc(apacheAll, func(v string) bool { return strings.EqualFold(v, name) }); k >= 0 {
					name = apacheAll[k]
				}
				on = append(on, name)
			}
		}
	}
	return on
}

// versionsNamed lists the TLS versions a setting switches on by name, as the
// policy knows them ("TLS 1.1").
func versionsNamed(s hostreport.ServiceSetting) []string {
	words := []string{}
	switch s.Name {
	case "ssl_protocols":
		words = strings.Fields(s.Value)
	case "sslprotocol", "tlsprotocol":
		words = apacheVersions(s.Value)
	case "tlsprotocolmin", "olctlsprotocolmin":
		words = []string{openldapVersions[s.Value]}
	case "tls_version":
		words = strings.Split(s.Value, ",")
	case "ssl_min_protocol_version":
		words = []string{s.Value}
	case "ssl_min_protocol", "ssl-min-ver", "bind ssl-min-ver":
		words = []string{s.Value}
	case "smtpd_tls_protocols", "smtpd_tls_mandatory_protocols", "smtp_tls_protocols", "smtp_tls_mandatory_protocols":
		words = postfixNamed(s.Value)
	}
	policyNames := map[string]string{"sslv2": "SSL 2.0", "sslv3": "SSL 3.0", "tlsv1": "TLS 1.0",
		"tlsv1.0": "TLS 1.0", "tlsv1.1": "TLS 1.1", "tlsv1.2": "TLS 1.2", "tlsv1.3": "TLS 1.3"}
	names := []string{}
	for _, word := range words {
		if name, known := policyNames[strings.ToLower(word)]; known {
			names = append(names, name)
		}
	}
	return names
}
