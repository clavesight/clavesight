package servicesettings

// Exim built with OpenSSL. Its one curve setting looks each name up as an
// elliptic curve, so it can only take ML-KEM away: an ML-KEM name in it stops
// every TLS connection (tried with 4.100). An Exim built with GnuTLS ignores
// both settings read here.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

// readExim gives the TLS settings of an Exim that offers TLS. Only the main
// section of its configuration counts: what follows "begin" is for routers,
// transports and the rest.
func readExim(root string) []hostreport.ServiceSetting {
	found := []hostreport.ServiceSetting{}
	layout := serviceconf.Exim
	if !installed(root, layout.Programs) {
		return found
	}
	// Macros are not replaced: a group name such as X25519MLKEM768 looks
	// like one that was never defined, and would be dropped.
	layout.Macros = false
	for _, config := range layout.Open(root) {
		values := effective{}
		config.Read(func(file string, lines []serviceconf.Line) {
			for _, line := range lines {
				if line.Word == "begin" {
					break
				}
				values[line.Word] = hostreport.ServiceSetting{File: file, Line: line.Number,
					Name: line.Word, Value: strings.Join(line.Values, " ")}
			}
		})
		// Offered to every client unless the list of hosts is emptied.
		if hosts, set := values["tls_advertise_hosts"]; set && hosts.Value == "" {
			continue
		}
		listen, set := values["local_interfaces"]
		local := set && eximLocalOnly(listen.Value)
		for _, name := range []string{"tls_eccurve", "openssl_options"} {
			if s, set := values[name]; set && s.Value != "" {
				s.Service, s.Programs, s.LocalOnly = layout.Name, layout.Programs, local
				found = append(found, s)
			}
		}
	}
	return found
}

// eximLocalOnly is localOnly for Exim's lists, which are separated by ":",
// or by another character named first ("<; 127.0.0.1 ; ::1"). The reader has
// taken the "<" off; ";" is the character in use.
func eximLocalOnly(value string) bool {
	separator := ":"
	if rest, found := strings.CutPrefix(value, ";"); found {
		separator, value = ";", rest
	}
	addresses := slices.DeleteFunc(strings.Split(value, separator), func(a string) bool { return strings.TrimSpace(a) == "" })
	for i := range addresses {
		addresses[i] = strings.TrimSpace(addresses[i])
	}
	return len(addresses) > 0 && localOnly(strings.Join(addresses, ","))
}

// eximRestriction is restriction for Exim's settings; known is false for a
// setting that is not one of theirs.
func eximRestriction(s hostreport.ServiceSetting) (why, fix string, known bool) {
	// A value that is a macro's name ("MAIN_CURVE") is not judged.
	macro := strings.Contains(s.Value, "_") && s.Value == strings.ToUpper(s.Value)
	switch {
	case s.Service != serviceconf.Exim.Name || macro:
	case s.Name == "tls_eccurve":
		if !strings.EqualFold(s.Value, "auto") {
			return "allows no ML-KEM group: Exim takes elliptic curve names only, and an ML-KEM name stops TLS altogether",
				"remove the line, or set tls_eccurve = auto", true
		}
		return "", "", true
	case s.Name == "openssl_options":
		if slices.Contains(strings.Fields(strings.ToLower(s.Value)), "+no_tlsv1_3") {
			return "switches TLS 1.3 off, which post-quantum key exchange needs", "take +no_tlsv1_3 out of it", true
		}
		return "", "", true
	}
	return "", "", false
}
