package servicesettings

// stunnel, which puts TLS around the connections of other programs. It has a
// list of key exchange groups of its own, used where "curves" is not set and
// whatever the library or the machine's crypto policy allows. Older releases
// have no ML-KEM in it: on AlmaLinux 10 (OpenSSL 3.5, a policy with ML-KEM)
// stunnel 5.72 refuses ML-KEM until it is told otherwise. 5.82 has it.
//
// Tried with 5.72 (AlmaLinux 10) and 5.82 (FreeBSD 15.1):
//
//   - "curves", and the default, decide for a client too ("client = yes"),
//     though the manual says for servers only.
//   - "options = NO_TLSv1_3" and "config = MaxProtocol:TLSv1.2" switch TLS 1.3
//     off as "sslVersionMax" does. "config = Groups:..." changes nothing, as
//     the curves are set after it.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

var stunnel = service{
	names:       []string{servicereport.Stunnel},
	ciphers:     listIn("ciphers"),
	groups:      groupsIn("curves", "curve"),
	restriction: stunnelRestriction,
	versions: func(s servicereport.Setting) []string {
		switch s.Name {
		case "sslversion", "sslversionmin":
			return []string{s.Value}
		case "options":
			// "-NO_SSLv3" takes away the switch that keeps it off.
			if name, on := strings.CutPrefix(s.Value, "-NO_"); on {
				return []string{strings.ReplaceAll(name, "_", ".")}
			}
		}
		return nil
	},
}

// stunnelRestriction says what a setting rules out.
func stunnelRestriction(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
	value := strings.ToLower(s.Value)
	switch s.Name {
	case "curves", "curve":
		why, fix = groupList(s.Value)
		if why != "" && s.Default {
			fix = "set `curves = X25519MLKEM768:X25519:P-256` (in FIPS mode, `SecP256r1MLKEM768:P-256`) " + needsNewSSL
		}
		return why, fix
	case "sslversion":
		// One version alone, or "all".
		if slices.Contains(belowTLS13, value) {
			return noTLS13, "set it to `all`, or remove the line"
		}
	case "sslversionmax":
		if slices.Contains(belowTLS13, value) {
			return noTLS13, "set it to `all`, or remove the line"
		}
	case "options":
		if value == "no_tlsv1_3" {
			return noTLS13, "remove the line"
		}
	case "config":
		if version, is := strings.CutPrefix(value, "maxprotocol:"); is && slices.Contains(belowTLS13, version) {
			return noTLS13, "remove the line"
		}
	}
	return "", ""
}
