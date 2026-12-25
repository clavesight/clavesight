package servicesettings

// Samba as a domain controller, whose directory (LDAP) uses TLS. As a plain file
// server it has none: SMB has encryption of its own.
//
// Tried 2026-12-24 with 4.25.3 and GnuTLS 3.8.14 (Fedora 45). Its own value for
// "tls priority" is one of GnuTLS's named sets, not the system's, so there is no
// post-quantum key exchange unless the setting is changed. Adding the group to it,
// "@SYSTEM" and an empty value all bring it in.
//
// Not judged: SMB over QUIC, which has a list of its own.

import (
	"strings"

	"github.com/clavesight/clavesight/internal/data/gnutlsrules"
	"github.com/clavesight/clavesight/internal/data/report/servicereport"
)

// priorityTLS13 is how to bring TLS 1.3 back in a GnuTLS priority string.
const priorityTLS13 = "take out what removes `VERS-TLS1.3`, or add `:+VERS-TLS1.3` at its end"

var samba = service{
	names:   []string{servicereport.Samba},
	ciphers: func(s servicereport.Setting) string { return s.Value },
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		mlKEM, tls13 := gnutlsrules.Priority(s.Value)
		switch {
		case !tls13:
			return noTLS13, priorityTLS13
		case !mlKEM:
			return noMLKEM, "set `tls priority = " + servicereport.SambaDefault + ":+GROUP-X25519-MLKEM768`, if its GnuTLS is 3.8.8 or later and built with ML-KEM (another does not know the name, and TLS then fails)"
		}
		return "", ""
	},
	remark:   priorityRemark,
	versions: func(s servicereport.Setting) []string { return priorityVersions(s.Value) },
}

// priorityRemark is the remark (see service) for a GnuTLS priority string with ML-KEM alone.
func priorityRemark(s servicereport.Setting, _ []servicereport.Setting) (text string, only bool) {
	switch groups, everything := gnutlsrules.OnlyMLKEM(s.Value); {
	case everything:
		return onlyPostQuantum, true
	case groups:
		return onlyInTLS13, false
	}
	return "", false
}

// priorityVersions are the versions that a GnuTLS priority string switches on by name.
func priorityVersions(value string) []string {
	on := []string{}
	for _, word := range strings.Split(strings.ToLower(value), ":") {
		if version, is := strings.CutPrefix(word, "+vers-"); is {
			on = append(on, strings.NewReplacer("tls", "tlsv", "ssl3.0", "sslv3").Replace(version))
		}
	}
	return on
}
