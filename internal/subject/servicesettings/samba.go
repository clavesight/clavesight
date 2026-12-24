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
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/servicereport"
	"github.com/clavesight/clavesight/internal/scan/host/serviceconf"
)

const (
	sambaPriority = "tls priority"
	// sambaDefault is its value when it is not set (4.21 to 4.25).
	sambaDefault = "NORMAL:-VERS-SSL3.0"
)

// sambaControllers are the values of "server role" that make it a domain
// controller with a directory.
var sambaControllers = []string{"active directory domain controller", "domain controller", "dc"}

var samba = service{
	names: []string{serviceconf.Samba.Name},
	read:  readSamba,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		mlKEM, tls13 := gnuTLSPriority(s.Value)
		switch {
		case !tls13:
			return noTLS13, "take out what removes `VERS-TLS1.3`, or add `:+VERS-TLS1.3` at its end"
		case !mlKEM:
			return noMLKEM, "set `tls priority = " + sambaDefault + ":+GROUP-X25519-MLKEM768`, if its GnuTLS is 3.8.8 or later and built with ML-KEM (another does not know the name, and TLS then fails)"
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		on := []string{}
		for _, word := range strings.Split(strings.ToLower(s.Value), ":") {
			if version, is := strings.CutPrefix(word, "+vers-"); is {
				on = append(on, strings.NewReplacer("tls", "tlsv", "ssl3.0", "sslv3").Replace(version))
			}
		}
		return on
	},
}

// readSamba gives the TLS setting of a domain controller.
func readSamba(root string) []servicereport.Setting {
	found := []servicereport.Setting{}
	programs := []string{"samba"} // the domain controller; smbd is the file server
	if !installed(root, programs) {
		return found
	}
	for _, config := range serviceconf.Samba.Open(root) {
		values := effective{}
		values.add(config, nil)
		role := strings.ToLower(values["server_role"].Value)
		if !slices.Contains(sambaControllers, role) || isOff(values["tls_enabled"].Value) {
			continue
		}
		s, set := values["tls_priority"]
		if !set {
			s = servicereport.Setting{File: config.Main, Value: sambaDefault, Default: true}
		}
		s.Service, s.Programs, s.Name = serviceconf.Samba.Name, programs, sambaPriority
		found = append(found, s)
	}
	return found
}
