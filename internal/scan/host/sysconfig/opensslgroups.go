package sysconfig

// What an OpenSSL setting rules out, for openssl.cnf, a file named by
// OPENSSL_CONF and the services' own settings.

import "strings"

// AllowsMLKEM says whether an OpenSSL group list leaves an ML-KEM group
// on. The library's own list ("DEFAULT", or "auto" in nginx) has one,
// X25519MLKEM768. OpenSSL 3.5 allows "?" and "*" before a name, and "-" to
// take out a group listed before it, so that "DEFAULT:-X25519MLKEM768" has
// none left.
func AllowsMLKEM(list string) bool {
	on := map[string]bool{}
	for _, name := range strings.FieldsFunc(list, func(r rune) bool { return r == ':' || r == '/' || r == ' ' }) {
		bare := strings.TrimLeft(name, "?*-")
		remove := strings.Contains(name[:len(name)-len(bare)], "-")
		bare = strings.ToLower(bare)
		if bare == "auto" || bare == "default" {
			bare = "x25519mlkem768"
		}
		switch {
		case !strings.Contains(bare, "mlkem"):
		case remove:
			delete(on, bare)
		default:
			on[bare] = true
		}
	}
	return len(on) > 0
}

// Restriction says why the settings OpenSSL applies to every connection
// (Defaults) rule out post-quantum key exchange, "" if they do not. A value
// with a variable in it is not judged. A program can still set its own.
func (c *OpenSSLConfig) Restriction() string {
	for _, name := range []string{"Groups", "Curves"} {
		if value := c.Defaults[name]; value != "" && !strings.Contains(value, "$") && !AllowsMLKEM(value) {
			return "`" + name + " = " + value + "` allows no ML-KEM group"
		}
	}
	for _, name := range []string{"MaxProtocol", "TLS.MaxProtocol"} {
		switch value := c.Defaults[name]; strings.ToLower(value) {
		case "sslv3", "tlsv1", "tlsv1.1", "tlsv1.2":
			return "`" + name + " = " + value + "` switches TLS 1.3 off, which post-quantum key exchange needs"
		}
	}
	return ""
}
