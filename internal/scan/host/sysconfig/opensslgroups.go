package sysconfig

// What an OpenSSL setting rules out, for openssl.cnf, a file named by
// OPENSSL_CONF and the services' own settings.

import (
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/catalogue"
)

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
			bare = strings.ToLower(catalogue.HybridGroup)
		}
		switch {
		case !catalogue.NamesKEM(bare):
		case remove:
			delete(on, bare)
		default:
			on[bare] = true
		}
	}
	return len(on) > 0
}

// Restriction is a setting that leaves OpenSSL no post-quantum key exchange.
type Restriction struct {
	Why string // "`Groups = X25519` allows no ML-KEM group"
	Fix string // what to do instead of removing the line
}

// Restricts says how the settings that OpenSSL applies to every connection
// (OpenSSLConfig.DefaultSettings) rule out post-quantum key exchange; found is
// false if they do not. A value with a variable in it is not judged. A program
// can still set its own.
func Restricts(defaults []string) (result Restriction, found bool) {
	values := map[string]string{}
	for _, setting := range defaults {
		if name, value, ok := strings.Cut(setting, " = "); ok {
			values[name] = value
		}
	}
	for _, name := range []string{"Groups", "Curves"} {
		if value := values[name]; value != "" && !strings.Contains(value, "$") && !AllowsMLKEM(value) {
			return Restriction{Why: "`" + name + " = " + value + "` allows no ML-KEM group", Fix: "add `" + catalogue.HybridGroup + "` to it"}, true
		}
	}
	for _, name := range []string{"MaxProtocol", "TLS.MaxProtocol"} {
		switch value := values[name]; strings.ToLower(value) {
		case "sslv3", "tlsv1", "tlsv1.1", "tlsv1.2":
			return Restriction{Why: "`" + name + " = " + value + "` switches TLS 1.3 off, which post-quantum key exchange needs", Fix: "allow `TLSv1.3`"}, true
		}
	}
	return Restriction{}, false
}

// DefaultSettings gives Defaults as a list of "name = value", by name.
func (c *OpenSSLConfig) DefaultSettings() []string {
	list := []string{}
	for name, value := range c.Defaults {
		if tlsSettingNames[name] {
			list = append(list, name+" = "+value)
		}
	}
	slices.Sort(list)
	return list
}
