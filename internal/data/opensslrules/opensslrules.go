// Package opensslrules says what an OpenSSL setting rules out, for openssl.cnf, a
// file named by OPENSSL_CONF and the services' own settings.
//
// It works on the text of a setting alone, so that a saved result can be judged
// without the code that read it (package scan/host/sysconfig).
package opensslrules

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
	postQuantum, _ := groups(list)
	return postQuantum
}

// OnlyMLKEM says whether a group list has ML-KEM groups, and no other.
func OnlyMLKEM(list string) bool {
	postQuantum, others := groups(list)
	return postQuantum && !others
}

// groups says whether a group list leaves ML-KEM groups on, and whether it names others. A
// name that is not known is one of the others, and so is one taken out again.
func groups(list string) (postQuantum, others bool) {
	on := map[string]bool{}
	for _, name := range strings.FieldsFunc(list, func(r rune) bool { return r == ':' || r == '/' || r == ' ' }) {
		bare := strings.TrimLeft(name, "?*-")
		remove := strings.Contains(name[:len(name)-len(bare)], "-")
		bare = strings.ToLower(bare)
		if bare == "auto" || bare == "default" {
			bare, others = strings.ToLower(catalogue.HybridGroup), true // the library's list has both
		}
		switch {
		case !catalogue.NamesKEM(bare):
			others = true
		case remove:
			delete(on, bare)
		default:
			on[bare] = true
		}
	}
	return len(on) > 0, others
}

// SettingName gives the plain name of a TLS setting. OpenSSL takes capitals
// and small letters alike, and leaves out whatever is before the first dot,
// which is there so that a name can be used twice ("TLS.MinProtocol" and
// "DTLS.MinProtocol").
func SettingName(name string) string {
	if _, after, dotted := strings.Cut(name, "."); dotted {
		name = after
	}
	return strings.ToLower(name)
}

// Restriction is a setting that leaves OpenSSL no post-quantum key exchange.
type Restriction struct {
	Setting string // "Groups = X25519"
	Why     string // "`Groups = X25519` allows no ML-KEM group"
	Fix     string // what to do instead of removing the line
}

// Restricts says how the settings that OpenSSL applies to every connection
// (DefaultSettings in the report) rule out post-quantum key exchange; found is
// false if they do not. A value with a variable in it is not judged. A program
// can still set its own.
func Restricts(defaults []string) (result Restriction, found bool) {
	for _, setting := range defaults {
		name, value, _ := strings.Cut(setting, " = ")
		if value == "" || strings.Contains(value, "$") {
			continue
		}
		switch SettingName(name) {
		case "groups", "curves":
			if !AllowsMLKEM(value) {
				return Restriction{Setting: setting, Why: "`" + setting + "` allows no ML-KEM group", Fix: "add `" + catalogue.HybridGroup + "` to it"}, true
			}
		case "maxprotocol":
			if !slices.Contains([]string{"sslv3", "tlsv1", "tlsv1.1", "tlsv1.2"}, strings.ToLower(value)) {
				continue
			}
			return tls13Off(setting), true
		case "protocol":
			if protocolLeavesOutTLS13(value) {
				return tls13Off(setting), true
			}
		}
	}
	return Restriction{}, false
}

func tls13Off(setting string) Restriction {
	return Restriction{Setting: setting, Why: "`" + setting + "` switches TLS 1.3 off, which post-quantum key exchange needs", Fix: "allow `TLSv1.3`"}
}

// protocolLeavesOutTLS13 reads the older Protocol setting, a list such as
// "ALL, -TLSv1.3" or "-ALL,TLSv1.2": "-" switches a version off, and the last
// word about TLS 1.3 counts. Naming other versions does not switch it off.
func protocolLeavesOutTLS13(list string) bool {
	off := false
	for _, item := range strings.Split(strings.ToLower(list), ",") {
		item = strings.TrimSpace(item)
		switch strings.TrimLeft(item, "+-") {
		case "all", "tlsv1.3":
			off = strings.HasPrefix(item, "-")
		}
	}
	return off
}
