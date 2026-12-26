package kerberosreport

import (
	"slices"
	"strings"
)

// primitivesOf are Kerberos's encryption types, by every name that MIT Kerberos gives them.
// Each is a cipher and the checksum used with it. The names without a checksum of their own
// are the older types of RFC 3962, which use SHA-1. Camellia's checksum is made with Camellia
// itself (CMAC), so the cipher says it all.
var primitivesOf = map[string][]string{
	"aes256-cts-hmac-sha384-192": {"AES-256", "HMAC-SHA-384"},
	"aes128-cts-hmac-sha256-128": {"AES-128", "HMAC-SHA-256"},
	"aes256-cts-hmac-sha1-96":    {"AES-256", "HMAC-SHA-1"},
	"aes128-cts-hmac-sha1-96":    {"AES-128", "HMAC-SHA-1"},
	"camellia256-cts-cmac":       {"Camellia-256"},
	"camellia128-cts-cmac":       {"Camellia-128"},
	"des3-cbc-sha1":              {"3DES", "HMAC-SHA-1"},
	"arcfour-hmac":               {"RC4", "HMAC-MD5"},
}

// aliases are the other names of those types.
var aliases = map[string]string{
	"aes256-sha2": "aes256-cts-hmac-sha384-192", "aes128-sha2": "aes128-cts-hmac-sha256-128",
	"aes256-cts": "aes256-cts-hmac-sha1-96", "aes256-sha1": "aes256-cts-hmac-sha1-96",
	"aes128-cts": "aes128-cts-hmac-sha1-96", "aes128-sha1": "aes128-cts-hmac-sha1-96",
	"camellia256-cts": "camellia256-cts-cmac", "camellia128-cts": "camellia128-cts-cmac",
	"des3-hmac-sha1": "des3-cbc-sha1", "des3-cbc-sha1-kd": "des3-cbc-sha1",
	"rc4-hmac": "arcfour-hmac", "arcfour-hmac-md5": "arcfour-hmac",
}

// Type gives the usual name of a Kerberos encryption type and its primitives. A
// name that is not known stays as it is, with no primitives.
func Type(name string) (string, []string) {
	usual := strings.ToLower(name)
	if other, found := aliases[usual]; found {
		usual = other
	}
	if primitives, found := primitivesOf[usual]; found {
		return usual, append([]string{}, primitives...)
	}
	return name, []string{}
}

// families are the words that stand for several types in a list, "default" for those that MIT
// Kerberos allows where nothing is set. (The same in 1.19, 1.21 and 1.22; tried 2026-12-26.)
var families = map[string][]string{
	"default": {"aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96", "aes256-cts-hmac-sha384-192", "aes128-cts-hmac-sha256-128",
		"des3-cbc-sha1", "arcfour-hmac", "camellia128-cts-cmac", "camellia256-cts-cmac"},
	"aes":      {"aes256-cts-hmac-sha1-96", "aes128-cts-hmac-sha1-96", "aes256-cts-hmac-sha384-192", "aes128-cts-hmac-sha256-128"},
	"camellia": {"camellia256-cts-cmac", "camellia128-cts-cmac"},
	"des3":     {"des3-cbc-sha1"},
	"rc4":      {"arcfour-hmac"},
}

// Listed gives the usual names of the types in a list such as "DEFAULT -rc4", in order. A
// word can stand for a family, and "-" takes away what is there already. Names that Kerberos
// does not know are left out, as Kerberos does; single DES, which left it in 1.18, is one.
func Listed(value string) []string {
	found := []string{}
	for _, word := range words(value) {
		word, away := strings.CutPrefix(word, "-")
		if !away {
			word = strings.TrimPrefix(word, "+")
		}
		names, family := families[strings.ToLower(word)]
		if !family {
			names = known(word)
		}
		for _, name := range names {
			switch at := slices.Index(found, name); {
			case away && at >= 0:
				found = slices.Delete(found, at, at+1)
			case !away && at < 0:
				found = append(found, name)
			}
		}
	}
	return found
}

// KeyTypes is Listed for the keys that a server makes: "aes256-cts:normal", a type and how a
// password is made into the key. Words for families do not count there.
func KeyTypes(value string) []string {
	found := []string{}
	for _, word := range words(value) {
		word, _, _ = strings.Cut(word, ":")
		for _, name := range known(word) {
			if !slices.Contains(found, name) {
				found = append(found, name)
			}
		}
	}
	return found
}

// known gives the usual name of a type, none if it is not one.
func known(word string) []string {
	if usual, primitives := Type(word); len(primitives) > 0 {
		return []string{usual}
	}
	return nil
}

// words splits a list at spaces and commas.
func words(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
}
