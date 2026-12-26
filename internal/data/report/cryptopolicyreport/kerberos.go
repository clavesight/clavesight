package cryptopolicyreport

import "strings"

// kerberosTypes are Kerberos's encryption types, by every name that MIT Kerberos gives them.
// Each is a cipher and the checksum used with it. The names without a checksum of their own
// are the older types of RFC 3962, which use SHA-1. Camellia's checksum is made with Camellia
// itself (CMAC), so the cipher says it all.
var kerberosTypes = map[string][]string{
	"aes256-cts-hmac-sha384-192": {"AES-256", "HMAC-SHA-384"},
	"aes128-cts-hmac-sha256-128": {"AES-128", "HMAC-SHA-256"},
	"aes256-cts-hmac-sha1-96":    {"AES-256", "HMAC-SHA-1"},
	"aes128-cts-hmac-sha1-96":    {"AES-128", "HMAC-SHA-1"},
	"camellia256-cts-cmac":       {"Camellia-256"},
	"camellia128-cts-cmac":       {"Camellia-128"},
	"des3-cbc-sha1":              {"3DES", "HMAC-SHA-1"},
	"arcfour-hmac":               {"RC4", "HMAC-MD5"},
}

// kerberosAliases are the other names of those types.
var kerberosAliases = map[string]string{
	"aes256-sha2": "aes256-cts-hmac-sha384-192", "aes128-sha2": "aes128-cts-hmac-sha256-128",
	"aes256-cts": "aes256-cts-hmac-sha1-96", "aes256-sha1": "aes256-cts-hmac-sha1-96",
	"aes128-cts": "aes128-cts-hmac-sha1-96", "aes128-sha1": "aes128-cts-hmac-sha1-96",
	"camellia256-cts": "camellia256-cts-cmac", "camellia128-cts": "camellia128-cts-cmac",
	"des3-hmac-sha1": "des3-cbc-sha1", "des3-cbc-sha1-kd": "des3-cbc-sha1",
	"rc4-hmac": "arcfour-hmac", "arcfour-hmac-md5": "arcfour-hmac",
}

// KerberosType gives the usual name of a Kerberos encryption type and its primitives. A
// name that is not known stays as it is, with no primitives.
func KerberosType(name string) (string, []string) {
	usual := strings.ToLower(name)
	if other, found := kerberosAliases[usual]; found {
		usual = other
	}
	if primitives, found := kerberosTypes[usual]; found {
		return usual, append([]string{}, primitives...)
	}
	return name, []string{}
}
