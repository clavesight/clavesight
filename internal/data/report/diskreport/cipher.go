package diskreport

import (
	"strconv"
	"strings"
)

// CipherName turns LUKS's "aes-xts-plain64" and key length into a name and
// the policy's primitives.
func CipherName(cipher string, keyBits int) (string, []string) {
	if cipher == "" {
		return "", nil
	}
	parts := strings.Split(cipher, "-")
	base, mode := strings.ToLower(parts[0]), ""
	if len(parts) > 1 {
		mode = strings.ToLower(parts[1])
	}
	if mode == "xts" {
		keyBits /= 2
	}
	known := map[string]string{"aes": "AES", "serpent": "Serpent", "twofish": "Twofish"}[base]
	if known == "" || (keyBits != 128 && keyBits != 192 && keyBits != 256) {
		return cipher, []string{cipher} // the policy will say it is not covered
	}
	size := known + "-" + strconv.Itoa(keyBits)
	primitive := size
	if known != "AES" {
		primitive = known
	}
	switch mode {
	case "xts":
		return size + "-XTS", []string{primitive, "XTS"}
	case "cbc":
		// CBC with the sector number as it is ("plain") lets an attacker
		// recognise planted data; "essiv" hides it.
		if len(parts) > 2 && strings.HasPrefix(parts[2], "plain") {
			return size + "-CBC-plain", []string{primitive, "CBC-plain"}
		}
		return size + "-CBC", []string{primitive, "CBC"}
	}
	return cipher, []string{cipher}
}

// GELI is the format of FreeBSD's encrypted volumes (Volume.Format).
const GELI = "GELI"

// NotEncrypted is the algorithm of a GELI volume with the cipher "NULL".
const NotEncrypted = "no encryption"

// GELICipherName is CipherName for GELI's own names, such as "AES-XTS" and, for the check of
// the data, "HMAC/SHA256". GELI gives the length of one of XTS's two keys. Its CBC hides the
// sector number, as LUKS's "essiv" does.
func GELICipherName(cipher, check string, keyBits int) (string, []string) {
	name, primitives := cipher, []string{cipher} // the policy will say it is not covered
	switch strings.ToUpper(cipher) {
	case "":
		return "", nil
	case "AES-XTS":
		name, primitives = CipherName("aes-xts", 2*keyBits)
	case "AES-CBC":
		name, primitives = CipherName("aes-cbc", keyBits)
	case "CAMELLIA-CBC":
		if keyBits == 128 || keyBits == 192 || keyBits == 256 {
			size := "Camellia-" + strconv.Itoa(keyBits)
			name, primitives = size+"-CBC", []string{size, "CBC"}
		}
	case "3DES-CBC":
		name, primitives = "3DES-CBC", []string{"3DES", "CBC"}
	case "BLOWFISH-CBC":
		name, primitives = "Blowfish-CBC", []string{"Blowfish", "CBC"}
	case "NULL":
		name, primitives = NotEncrypted, []string{"NULL-cipher"}
	}
	if mac := geliChecks[check]; mac != "" {
		return name + " with " + mac, append(primitives, mac)
	}
	return name, primitives
}

var geliChecks = map[string]string{"HMAC/MD5": "HMAC-MD5", "HMAC/SHA1": "HMAC-SHA-1", "HMAC/RIPEMD160": "HMAC-RIPEMD-160",
	"HMAC/SHA256": "HMAC-SHA-256", "HMAC/SHA384": "HMAC-SHA-384", "HMAC/SHA512": "HMAC-SHA-512"}

// AllPrimitives lists the primitives CipherName and GELICipherName can give, for the test
// that the built-in policy covers everything.
func AllPrimitives() []string {
	return []string{"AES-128", "AES-192", "AES-256", "XTS", "CBC", "CBC-plain", "Serpent", "Twofish",
		"Camellia-128", "Camellia-192", "Camellia-256", "3DES", "Blowfish", "NULL-cipher",
		"HMAC-MD5", "HMAC-SHA-1", "HMAC-RIPEMD-160", "HMAC-SHA-256", "HMAC-SHA-384", "HMAC-SHA-512"}
}
