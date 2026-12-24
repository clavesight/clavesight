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

// AllPrimitives lists the primitives CipherName can give, for the test
// that the built-in policy covers everything.
func AllPrimitives() []string {
	return []string{"AES-128", "AES-192", "AES-256", "XTS", "CBC", "CBC-plain", "Serpent", "Twofish"}
}
