package diskreport

import (
	"strings"
	"testing"
)

func TestCipherName(t *testing.T) {
	for _, test := range []struct {
		cipher           string
		bits             int
		name, primitives string
	}{
		{"", 256, "", ""},
		{"aes-xts-plain64", 512, "AES-256-XTS", "AES-256,XTS"},
		{"AES-XTS-plain64", 384, "AES-192-XTS", "AES-192,XTS"},
		{"aes-xts-plain64", 256, "AES-128-XTS", "AES-128,XTS"},
		{"aes-xts-plain64", 128, "aes-xts-plain64", "aes-xts-plain64"},
		{"aes-cbc-essiv:sha256", 256, "AES-256-CBC", "AES-256,CBC"},
		{"aes-cbc-plain64", 128, "AES-128-CBC-plain", "AES-128,CBC-plain"},
		{"aes-cbc", 192, "AES-192-CBC", "AES-192,CBC"},
		{"serpent-xts-plain64", 512, "Serpent-256-XTS", "Serpent,XTS"},
		{"twofish-cbc-essiv:sha256", 128, "Twofish-128-CBC", "Twofish,CBC"},
		{"aes-gcm-random", 256, "aes-gcm-random", "aes-gcm-random"},
		{"aes", 256, "aes", "aes"},
		{"cast5-cbc-plain", 128, "cast5-cbc-plain", "cast5-cbc-plain"},
	} {
		name, primitives := CipherName(test.cipher, test.bits)
		if name != test.name || strings.Join(primitives, ",") != test.primitives {
			t.Errorf("%s with %d bits: %q %q", test.cipher, test.bits, name, primitives)
		}
	}
}
