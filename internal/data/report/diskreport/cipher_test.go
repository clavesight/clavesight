package diskreport

import (
	"fmt"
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

func TestGELICipherName(t *testing.T) {
	for _, test := range []struct {
		cipher, check    string
		bits             int
		name, primitives string
	}{
		{"", "", 0, "", ""},
		{"AES-XTS", "", 128, "AES-128-XTS", "AES-128,XTS"},
		{"AES-XTS", "HMAC/SHA256", 256, "AES-256-XTS with HMAC-SHA-256", "AES-256,XTS,HMAC-SHA-256"},
		{"AES-CBC", "HMAC/MD5", 192, "AES-192-CBC with HMAC-MD5", "AES-192,CBC,HMAC-MD5"},
		{"CAMELLIA-CBC", "", 128, "Camellia-128-CBC", "Camellia-128,CBC"},
		{"3DES-CBC", "", 192, "3DES-CBC", "3DES,CBC"},
		{"Blowfish-CBC", "", 128, "Blowfish-CBC", "Blowfish,CBC"},
		{"NULL", "", 512, "no encryption", "NULL-cipher"},
		{"unknown", "", 256, "unknown", "unknown"},
	} {
		name, primitives := GELICipherName(test.cipher, test.check, test.bits)
		if name != test.name || strings.Join(primitives, ",") != test.primitives {
			t.Errorf("%s, %s with %d bits: %q %q", test.cipher, test.check, test.bits, name, primitives)
		}
	}
}

func TestZFSCipherName(t *testing.T) {
	for cipher, want := range map[string]string{"aes-256-gcm": "AES-256-GCM AES-256,GCM 256", "aes-128-ccm": "AES-128-CCM AES-128,CCM 128",
		"aes-512-gcm": "aes-512-gcm aes-512-gcm 0", "new": "new new 0"} {
		name, primitives, bits := ZFSCipherName(cipher)
		if got := fmt.Sprint(name, " ", strings.Join(primitives, ","), " ", int(bits)); got != want {
			t.Errorf("%s: got %s, want %s", cipher, got, want)
		}
	}
}
