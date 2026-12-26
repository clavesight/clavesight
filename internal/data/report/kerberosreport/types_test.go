package kerberosreport

import (
	"strings"
	"testing"
)

// Each was tried with MIT Kerberos itself, 2026-12-26.
func TestListed(t *testing.T) {
	t.Parallel()
	const aes = "aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96 aes256-cts-hmac-sha384-192 aes128-cts-hmac-sha256-128"
	const camellia = " camellia128-cts-cmac camellia256-cts-cmac"
	for value, want := range map[string]string{
		"": "", "nonsense des-cbc-crc": "", "-rc4": "",
		"aes256-cts, rc4-hmac\tdes3-cbc-sha1 nonsense": "aes256-cts-hmac-sha1-96 arcfour-hmac des3-cbc-sha1",
		"aes camellia":                       aes + " camellia256-cts-cmac camellia128-cts-cmac",
		"DEFAULT":                            aes + " des3-cbc-sha1 arcfour-hmac" + camellia,
		"DEFAULT -rc4 +des3":                 aes + " des3-cbc-sha1" + camellia,
		"DEFAULT -aes128-cts +rc4 -camellia": "aes256-cts-hmac-sha1-96 aes256-cts-hmac-sha384-192 aes128-cts-hmac-sha256-128 des3-cbc-sha1 arcfour-hmac",
		"+AES256-CTS":                        "aes256-cts-hmac-sha1-96",
		"aes256-cts aes128-cts -aes256-cts aes256-sha2 aes128-cts": "aes128-cts-hmac-sha1-96 aes256-cts-hmac-sha384-192",
	} {
		if got := strings.Join(Listed(value), " "); got != want {
			t.Errorf("%q:\n got %s\nwant %s", value, got, want)
		}
	}
	for value, want := range map[string]string{
		"aes256-sha2:normal rc4-hmac:normal aes256-sha2:special": "aes256-cts-hmac-sha384-192 arcfour-hmac",
		"aes256-cts, nonsense:normal":                            "aes256-cts-hmac-sha1-96",
		"aes:normal":                                             "", "DEFAULT": "",
	} {
		if got := strings.Join(KeyTypes(value), " "); got != want {
			t.Errorf("keys %q: got %s, want %s", value, got, want)
		}
	}
}
