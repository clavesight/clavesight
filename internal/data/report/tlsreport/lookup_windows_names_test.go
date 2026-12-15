package tlsreport

import (
	"reflect"
	"testing"
)

// TestWindowsNames checks the names Windows' SChannel settings use, as
// listed on Windows Server 2025, and Microsoft's other supported groups.
func TestWindowsNames(t *testing.T) {
	groups := map[string]string{
		"curve25519": "x25519", "NistP256": "secp256r1 (P-256)", "nistP384": "secp384r1 (P-384)",
		"NistP521": "secp521r1 (P-521)", "x25519_mlkem768": "X25519MLKEM768",
		"secp256r1_mlkem768": "SecP256r1MLKEM768", "secp384r1_mlkem1024": "SecP384r1MLKEM1024",
		"mlkem768": "MLKEM768", "brainpoolP256r1": "brainpoolP256r1", "secP256k1": "secp256k1",
	}
	for windows, want := range groups {
		if got, _, found := GroupByName(windows); !found || got != want {
			t.Errorf("group %q = %q (found %v), want %q", windows, got, found, want)
		}
	}

	schemes := map[string]string{
		"RSAE-PSS/SHA256": "rsa_pss_rsae_sha256", "RSA/SHA256": "rsa_pkcs1_sha256", "RSA/SHA1": "rsa_pkcs1_sha1 (legacy)",
		"ECDSA/SHA384": "ecdsa_secp384r1_sha384", "ECDSA/SHA1": "ecdsa_sha1 (legacy)", "DSA/SHA1": "dsa_sha1 (legacy)",
	}
	for windows, want := range schemes {
		if got, _, found := SignatureSchemeByName(windows); !found || got != want {
			t.Errorf("signature scheme %q = %q (found %v), want %q", windows, got, found, want)
		}
	}

	name, id, primitives, found := CipherSuiteByName("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256_P256")
	if !found || name != "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256" || id != 0xC027 {
		t.Errorf("old Windows suite name: %q %#x %v", name, id, found)
	}
	if want := []string{"ECDHE", "RSA", "AES-128", "CBC", "SHA-256"}; !reflect.DeepEqual(primitives, want) {
		t.Errorf("primitives = %v, want %v", primitives, want)
	}
	if _, id, primitives, found := CipherSuiteByName("TLS_PSK_WITH_NULL_SHA256"); !found || id != 0x00B0 ||
		!reflect.DeepEqual(primitives, []string{"PSK", "NULL-cipher", "SHA-256"}) {
		t.Errorf("PSK suite: %#x %v %v", id, primitives, found)
	}
	if _, _, _, found := CipherSuiteByName("TLS_MADE_UP_SUITE"); found {
		t.Error("made-up suite found")
	}
}

// A name Windows does not know is ignored by Windows, so it must not be
// read as a real group (Enable-TlsEccCurve accepts any text).
func TestWindowsGroupByNameIsStrict(t *testing.T) {
	if _, _, found := WindowsGroupByName("X25519MLKEM768"); found {
		t.Error("X25519MLKEM768 (no underscore) was taken for a real Windows group")
	}
	if got, _, found := WindowsGroupByName("X25519_MLKEM768"); !found || got != "X25519MLKEM768" {
		t.Errorf("X25519_MLKEM768 = %q, %v", got, found)
	}
}
