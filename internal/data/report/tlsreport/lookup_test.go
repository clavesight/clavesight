package tlsreport

import (
	"strings"
	"testing"
)

func TestLookups(t *testing.T) {
	groups := map[string]string{
		"X25519": "x25519", "secp256r1": "secp256r1 (P-256)", "x25519_mlkem768": "X25519MLKEM768",
		"SecP384r1MLKEM1024": "SecP384r1MLKEM1024", "ffdhe2048": "ffdhe2048", "P-384": "secp384r1 (P-384)",
	}
	for name, want := range groups {
		if got, primitives, found := GroupByName(name); !found || got != want || len(primitives) == 0 {
			t.Errorf("GroupByName(%q) = %q %v %v", name, got, primitives, found)
		}
	}
	if _, _, found := GroupByName("brainpool-nonsense"); found {
		t.Error("unknown group found")
	}

	schemes := map[string]string{
		"ECDSA+SHA256": "ecdsa_secp256r1_sha256", "RSA+SHA224": "rsa_pkcs1_sha224 (legacy)",
		"rsa_pss_rsae_sha384": "rsa_pss_rsae_sha384", "mldsa65": "mldsa65", "ed25519": "ed25519", "ECDSA+SHA1": "ecdsa_sha1 (legacy)",
	}
	for name, want := range schemes {
		if got, _, found := SignatureSchemeByName(name); !found || got != want {
			t.Errorf("SignatureSchemeByName(%q) = %q %v", name, got, found)
		}
	}

	names, primitives := VersionsBetween("TLSv1.2", "TLSv1.3")
	if strings.Join(names, ",") != "TLS 1.2,TLS 1.3" || primitives[0][0] != "TLS-1.2" {
		t.Errorf("VersionsBetween: %v %v", names, primitives)
	}
	if names, _ := VersionsBetween("TLSv1", ""); len(names) != 4 {
		t.Errorf("VersionsBetween(TLSv1, none): %v", names)
	}
}

// TestEverySuiteIsFoundByName: Windows' settings name suites, so a suite that
// its name does not find would not be judged. That includes the anonymous ones,
// whose names have small letters.
func TestEverySuiteIsFoundByName(t *testing.T) {
	for _, suites := range [][]CipherSuiteInfo{LegacyCipherSuites, TLS13CipherSuites, PSKCipherSuites} {
		for _, suite := range suites {
			for _, name := range []string{suite.Name, strings.ToUpper(suite.Name), " " + suite.Name + "_P256"} {
				canonical, id, primitives, found := CipherSuiteByName(name)
				if !found || canonical != suite.Name || id != suite.ID || len(primitives) == 0 {
					t.Errorf("%q: %q %#x %v %v", name, canonical, id, primitives, found)
				}
			}
		}
	}
}
