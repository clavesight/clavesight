package subject

import "testing"

// TestTLSAssets: only TLS 1.3 has the post-quantum algorithms.
func TestTLSAssets(t *testing.T) {
	allowed := []Algorithm{{Name: "X25519MLKEM768", Primitives: []string{"X25519", "ML-KEM-768"}}, {Name: "X25519Kyber768Draft00", Primitives: []string{"X25519", "Kyber-draft"}},
		{Name: "x25519", Primitives: []string{"X25519"}}, {Name: "mldsa65", Primitives: []string{"ML-DSA-65"}}, {Name: "rsa_pss_rsae_sha256", Primitives: []string{"RSA"}}}
	for version, want := range map[string]int{"TLS 1.3": 5, "TLS 1.2": 2, "TLS 1.0": 2} {
		got := TLSAssets(version, allowed)
		if len(got) != want {
			t.Errorf("%s: %+v", version, got)
		}
		if version != "TLS 1.3" && got[0].(Algorithm).Name != "x25519" {
			t.Errorf("%s starts with %+v", version, got[0])
		}
	}
}
