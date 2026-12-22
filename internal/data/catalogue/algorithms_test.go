package catalogue

import "testing"

func TestWhichArePostQuantum(t *testing.T) {
	tests := []struct {
		primitive     string
		kem, orDrafts bool
	}{
		{"ML-KEM-512", true, true},
		{"ML-KEM-768", true, true},
		{"ML-KEM-1024", true, true},
		{"sntrup761", true, true},
		{"Kyber-draft", false, true},
		{"Pre-standard-ML-KEM", false, true},
		{"X25519", false, false},
		{"ML-DSA-65", false, false}, // post-quantum, but a signature
		{"", false, false},
	}
	for _, test := range tests {
		if got := IsKEM(test.primitive); got != test.kem {
			t.Errorf("IsKEM(%q) = %v", test.primitive, got)
		}
		if got := IsKEMOrDraft(test.primitive); got != test.orDrafts {
			t.Errorf("IsKEMOrDraft(%q) = %v", test.primitive, got)
		}
	}
	if !HasKEM([]string{"X25519", "ML-KEM-768"}) || HasKEM([]string{"X25519"}) || HasKEM(nil) {
		t.Error("HasKEM is wrong for a list")
	}
}

func TestNamesKEM(t *testing.T) {
	for name, want := range map[string]bool{
		"X25519MLKEM768": true, "GROUP-X25519-MLKEM768": true, "x25519_mlkem768": true, "mlkem768x25519-sha256": true,
		"sntrup761x25519-sha512@openssh.com": true, "x25519/ML-KEM-768": true,
		"X25519": false, "P-256": false, "X25519Kyber768Draft00": false, "": false,
	} {
		if NamesKEM(name) != want {
			t.Errorf("NamesKEM(%q) is not %v", name, want)
		}
	}
}

func TestSignatures(t *testing.T) {
	if !HasSignature([]string{"ML-DSA-65"}) || !HasSignature([]string{"SHA-256", "SLH-DSA-SHA2-128s"}) || HasSignature([]string{"RSA", "ML-KEM-768"}) || HasSignature(nil) {
		t.Error("HasSignature is wrong")
	}
}
