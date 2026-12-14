package pqc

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
