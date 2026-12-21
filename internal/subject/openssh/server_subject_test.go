package openssh

import "testing"

// TestAddToVerdict: a reason goes inside the verdict's brackets, or in new ones.
func TestAddToVerdict(t *testing.T) {
	for verdict, want := range map[string]string{
		"non-compliant (Ed25519: quantum-vulnerable)": "non-compliant (Ed25519: quantum-vulnerable; not offered)",
		"recommended": "recommended (not offered)",
	} {
		if got := addToVerdict(verdict, "not offered"); got != want {
			t.Errorf("addToVerdict(%q) = %q, want %q", verdict, got, want)
		}
	}
}
