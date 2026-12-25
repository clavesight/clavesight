package sshreport

import (
	"slices"
	"testing"
)

// TestBestFirstKnowsEveryName: every name the tables know has a place in
// BestFirst, so a new table entry is not left out of the order by mistake.
// "none" is the one name left out on purpose (see bestFirstCipher).
func TestBestFirstKnowsEveryName(t *testing.T) {
	order := BestFirst()
	for _, name := range AllAlgorithmNames() {
		if name != "none" && !slices.Contains(order, name) {
			t.Errorf("%q has no place in BestFirst", name)
		}
	}
	if slices.Contains(order, "none") {
		t.Error(`"none" should have no place in BestFirst`)
	}
}

// TestBestFirstHasEachNameOnce: a name listed twice would have two places,
// and the policy would use the first, which may be in the wrong kind.
func TestBestFirstHasEachNameOnce(t *testing.T) {
	seen := map[string]bool{}
	for _, name := range BestFirst() {
		if seen[name] {
			t.Errorf("%q is listed twice", name)
		}
		seen[name] = true
	}
}

// TestMLDSAKeyType: the post-quantum host key type has its certificate name
// (without "-v01@openssh.com") and its answer is the ML-DSA half's. Go's own types have a
// third form.
func TestMLDSAKeyType(t *testing.T) {
	for name, want := range map[string]string{"ssh-mldsa44-ed25519": "ML-DSA-44", "ssh-mldsa44-ed25519-cert": "ML-DSA-44",
		"ssh-mldsa-44": "ML-DSA-44", "ssh-mldsa-65": "ML-DSA-65", "ssh-mldsa-87-cert-v01@golang.org": "ML-DSA-87"} {
		if got := HostKeyAlgorithmPrimitives(name); len(got) != 1 || got[0] != want {
			t.Errorf("primitives of %q = %v", name, got)
		}
		if !slices.Contains(AllAlgorithmNames(), name) {
			t.Errorf("%q is not among the algorithm names", name)
		}
	}
}
