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
