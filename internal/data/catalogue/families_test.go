package catalogue

import (
	"slices"
	"testing"
)

// TestCovers: a family covers its algorithms and their sizes, an algorithm its
// sizes, and neither anything else.
func TestCovers(t *testing.T) {
	for _, c := range []struct {
		name, primitive string
		want            bool
	}{
		{Lattice, "ML-KEM-768", true}, {Lattice, "ML-DSA-65", true}, {Lattice, SNTRUP761, true}, {Lattice, "Kyber-draft", true},
		{Lattice, "SLH-DSA-SHA2-128s", false}, {Lattice, "X25519", false}, {Lattice, "OpenSSL-3.5-or-later", false},
		{HashBased, "SLH-DSA-SHA2-128s", true}, {HashBased, "ML-DSA-65", false}, {HashBased, "SHA-256", false},
		{MLKEM, "ML-KEM-1024", true}, {MLKEM, "ML-DSA-65", false},
		{"ML-KEM-768", "ML-KEM-768", true}, {"ML-KEM-768", "ML-KEM-1024", false},
	} {
		if got := Covers(c.name, c.primitive); got != c.want {
			t.Errorf("Covers(%q, %q) = %v", c.name, c.primitive, got)
		}
	}
}

// TestEveryAlgorithmHasAFamily: a new algorithm must be put in a family too,
// or "do not trust lattice" would leave it out.
func TestEveryAlgorithmHasAFamily(t *testing.T) {
	names := slices.Concat(kems, drafts)
	for _, name := range signatures {
		names = append(names, name+"-example")
	}
	for _, primitive := range names {
		if !slices.ContainsFunc(Families(), func(family string) bool { return Covers(family, primitive) }) {
			t.Errorf("%s is in no family: add it to families", primitive)
		}
		if !slices.Contains(drafts, primitive) && !slices.ContainsFunc(Algorithms(), func(name string) bool { return Covers(name, primitive) }) {
			t.Errorf("%s is not covered by any of Algorithms()", primitive)
		}
	}
}

// TestRestsOnNamesRealPrimitives: every entry is a primitive that software can
// be given, and rests on key exchanges that count.
func TestRestsOnNamesRealPrimitives(t *testing.T) {
	known := append(AllPrimitives(), SSHClientPQ)
	for primitive, algorithms := range restsOn {
		if !slices.Contains(known, primitive) {
			t.Errorf("restsOn has %q, which no software is given", primitive)
		}
		if len(algorithms) == 0 || slices.ContainsFunc(algorithms, func(a string) bool { return !IsKEM(a) }) {
			t.Errorf("restsOn[%q] = %v, want post-quantum key exchanges", primitive, algorithms)
		}
	}
}

func TestSSHKeyExchangesOf(t *testing.T) {
	if got := SSHKeyExchangesOf([]string{MLKEM}); !slices.Equal(got, []string{"ML-KEM-768"}) {
		t.Errorf("ML-KEM gives %v", got)
	}
	if got := SSHKeyExchangesOf([]string{MLKEM, SNTRUP761}); !slices.Equal(got, SSHDefault) {
		t.Errorf("both give %v", got)
	}
}
