package ikereport

import (
	"slices"
	"testing"
)

func TestRequiresPostQuantum(t *testing.T) {
	yes, no := true, false
	for _, test := range []struct {
		seen *bool
		want bool
	}{{&yes, true}, {&no, false}, {nil, false}} {
		if got := (&Report{PostQuantumRequired: test.seen}).RequiresPostQuantum(); got != test.want {
			t.Errorf("%v, want %v", got, test.want)
		}
	}
}

// TestAlgorithms looks algorithms up by number and key length.
func TestAlgorithms(t *testing.T) {
	list := []Algorithm{{ID: 12, KeyBits: 128, Name: "a"}, {ID: 12, KeyBits: 256, Name: "b"}}
	if got, found := FindAlgorithm(list, 12, 256); !found || got.Name != "b" {
		t.Errorf("AES-256: %+v %v", got, found)
	}
	for _, wrong := range [][2]uint16{{12, 192}, {13, 128}} {
		if got, found := FindAlgorithm(list, wrong[0], wrong[1]); found {
			t.Errorf("%v: %+v", wrong, got)
		}
	}
	if got := DescribeKeyExchange(9999); got.Name != "unknown (ID 9999)" || len(got.Primitives) != 0 {
		t.Errorf("an unknown number: %+v", got)
	}
	known := DescribeKeyExchange(31)
	if len(known.Primitives) == 0 || !slices.Contains(AllAlgorithmNames(), known.Name) {
		t.Errorf("group 31: %+v", known)
	}
}
