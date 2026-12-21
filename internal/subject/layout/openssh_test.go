package layout

import (
	"strings"
	"testing"
)

// TestAlgorithmsLabel: the table is headed as symmetric only when it holds
// nothing else.
func TestAlgorithmsLabel(t *testing.T) {
	if got := AlgorithmsLabel(false); !strings.Contains(got, "Symmetric") {
		t.Errorf("label of ciphers and MACs alone = %q", got)
	}
	if got := AlgorithmsLabel(true); strings.Contains(got, "Symmetric") {
		t.Errorf("label with key exchange = %q", got)
	}
}
