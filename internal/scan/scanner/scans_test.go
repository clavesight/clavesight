package scanner

import "testing"

// TestEveryProtocolIsScanned: a protocol whose scan was left out of the table would
// stop the program when it is met.
func TestEveryProtocolIsScanned(t *testing.T) {
	known := map[string]bool{}
	for _, protocol := range subjects.Scannables() {
		name := protocol.Protocol()
		known[name] = true
		if scans[name] == nil {
			t.Errorf("nothing scans %s: add it to scans", name)
		}
	}
	for name := range scans {
		if !known[name] {
			t.Errorf("scans has %q, which no subject has as its protocol", name)
		}
	}
}
