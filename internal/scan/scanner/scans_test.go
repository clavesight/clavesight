package scanner

import (
	"testing"

	"github.com/clavesight/clavesight/internal/subject"
)

// TestEveryProtocolIsScanned: a protocol whose scan was left out of the table would
// stop the program when it is met. One that is in it must not scan itself as well,
// or there would be two scans and only one in use.
func TestEveryProtocolIsScanned(t *testing.T) {
	known := map[string]bool{}
	for _, protocol := range subjects.Scannables() {
		name := protocol.Protocol()
		known[name] = true
		if scanningOf(protocol) == nil {
			t.Errorf("nothing scans %s: add it to scans", name)
		}
		if _, itself := protocol.(subject.Scanning); itself && scans[name] != nil {
			t.Errorf("%s scans itself and is in scans too", name)
		}
	}
	for name := range scans {
		if !known[name] {
			t.Errorf("scans has %q, which no subject has as its protocol", name)
		}
	}
}
