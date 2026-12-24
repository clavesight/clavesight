package schannel

import (
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	schannelsubject "github.com/clavesight/clavesight/internal/subject/schannel"
)

// The primitives given for a protocol version are ones the policy's coverage
// test knows: the TLS scan's, or those the subject says only SChannel has.
func TestPrimitivesAreKnown(t *testing.T) {
	known := append(tlsreport.AllPrimitives(), schannelsubject.AllPrimitives()...)
	for _, protocol := range protocolDefaults {
		for _, primitive := range protocol.primitives {
			if !slices.Contains(known, primitive) {
				t.Errorf("%s: %s is not in AllPrimitives", protocol.name, primitive)
			}
		}
	}
}
