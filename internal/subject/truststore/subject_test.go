package truststore

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/trustreport"
)

// TestPresent has a machine with only one of the things the section shows: each
// alone is enough for it to appear.
func TestPresent(t *testing.T) {
	if (Subject{}).Present(&hostreport.Report{}) {
		t.Error("nothing: present")
	}
	for name, report := range map[string]*hostreport.Report{
		"trust stores": {TrustStores: []trustreport.Store{{}}},
		"refused CAs":  {RefusedCAs: []trustreport.RefusedCAs{{}}},
	} {
		if !(Subject{}).Present(report) {
			t.Errorf("only %s: not present", name)
		}
	}
}
