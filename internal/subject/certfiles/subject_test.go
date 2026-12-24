package certfiles

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/certreport"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
)

// TestPresent has a machine with only one of the things the section shows: each
// alone is enough for it to appear.
func TestPresent(t *testing.T) {
	if (Subject{}).Present(&hostreport.Report{}) {
		t.Error("nothing: present")
	}
	for name, report := range map[string]*hostreport.Report{
		"certificate files":     {CertificateFiles: []certreport.CertificateFile{{}}},
		"files left out":        {FilesLeftOut: []certreport.FilesLeftOut{{}}},
		"key files":             {KeyFiles: []certreport.KeyFile{{}}},
		"store certificates":    {StoreCertificates: []certreport.CertificateFile{{}}},
		"certificates left out": {StoreCertificatesLeftOut: []certreport.StoreLeftOut{{}}},
	} {
		if !(Subject{}).Present(report) {
			t.Errorf("only %s: not present", name)
		}
	}
}
