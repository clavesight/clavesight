package cbom

import (
	"github.com/clavesight/clavesight/internal/subject/list"
	"github.com/clavesight/clavesight/internal/subject/vnc"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
)

// A VNC server that offers TLS must have both parts in its CBOM.
func TestVNCWithTLSHasBoth(t *testing.T) {
	report := &netreport.Server{
		Protocol: vnc.Name,
		TLS:      tlsscan.NewTLS13Report("", true),
		VNC: &vncreport.Report{ProtocolVersion: "3.8", SecurityTypes: []vncreport.TypeReport{
			{ID: 5, Name: "RSA-AES", KeyBits: 3072, Primitives: []string{"RSA", "RSA-3072"}},
		}},
	}

	found := map[string]bool{}
	for _, component := range Build(list.All(), report).Components {
		found[component.BOMRef] = true
	}
	for _, ref := range []string{"protocol:VNC", "algorithm:vnc:RSA-3072 (VNC RSA-AES)", "protocol:TLS 1.3"} {
		if !found[ref] {
			t.Errorf("%s is missing: %v", ref, found)
		}
	}
}
