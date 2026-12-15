package ike

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// TestSummary checks the summary lines of an IKE report. A post-quantum
// exchange is never called "protected", because the scan cannot tell whether
// the server requires it.
func TestSummary(t *testing.T) {
	pq := ikereport.AlgorithmReport{Name: "ML-KEM-768", Primitives: []string{"ML-KEM-768"}}
	cases := []struct {
		name            string
		report          *ikereport.Report
		harvest, status string
	}{
		{"post-quantum accepted", &ikereport.Report{IKEv2Supported: true, PostQuantumKeyExchange: []ikereport.AlgorithmReport{pq}}, "partly protected", "not assessed"},
		{"IKEv2 without it", &ikereport.Report{IKEv2Supported: true}, "exposed", "not yet (no post-quantum"},
		{"IKEv1 only", &ikereport.Report{IKEv1Detected: true}, "exposed", "not yet (no post-quantum"},
		{"no answer", &ikereport.Report{}, "unknown", "unknown"},
	}
	for _, c := range cases {
		got := Subject{}.Summary(&netreport.Server{IKE: c.report})
		if !strings.HasPrefix(got.Harvest, c.harvest) || !strings.HasPrefix(got.Status, c.status) {
			t.Errorf("%s: got %q / %q, want %q / %q", c.name, got.Harvest, got.Status, c.harvest, c.status)
		}
	}
}

// TestService checks that port 4500 is named as NAT traversal, and that the
// protocol is taken to be IKE on both its ports.
func TestService(t *testing.T) {
	if got := (Subject{}).Service("4500"); !strings.Contains(got, "NAT traversal") {
		t.Errorf("service on 4500 = %q", got)
	}
	if got := (Subject{}).Service("500"); strings.Contains(got, "NAT") {
		t.Errorf("service on 500 = %q", got)
	}
	if ports := (Subject{}).UDPPorts(); len(ports) != 2 {
		t.Errorf("UDP ports = %v", ports)
	}
}
