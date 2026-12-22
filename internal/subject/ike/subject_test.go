package ike

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// TestSummary checks the summary lines of an IKE report. A server is
// "protected" only if it requires ML-KEM and does not allow IKEv1.
func TestSummary(t *testing.T) {
	pq := ikereport.AlgorithmReport{Name: "ML-KEM-768", Primitives: []string{"ML-KEM-768"}}
	yes, no := true, false
	accepting := func(required *bool, ikev1 bool) *ikereport.Report {
		return &ikereport.Report{IKEv2Supported: true, IKEv1Detected: ikev1, PostQuantumRequired: required,
			PostQuantumKeyExchange: []ikereport.AlgorithmReport{pq}}
	}
	cases := []struct {
		name            string
		report          *ikereport.Report
		harvest, status string
	}{
		{"required", accepting(&yes, false), "protected (ML-KEM-768 required)", "not assessed"},
		{"required, with IKEv1", accepting(&yes, true), "partly protected (ML-KEM-768 required by IKEv2", "not assessed"},
		{"optional", accepting(&no, false), "partly protected (ML-KEM-768; optional", "not assessed"},
		{"not checked", accepting(nil, false), "partly protected (ML-KEM-768; not known", "not assessed"},
		{"IKEv2 without it", &ikereport.Report{IKEv2Supported: true}, "exposed", "not yet"},
		{"IKEv1 only", &ikereport.Report{IKEv1Detected: true}, "exposed", "not yet"},
		{"no answer", &ikereport.Report{}, "unknown", "unknown"},
	}
	for _, c := range cases {
		summary := Subject{}.Summary(&netreport.Server{IKE: c.report})
		if !strings.HasPrefix(summary.Harvest.String(), c.harvest) || !strings.HasPrefix(summary.Status.String(), c.status) {
			t.Errorf("%s: got %q / %q, want %q / %q", c.name, summary.Harvest.String(), summary.Status.String(), c.harvest, c.status)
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
