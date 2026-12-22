package ike

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
)

// TestSummary checks the summary lines of an IKE report, and that the verdict
// on the classical key exchange agrees with them.
func TestSummary(t *testing.T) {
	pq := ikereport.AlgorithmReport{Name: "ML-KEM-768", Primitives: []string{"ML-KEM-768"}}
	yes, no := true, false
	accepting := func(required, preferred *bool, ikev1 bool) *ikereport.Report {
		return &ikereport.Report{IKEv2Supported: true, IKEv1Detected: ikev1, PostQuantumRequired: required, PostQuantumPreferred: preferred,
			KeyExchange: []ikereport.AlgorithmReport{ikereport.DescribeKeyExchange(20)}, PostQuantumKeyExchange: []ikereport.AlgorithmReport{pq}}
	}
	const ready, notReady = "Ready (certificate not checked)", "Key exchange not ready"
	cases := []struct {
		name                string
		report              *ikereport.Report
		keyExchange, status string
	}{
		{"required", accepting(&yes, nil, false), "PQ only (ML-KEM-768 required)", ready},
		{"required, with IKEv1", accepting(&yes, nil, true), "PQ with fallback (ML-KEM-768 required by IKEv2", ready},
		{"optional, and chosen", accepting(&no, &yes, false), "PQ with fallback (ML-KEM-768;", ready},
		{"optional, and not chosen", accepting(&no, &no, false), "Classical preferred (accepts ML-KEM-768,", notReady},
		{"optional, choice not known", accepting(&no, nil, false), "Unknown (accepts ML-KEM-768,", "Unknown"},
		{"not checked", accepting(nil, nil, false), "Unknown (accepts ML-KEM-768,", "Unknown"},
		{"IKEv2 without it", &ikereport.Report{IKEv2Supported: true}, "No PQ", notReady},
		{"IKEv1 only", &ikereport.Report{IKEv1Detected: true}, "No PQ", notReady},
		{"no answer", &ikereport.Report{}, "Unknown", "Unknown"},
	}
	for _, c := range cases {
		summary := Subject{}.Summary(&netreport.Server{IKE: c.report})
		if !strings.HasPrefix(summary.KeyExchange.String(), c.keyExchange) || summary.Status.String() != c.status {
			t.Errorf("%s: got %q / %q, want %q / %q", c.name, summary.KeyExchange.String(), summary.Status.String(), c.keyExchange, c.status)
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
