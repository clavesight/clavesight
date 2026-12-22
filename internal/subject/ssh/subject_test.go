package ssh

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
)

// TestSummary checks the summary lines of an SSH report: no post-quantum
// key exchange, a hybrid one with classical ones as well, and a hybrid one
// on its own. The host keys decide the second line.
func TestSummary(t *testing.T) {
	hybrid := sshreport.AlgorithmReport{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519"}}
	classical := sshreport.AlgorithmReport{Name: "curve25519-sha256", Primitives: []string{"X25519"}}
	hostKey := sshreport.AlgorithmReport{Name: "ssh-ed25519", Primitives: []string{"Ed25519"}}
	cases := []struct {
		name                string
		kex                 []sshreport.AlgorithmReport
		keyExchange, status string
	}{
		{"classical only", []sshreport.AlgorithmReport{classical}, "No PQ", "Key exchange not ready"},
		{"hybrid and classical", []sshreport.AlgorithmReport{hybrid, classical}, "PQ with fallback", "Ready"},
		{"classical listed first", []sshreport.AlgorithmReport{classical, hybrid}, "PQ with fallback", "Ready"}, // the client's order decides
		{"hybrid only", []sshreport.AlgorithmReport{hybrid}, "PQ only", "Ready"},
		{"nothing read", nil, "Unknown", "Unknown"},
	}
	for _, c := range cases {
		report := &netreport.Server{SSH: &sshreport.Report{KeyExchange: c.kex, HostKeyAlgorithms: []sshreport.AlgorithmReport{hostKey}}}
		summary := Subject{}.Summary(report)
		if !strings.HasPrefix(summary.KeyExchange.String(), c.keyExchange) || !strings.HasPrefix(summary.Status.String(), c.status) {
			t.Errorf("%s: got %q / %q, want %q / %q", c.name, summary.KeyExchange.String(), summary.Status.String(), c.keyExchange, c.status)
		}
	}
}

// TestReadiness checks the readiness answer: yes with a post-quantum key
// exchange, no without, unknown when the list could not be read.
func TestReadiness(t *testing.T) {
	hybrid := sshreport.AlgorithmReport{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519"}}
	classical := sshreport.AlgorithmReport{Name: "curve25519-sha256", Primitives: []string{"X25519"}}
	for name, want := range map[string]struct {
		kex    []sshreport.AlgorithmReport
		answer string
	}{
		"yes":     {[]sshreport.AlgorithmReport{classical, hybrid}, "yes"},
		"no":      {[]sshreport.AlgorithmReport{classical}, "no"},
		"unknown": {nil, "unknown"},
	} {
		got := Subject{}.Readiness(&netreport.Server{SSH: &sshreport.Report{KeyExchange: want.kex}})
		if got.Answer != want.answer {
			t.Errorf("%s: answer = %q (%s), want %q", name, got.Answer, got.Why, want.answer)
		}
	}
}
