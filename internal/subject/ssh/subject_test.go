package ssh

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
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

// TestNoneCipher: "none" in the list of ciphers is a way to connect with no
// encryption, for a server and for a client. The client's order decides, so
// one that puts classical key exchange first says so.
func TestNoneCipher(t *testing.T) {
	hybrid := sshreport.AlgorithmReport{Name: "mlkem768x25519-sha256", Primitives: []string{"ML-KEM-768", "X25519"}}
	classical := sshreport.AlgorithmReport{Name: "curve25519-sha256", Primitives: []string{"X25519"}}
	cipher := func(name string) sshreport.AlgorithmReport {
		return sshreport.AlgorithmReport{Name: name, Primitives: sshreport.CipherPrimitives(name)}
	}
	for _, c := range []struct {
		name           string
		kex            []sshreport.AlgorithmReport
		ciphers        []sshreport.AlgorithmReport
		server, client string
	}{
		{"AES only", []sshreport.AlgorithmReport{hybrid}, []sshreport.AlgorithmReport{cipher("aes256-ctr")}, judgement.PQOnly, judgement.PQOnly},
		{"none as well", []sshreport.AlgorithmReport{hybrid}, []sshreport.AlgorithmReport{cipher("aes256-ctr"), cipher("none")}, judgement.EncryptionOptional, judgement.EncryptionOptional},
		{"none, and no post-quantum", []sshreport.AlgorithmReport{classical}, []sshreport.AlgorithmReport{cipher("none")}, judgement.NoPQ, judgement.NoPQ},
		{"classical first", []sshreport.AlgorithmReport{classical, hybrid}, []sshreport.AlgorithmReport{cipher("aes256-ctr")}, judgement.PQWithFallback, judgement.ClassicalPreferred},
	} {
		server := Subject{}.Summary(&netreport.Server{SSH: &sshreport.Report{KeyExchange: c.kex, Encryption: c.ciphers}}).KeyExchange.State
		client := ClientSubject{}.Summary(&netreport.Client{SSH: &sshreport.ClientReport{KeyExchange: c.kex, Encryption: c.ciphers}}).KeyExchange.State
		if server != c.server || client != c.client {
			t.Errorf("%s: server %q, client %q, want %q and %q", c.name, server, client, c.server, c.client)
		}
	}
}
