package ssh

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/subject"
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

// TestVersion: anything but a whole banner is taken for version 2.0.
func TestVersion(t *testing.T) {
	for banner, want := range map[string]string{
		"SSH-2.0-OpenSSH_10.0": "2.0", "SSH-1.99-Cisco-1.25": "1.99", "SSH-1.5": "1.5",
		"": "2.0", "SSH": "2.0", "SSH-": "2.0", "SSH--x": "2.0", "FTP-9-x": "2.0",
	} {
		if got := Version(banner); got != want {
			t.Errorf("%q: %q, want %q", banner, got, want)
		}
	}
}

// TestOneDirectionOnly: the CBOM says which way an algorithm is offered, if
// only one.
func TestOneDirectionOnly(t *testing.T) {
	both := sshreport.AlgorithmReport{Name: "x", Description: "words"}
	one := both
	one.Direction = "client to server only"
	_, properties := SymmetricAssets([]sshreport.AlgorithmReport{both, one}, []sshreport.AlgorithmReport{both, one}, []sshreport.AlgorithmReport{both, one})
	want := []subject.Property{
		{Name: "clavesight:ssh-encryption-direction", Value: "x: client to server only"},
		{Name: "clavesight:ssh-mac-direction", Value: "x: client to server only"},
		{Name: "clavesight:ssh-compression", Value: "x: words"},
		{Name: "clavesight:ssh-compression", Value: "x: words (client to server only)"},
	}
	if !slices.Equal(properties, want) {
		t.Errorf("properties %q", properties)
	}
}

// TestRefusedSummary: a server that turned the scan away is said to have done so.
func TestRefusedSummary(t *testing.T) {
	report := &netreport.Server{SSH: &sshreport.Report{Problems: []string{sshreport.RefusedProblem + " (\"Not allowed at this time\"). Wait."}}}
	if got := (Subject{}).Summary(report).KeyExchange; got.State != judgement.Unknown || !strings.HasPrefix(got.Reason, "the server refused the connection") {
		t.Errorf("%+v", got)
	}
}
