package goprog_test

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/goprog"
)

// sample is a Go program that uses TLS with the post-quantum default.
func sample() *hostreport.Report {
	return &hostreport.Report{GoPrograms: []hostreport.GoProgram{{
		Path: "/usr/bin/tool", GoVersion: "go1.25.3", UsesTLS: true,
		Primitives: []string{"Go-TLS-ML-KEM"},
	}}}
}

// TestPolicyHostMatches keeps the finder's copy of the policy's "host"
// name (it cannot import policy without a cycle) from drifting.
func TestPolicyHostMatches(t *testing.T) {
	if goprog.PolicyHost != policy.ProtocolHost {
		t.Errorf("finder uses %q, policy uses %q", goprog.PolicyHost, policy.ProtocolHost)
	}
}

// TestStacks checks the readiness part: Go with ML-KEM is ready, and the
// part names the file, so the in-use analysis can tell if it is running.
func TestStacks(t *testing.T) {
	parts := goprog.Finder{}.Stacks(sample())
	if len(parts) != 1 || parts[0].PostQuantum != hostreport.ReadyYes || parts[0].File != "/usr/bin/tool" {
		t.Fatalf("parts %+v", parts)
	}
	r := sample()
	r.GoPrograms[0].Primitives = nil
	if parts := (goprog.Finder{}).Stacks(r); parts[0].PostQuantum != hostreport.ReadyNo {
		t.Errorf("a program without ML-KEM is %q", parts[0].PostQuantum)
	}
}

// TestCrowd checks the limit and the wording the output relies on.
func TestCrowd(t *testing.T) {
	prefix, limit, plural := goprog.Finder{}.Crowd()
	if limit != 3 || plural != "Go programs" || !strings.HasPrefix("TLS: Go program x", prefix) {
		t.Errorf("crowd %q %d %q", prefix, limit, plural)
	}
}
