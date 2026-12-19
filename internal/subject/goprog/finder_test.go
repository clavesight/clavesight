package goprog_test

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/subject/goprog"
)

// sample is a Go program that uses TLS with the post-quantum default.
func sample() *hostreport.Report {
	return &hostreport.Report{GoPrograms: []hostreport.GoProgram{{
		Path: "/usr/bin/tool", GoVersion: "go1.25.3", UsesTLS: true,
		Primitives: []string{"Go-TLS-ML-KEM"},
	}}}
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

// The reason for a program that is not ready says which of the two cases it
// is, as they are put right in different ways.
func TestNotReadyReason(t *testing.T) {
	for _, test := range []struct{ version, reason, fix string }{
		{"go1.22.1", "built with Go 1.22.1, which has no ML-KEM", hostreport.FixSoftware},
		{"go1.23.4", "built with Go 1.23.4, which has no ML-KEM", hostreport.FixSoftware},
		{"go1.25.3 X:boringcrypto", "built with Go 1.25.3, with ML-KEM switched off", hostreport.FixSettings},
		{"devel +0123abc", "offers no post-quantum key exchange by default", ""},
		{"", "offers no post-quantum key exchange by default", ""},
	} {
		report := sample()
		report.GoPrograms[0].GoVersion = test.version
		report.GoPrograms[0].Primitives = []string{"Go-TLS-no-post-quantum"}
		part := goprog.Finder{}.Stacks(report)[0]
		if part.PostQuantum != hostreport.ReadyNo || part.Why != test.reason || part.Fix != test.fix {
			t.Errorf("%q: %q, fix %q", test.version, part.Why, part.Fix)
		}
	}
}

// TestCrowd checks the limit and the wording the output relies on.
func TestCrowd(t *testing.T) {
	prefix, limit, plural := goprog.Finder{}.Crowd()
	if limit != 3 || plural != "Go programs" || !strings.HasPrefix("TLS: Go program x", prefix) {
		t.Errorf("crowd %q %d %q", prefix, limit, plural)
	}
}
