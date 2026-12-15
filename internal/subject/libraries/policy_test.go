package libraries_test

import (
	"testing"

	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/libraries"
)

// The finder keeps its own copy of the policy's rule name (it may not
// import policy); this fails if they ever drift apart.
func TestPolicyNameMatches(t *testing.T) {
	if libraries.PolicyHost != policy.ProtocolHost {
		t.Errorf("finder uses %q, policy uses %q", libraries.PolicyHost, policy.ProtocolHost)
	}
}
