package cryptopolicy_test

import (
	"testing"

	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject/cryptopolicy"
)

// The subject keeps its own copies of the policy's rule names (it may not
// import policy); this fails if they ever drift apart.
func TestPolicyNamesMatch(t *testing.T) {
	if cryptopolicy.PolicyTLS != policy.ProtocolTLS || cryptopolicy.PolicySSH != policy.ProtocolSSH {
		t.Errorf("subject uses %q and %q, policy uses %q and %q",
			cryptopolicy.PolicyTLS, cryptopolicy.PolicySSH, policy.ProtocolTLS, policy.ProtocolSSH)
	}
}
