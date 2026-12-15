package truststore_test

import (
	"testing"

	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/truststore"
)

// The subject keeps its own copies of the policy's rule names (it may not
// import policy); this fails if they ever drift apart.
func TestPolicyNamesMatch(t *testing.T) {
	if truststore.PolicyTLS != policy.ProtocolTLS || subject.UseCertificateAuthorityRoot != policy.UseCertificateAuthorityRoot {
		t.Errorf("subject uses %q and %q, policy uses %q and %q",
			truststore.PolicyTLS, subject.UseCertificateAuthorityRoot, policy.ProtocolTLS, policy.UseCertificateAuthorityRoot)
	}
}
