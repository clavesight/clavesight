package policy

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestTwoBuiltInPolicies: there are two built-in policies because there are
// two questions to answer: what is good today, and what comes next. If you are
// here because you added a third, read the top of builtin.go first: whatever
// it is for belongs in one of the two, or in a user's own policy file.
func TestTwoBuiltInPolicies(t *testing.T) {
	if len(BuiltInNames) != 2 {
		t.Errorf("there are %d built-in policies, and there should only ever be two: %q", len(BuiltInNames), BuiltInNames)
	}
}

// soundKeys are classical keys and signatures of a size that is sound today.
var soundKeys = [][]string{
	{"RSA", "RSA-2048"}, {"RSA", "RSA-4096"}, {"RSA", "RSA-PSS", "SHA-256"}, {"ECDSA", "P-256"},
	{"ECDSA", "P-384", "SHA-384"}, {"ECDSA", "brainpoolP256r1"}, {"Ed25519"}, {"Ed448"},
}

// certificateUses are the places a certificate can have in a chain. SSH host
// keys are the first of them.
var certificateUses = []string{UseEndEntity, UseCertificateAuthority, UseCertificateAuthorityIntermediate, UseCertificateAuthorityRoot}

// TestClassicalCertificates is the difference between the two policies: a sound
// classical certificate is compliant, though not preferred, in the standard
// one, and non-compliant in the strict one. Weak ones, and the keys that sign
// software, fail in both, and nothing else differs.
func TestClassicalCertificates(t *testing.T) {
	standard, strict := BuiltIn(Standard, list.All()), BuiltIn(Strict, list.All())
	for _, use := range certificateUses {
		for _, primitives := range soundKeys {
			got := standard.ClassifyAs(ProtocolTLS, use, "x", primitives)
			if got.Classification != NotPreferred || !strings.Contains(got.Reason(), judgement.ClassicalCertificateReason) {
				t.Errorf("standard, %s, %v: %+v", use, primitives, got)
			}
			if got := strict.ClassifyAs(ProtocolTLS, use, "x", primitives); got.Classification != NonCompliant {
				t.Errorf("strict, %s, %v: %+v", use, primitives, got)
			}
		}
		for _, primitives := range [][]string{{"RSA", "RSA-1024"}, {"RSA", "RSA-2048", "SHA-1"}, {"DSA"}, {"ECDSA", "P-192"}} {
			for _, p := range []*Policy{standard, strict} {
				if got := p.ClassifyAs(ProtocolTLS, use, "x", primitives); got.Classification != NonCompliant {
					t.Errorf("%s, %s, %v: %+v", p.Name, use, primitives, got)
				}
			}
		}
	}
	for _, use := range []string{"", UseKeyExchange, UseClassicalFallback, UseHybridClassical, UseSoftwareSigning, UseStrongMAC, UseWeakMAC} {
		for _, name := range standard.PrimitiveNames() {
			a, b := standard.ClassifyAs(ProtocolTLS, use, "x", []string{name}), strict.ClassifyAs(ProtocolTLS, use, "x", []string{name})
			if a.Classification != b.Classification {
				t.Errorf("%s as %q: standard says %s and strict says %s", name, use, a.Classification, b.Classification)
			}
		}
	}
	if !standard.Trust().AllowsClassicalCertificates() || strict.Trust().AllowsClassicalCertificates() {
		t.Error("the readiness answers should allow classical certificates under the standard policy only")
	}
}

// TestExtends: a file can build on either policy, has its certificate setting
// unless it gives its own, and is told what to write if it gets this wrong.
func TestExtends(t *testing.T) {
	for _, c := range []struct {
		text    string
		allowed bool
		says    string // the error
	}{
		{`"extends": "standard"`, true, ""},
		{`"extends": "strict"`, false, ""},
		{`"extends": "strict", "readiness": {"classical_certificates": "allowed"}`, true, ""},
		{`"extends": "standard", "readiness": {"classical_certificates": "refused"}`, false, ""},
		{`"primitives": {}`, false, ""},
		{`"extends": "cnsa"`, false, `"extends" is "cnsa": it can be standard or strict`},
		{`"extends_default": true`, false, `is now "extends"`},
		{`"readiness": {"classical_certificates": "maybe"}`, false, `it can be "allowed" or "refused"`},
	} {
		p, err := loadText(t, `{"name": "t", `+c.text+`}`)
		if c.says != "" {
			if err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("%s: got error %v", c.text, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Trust().AllowsClassicalCertificates(); got != c.allowed {
			t.Errorf("%s: classical certificates allowed is %v", c.text, got)
		}
	}
}

// TestGeneralRuleReachesCertificates: a rule in a file for a primitive
// everywhere is not undone by the standard policy's rule for certificates.
func TestGeneralRuleReachesCertificates(t *testing.T) {
	p, err := loadText(t, `{"name": "t", "extends": "standard", "primitives": {"RSA-2048": {"classification": "non-compliant", "reason": "ours"}}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, use := range certificateUses {
		if got := p.ClassifyAs(ProtocolTLS, use, "x", []string{"RSA", "RSA-2048"}); got.Classification != NonCompliant {
			t.Errorf("%s: %+v", use, got)
		}
	}
}
