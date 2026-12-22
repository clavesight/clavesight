package subject

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
)

// TestDecide checks the summary lines for what is trusted, not trusted and
// classical, in every mixture.
func TestDecide(t *testing.T) {
	hybrid, sntrup, classical := []string{"X25519", "ML-KEM-768"}, []string{"sntrup761", "X25519"}, []string{"X25519"}
	noMLKEM := judgement.NewTrust([]policyinfo.Untrusted{{Name: "ML-KEM", Reason: "weak"}})
	for _, c := range []struct {
		name    string
		trust   judgement.Trust
		offered map[string][]string
		harvest string
	}{
		{"all trusted", judgement.Trust{}, map[string][]string{"hybrid": hybrid}, "protected (hybrid)"},
		{"all trusted, and classical", judgement.Trust{}, map[string][]string{"hybrid": hybrid, "old": classical}, "partly protected (offers hybrid; still accepts older key exchange)"},
		{"one trusted, one not", noMLKEM, map[string][]string{"hybrid": hybrid, "sntrup": sntrup}, "partly protected (offers sntrup; still accepts hybrid (not trusted by the policy file: weak))"},
		{"one of each", noMLKEM, map[string][]string{"hybrid": hybrid, "sntrup": sntrup, "old": classical}, "partly protected (offers sntrup; still accepts older key exchange and hybrid (not trusted by the policy file: weak))"},
	} {
		keys := CountKeyExchanges(c.trust)
		for name, primitives := range c.offered {
			keys.Add(name, primitives)
			keys.Add(name, primitives) // listed once
		}
		if got := Decide(keys, CountSignatures(c.trust), "Host key").Harvest.String(); got != c.harvest {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.harvest)
		}
	}
}

// TestTallyReasons: each reason is given once, with the algorithms it is for,
// and the plain reason only when nothing was refused.
func TestTallyReasons(t *testing.T) {
	trust := judgement.NewTrust([]policyinfo.Untrusted{{Name: "ML-KEM", Reason: "weak"}, {Name: "sntrup761", Reason: "not a standard"}})
	keys := CountKeyExchanges(trust)
	keys.Add("x25519", []string{"X25519"})
	if got := keys.Without("none offered"); got != "none offered" {
		t.Errorf("got %q", got)
	}
	keys.Add("a", []string{"ML-KEM-768"})
	keys.Add("s", []string{"sntrup761"})
	keys.Add("b", []string{"ML-KEM-1024"})
	want := "a, b are not trusted by the policy file: weak; s is not trusted by the policy file: not a standard"
	if got := keys.Without("none offered"); got != want || keys.Any() || !keys.Classical {
		t.Errorf("got %q (any %v)", got, keys.Any())
	}
}

// TestProofUntrusted: a certificate that is not trusted is not post-quantum,
// and the line says why.
func TestProofUntrusted(t *testing.T) {
	trust := judgement.NewTrust([]policyinfo.Untrusted{{Name: "ML-DSA", Reason: "weak"}})
	kinds := CountSignatures(trust)
	kinds.Add("mldsa65", []string{"ML-DSA-65"})
	if got := Proof(kinds).String(); got != "not post-quantum (mldsa65 is not trusted by the policy file: weak)" {
		t.Errorf("got %q", got)
	}
	kinds.Add("slhdsa", []string{"SLH-DSA-SHA2-192s"})
	if got := Proof(kinds).State; got != judgement.ProofBoth {
		t.Errorf("got %q", got)
	}
}
