package judgement

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
)

var hybrid, sntrup, classical = []string{"X25519", "ML-KEM-768"}, []string{"sntrup761", "X25519"}, []string{"X25519"}

// TestTrustNothingTakenAway: the zero value is Clavesight's own standard.
func TestTrustNothingTakenAway(t *testing.T) {
	var trust Trust
	if trust.Stricter() || len(trust.DoNotTrust()) != 0 {
		t.Error("the zero Trust takes something away")
	}
	if !trust.HasKEM(hybrid) || !trust.HasKEM(sntrup) || trust.HasKEM(classical) || trust.HasKEM([]string{"Kyber-draft"}) {
		t.Error("the zero Trust does not follow the catalogue for key exchange")
	}
	if !trust.HasSignature([]string{"ML-DSA-65"}) || trust.HasSignature([]string{"ECDSA", "P-256"}) {
		t.Error("the zero Trust does not follow the catalogue for signatures")
	}
	if _, refused := trust.Refusal(hybrid); refused {
		t.Error("the zero Trust refuses something")
	}
}

func TestTrustTakesAway(t *testing.T) {
	trust := NewTrust([]policyinfo.Untrusted{{Name: "lattice", Reason: "broken"}})
	if trust.HasKEM(hybrid) || trust.HasKEM(sntrup) || trust.HasSignature([]string{"ML-DSA-65"}) {
		t.Error("a lattice algorithm still counts")
	}
	if !trust.HasSignature([]string{"SLH-DSA-SHA2-192s"}) {
		t.Error("SLH-DSA, which is not lattice-based, no longer counts")
	}

	one := NewTrust([]policyinfo.Untrusted{{Name: "ML-KEM-768", Reason: "too small"}})
	if one.HasKEM(hybrid) || !one.HasKEM([]string{"P-384", "ML-KEM-1024"}) || !one.HasKEM(sntrup) {
		t.Error("not trusting ML-KEM-768 must take away that size and nothing else")
	}
	// An algorithm with one part that is trusted is not refused.
	if _, refused := one.Refusal([]string{"ML-KEM-768", "ML-KEM-1024"}); refused {
		t.Error("refused although ML-KEM-1024 is trusted")
	}
	if _, refused := one.Refusal(classical); refused {
		t.Error("a classical algorithm is not post-quantum, so there is nothing to refuse")
	}
}

// TestTrustNarrowestReason: the reason given is that of the narrowest name,
// whatever the order they come in.
func TestTrustNarrowestReason(t *testing.T) {
	entries := []policyinfo.Untrusted{{Name: "lattice", Reason: "family"}, {Name: "ML-KEM", Reason: "algorithm"}, {Name: "ML-KEM-768", Reason: "size"}}
	reversed := []policyinfo.Untrusted{entries[2], entries[1], entries[0]}
	for _, list := range [][]policyinfo.Untrusted{entries, reversed} {
		trust := NewTrust(list)
		for primitive, want := range map[string]string{"ML-KEM-768": "size", "ML-KEM-512": "algorithm", "sntrup761": "family"} {
			if entry, refused := trust.Refusal([]string{primitive}); !refused || entry.Reason != want {
				t.Errorf("%s: reason %q, want %q", primitive, entry.Reason, want)
			}
		}
	}
}
