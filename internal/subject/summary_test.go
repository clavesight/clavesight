package subject

import (
	"strconv"
	"strings"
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
		want    string
	}{
		{"all trusted", judgement.Trust{}, map[string][]string{"hybrid": hybrid}, "PQ only (hybrid)"},
		{"all trusted, and classical", judgement.Trust{}, map[string][]string{"hybrid": hybrid, "old": classical}, "PQ with fallback (hybrid; also accepts classical key exchange)"},
		{"one trusted, one not", noMLKEM, map[string][]string{"hybrid": hybrid, "sntrup": sntrup}, "PQ with fallback (sntrup; also accepts hybrid (not trusted by the policy file))"},
		{"one of each", noMLKEM, map[string][]string{"hybrid": hybrid, "sntrup": sntrup, "old": classical}, "PQ with fallback (sntrup; also accepts classical key exchange and hybrid (not trusted by the policy file))"},
	} {
		keys := CountKeyExchanges(c.trust)
		for name, primitives := range c.offered {
			keys.Add(name, primitives)
			keys.Add(name, primitives) // listed once
		}
		if got := KeyExchangeLine(keys, keys.IfAny()).String(); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
}

// TestTallyReasons: what is not trusted is named in one sentence, and the
// plain reason is given only when nothing was refused.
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
	want := "a, s, b are not trusted by the policy file"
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
	if got := Proof(kinds).String(); got != "Classical (mldsa65 is not trusted by the policy file)" {
		t.Errorf("got %q", got)
	}
	kinds.Add("slhdsa", []string{"SLH-DSA-SHA2-192s"})
	if got := Proof(kinds).State; got != judgement.ProofBoth {
		t.Errorf("got %q", got)
	}
}

// TestKeyExchangeOrder: what is listed first decides, except that a
// post-quantum one that does not count (a draft, or one that is not trusted)
// leaves it to the next.
func TestKeyExchangeOrder(t *testing.T) {
	hybrid, classical, draft := []string{"X25519", "ML-KEM-768"}, []string{"X25519"}, []string{"X25519", "Kyber-draft"}
	noMLKEM := judgement.NewTrust([]policyinfo.Untrusted{{Name: "ML-KEM", Reason: "weak"}})
	for _, c := range []struct {
		name  string
		trust judgement.Trust
		list  [][]string
		want  Fallback
	}{
		{"post-quantum first", judgement.Trust{}, [][]string{hybrid, classical}, IsFallback},
		{"classical first", judgement.Trust{}, [][]string{classical, hybrid}, NotFallback},
		{"a draft, then post-quantum", judgement.Trust{}, [][]string{draft, hybrid, classical}, IsFallback},
		{"a draft, then classical", judgement.Trust{}, [][]string{draft, classical, hybrid}, NotFallback},
		{"not trusted, then trusted", noMLKEM, [][]string{hybrid, {"sntrup761", "X25519"}, classical}, IsFallback},
		{"nothing", judgement.Trust{}, nil, NotFallback},
	} {
		keys := CountKeyExchanges(c.trust)
		for i, primitives := range c.list {
			keys.Add(strconv.Itoa(i), primitives)
		}
		if got := keys.InOrder(); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}

	keys := CountKeyExchanges(judgement.Trust{})
	keys.Add("x25519", classical)
	keys.Add("hybrid", hybrid)
	for order, want := range map[Fallback]string{
		NotFallback:     judgement.ClassicalPreferred,
		IsFallback:      judgement.PQWithFallback,
		FallbackUnknown: judgement.Unknown,
	} {
		if got := KeyExchangeLine(keys, order); got.State != want || !strings.Contains(got.Reason, "hybrid") {
			t.Errorf("%v: got %q, want %q", order, got, want)
		}
	}
}

// TestEncryptionOptional: a fallback is to classical encryption, so an end that
// also accepts none at all gets the answer that says so, whatever comes first.
func TestEncryptionOptional(t *testing.T) {
	for _, open := range [][]string{{"NULL-cipher"}, {"VNC-no-encryption"}, {"VNC-no-password", "VNC-no-encryption"}} {
		for order := range map[Fallback]bool{IsFallback: true, NotFallback: true, FallbackUnknown: true} {
			keys := CountKeyExchanges(judgement.Trust{})
			keys.Add("hybrid", []string{"X25519", "ML-KEM-768"})
			keys.AddProtection([]string{"AES-256", "GCM"})
			if got := KeyExchangeLine(keys, order).State; got == judgement.EncryptionOptional {
				t.Errorf("AES counted as no encryption")
			}
			keys.AddProtection(open)
			if got := KeyExchangeLine(keys, order).State; got != judgement.EncryptionOptional {
				t.Errorf("%v, %v: got %q", open, order, got)
			}
		}
	}
}
