package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// loadText loads a policy file with this text.
func loadText(t *testing.T, text string) (*Policy, error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "p.json")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(file, list.All())
}

// distrusting is a policy that extends the built-in one and does not trust the
// names given (a JSON object's entries).
func distrusting(t *testing.T, entries string) *Policy {
	t.Helper()
	p, err := loadText(t, `{"name": "t", "extends_default": true, "readiness": {"do_not_trust": {`+entries+`}}}`)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestBuiltInPolicyTrustsEverything: without a policy file, the readiness
// answers are Clavesight's own. (Policy.with relies on it too.)
func TestBuiltInPolicyTrustsEverything(t *testing.T) {
	p := Default(list.All())
	if len(p.Readiness.DoNotTrust) != 0 || p.Trust().Stricter() || len(p.Info().DoNotTrust) != 0 {
		t.Error("the built-in policy does not trust something")
	}
}

// TestDoNotTrustNames: names are read loosely, kept in Clavesight's spelling,
// and reported with their reasons, with or without extends_default.
func TestDoNotTrustNames(t *testing.T) {
	want := []policyinfo.Untrusted{{Name: "ML-KEM-512", Reason: "small"}, {Name: "ML-DSA", Reason: "b"}, {Name: "lattice", Reason: "a"}}
	for _, extends := range []string{"true", "false"} {
		p, err := loadText(t, `{"name": "t", "extends_default": `+extends+`, "readiness": {"do_not_trust": {"Lattice": "a", "ml_dsa": "b", "mlkem512": " small "}}}`)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Info().DoNotTrust; !reflect.DeepEqual(got, want) {
			t.Errorf("extends_default %s: got %v, want %v", extends, got, want)
		}
		if p.Trust().HasKEM([]string{"ML-KEM-768"}) {
			t.Error("ML-KEM-768 still counts")
		}
	}
}

// TestDoNotTrustMistakes: a mistake in this section stops the program, as the
// answers would otherwise be better than its author meant.
func TestDoNotTrustMistakes(t *testing.T) {
	for section, want := range map[string]string{
		`{"do_not_trust": {"latice": "x"}}`:                  "not a post-quantum algorithm",
		`{"do_not_trust": {"X25519": "x"}}`:                  "not a post-quantum algorithm",
		`{"do_not_trust": {"X25519MLKEM768": "x"}}`:          "name the post-quantum one alone",
		`{"do_not_trust": {"ML-KEM": ""}}`:                   "needs a reason",
		`{"do_not_trust": {"ML-KEM": "x", "ml-kem": "y"}}`:   "keep one",
		`{"do_not_trust": ["ML-KEM"]}`:                       "not valid policy JSON",
		`{"also_trust": {"Kyber-draft": "it will be fine"}}`: "unknown field", // stricter only
	} {
		if _, err := loadText(t, `{"name": "t", "extends_default": true, "readiness": `+section+`}`); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got error %v, want one with %q", section, err, want)
		}
	}
}

// TestDoNotTrustDecidesVerdicts: what is not trusted fails, whatever other
// rules say, and what is trusted is judged as before.
func TestDoNotTrustDecidesVerdicts(t *testing.T) {
	p, err := loadText(t, `{"name": "t", "extends_default": true, "readiness": {"do_not_trust": {"ML-KEM": "weak"}},
	  "primitives": {"ML-KEM-1024": {"classification": "compliant"}},
	  "algorithms": {"tls": {"X25519MLKEM768": {"classification": "compliant"}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		protocol, use, name string
		primitives          []string
		want                string
	}{
		{ProtocolTLS, UseKeyExchange, "X25519MLKEM768", []string{"X25519", "ML-KEM-768"}, "non-compliant X25519: quantum-vulnerable; ML-KEM-768: not trusted by the policy file: weak"},
		{ProtocolTLS, UseKeyExchange, "MLKEM1024", []string{"ML-KEM-1024"}, "non-compliant ML-KEM-1024: not trusted by the policy file: weak"},
		{ProtocolSSH, UseKeyExchange, "sntrup761x25519-sha512", []string{"sntrup761", "X25519"}, "compliant-not-preferred sntrup761: post-quantum, but not NIST-standardised"},
		{ProtocolHost, "", "OpenSSL", []string{"OpenSSL-3.5-or-later"}, "non-compliant OpenSSL-3.5-or-later: not trusted by the policy file: weak"},
		{ProtocolHost, "", "OpenSSL", []string{"OpenSSL-3.0-to-3.4"}, "non-compliant OpenSSL-3.0-to-3.4: no post-quantum key exchange"},
		{ProtocolHost, "", "OpenSSH server", []string{"SSH-server-post-quantum"}, "compliant "}, // it still has sntrup761
	} {
		verdict := p.ClassifyAs(c.protocol, c.use, c.name, c.primitives)
		if got := verdict.Classification + " " + verdict.Reason(); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
}

// TestSoftwareThatPassesSaysWhatItRestsOn: every piece of software the
// built-in policy passes is in the catalogue's table of what it rests on.
// Without its entry, a policy that does not trust ML-KEM would still pass it.
func TestSoftwareThatPassesSaysWhatItRestsOn(t *testing.T) {
	p := Default(list.All())
	for _, primitive := range append(catalogue.AllPrimitives(), catalogue.SSHClientPQ) {
		if p.Classify(ProtocolHost, "x", []string{primitive}).Classification != NonCompliant && len(catalogue.RestsOn(primitive)) == 0 {
			t.Errorf("the policy passes %q: say what it rests on in the catalogue (restsOn)", primitive)
		}
	}
}

// TestDoNotTrustUse: "policy check" lists an entry that no result needed.
func TestDoNotTrustUse(t *testing.T) {
	p := distrusting(t, `"ML-KEM": "x", "hash-based": "y"`)
	p.TrackUse()
	p.ClassifyAs(ProtocolTLS, UseKeyExchange, "MLKEM768", []string{"ML-KEM-768"})
	if got := p.UnusedRules(); !reflect.DeepEqual(got, []string{"do not trust hash-based"}) {
		t.Errorf("got %v", got)
	}
}

// TestQuantumNoteAdvice: the note never recommends what is not trusted.
func TestQuantumNoteAdvice(t *testing.T) {
	for entries, want := range map[string]string{
		``:                               QuantumNote,
		`"lattice": "x"`:                 QuantumMeaning + " Replace signatures and certificates with SLH-DSA.",
		`"ML-DSA": "x"`:                  QuantumMeaning + " Replace key exchange with ML-KEM, and signatures and certificates with SLH-DSA.",
		`"lattice":"x","hash-based":"y"`: QuantumMeaning,
	} {
		if got := quantumNote(distrusting(t, entries).Trust()); got != want {
			t.Errorf("%s:\n got %s\nwant %s", entries, got, want)
		}
	}
}
