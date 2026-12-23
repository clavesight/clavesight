package policy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/subject/list"
)

// TestMistakesInAFile: what cannot be read as its author meant it is refused,
// with a message that says where the mistake is.
func TestMistakesInAFile(t *testing.T) {
	const rule = `{"classification": "compliant"}`
	for name, c := range map[string]struct{ text, want string }{
		"a rule twice":           {`{"name": "t", "primitives": {"AES-256": ` + rule + `, "AES-256": ` + rule + `}}`, `"primitives" has "AES-256" twice`},
		"a rule twice for a use": {`{"name": "t", "uses": {"key-exchange": {"P-256": ` + rule + `, "P-256": ` + rule + `}}}`, `"key-exchange" has "P-256" twice`},
		"a section twice":        {`{"name": "t", "primitives": {}, "primitives": {}}`, `the policy has "primitives" twice`},
		"twice inside a list":    {`[{"name": "t", "name": "u"}]`, `the policy has "name" twice`},
		"text after the end":     {`{"name": "t"} {"name": "u"}`, "more text after the end"},
		"a stray bracket":        {`{"name": "t"}}`, "more text after the end"},
		"cut off":                {`{"name": "t", "primitives": {"AES-256": `, "not valid policy JSON"},
		"cut off in a list":      {`[1, `, "not valid policy JSON"},
		"cut off before name":    {`{`, "not valid policy JSON"},
		"empty":                  {``, "not valid policy JSON"},
		"no name":                {`{}`, `needs a "name"`},
		"a wrong rule for a use": {`{"name": "t", "uses": {"key-exchange": {"P-256": {"classification": "fine"}}}}`,
			`key-exchange primitive "P-256": classification "fine" is not one of`},
		"two names for a use": {`{"name": "t", "uses": {"key-exchange": {"P-256": ` + rule + `, "secp256r1": ` + rule + `}}}`,
			`"uses", "key-exchange" names "P-256" and "secp256r1"`},
	} {
		if _, err := loadText(t, c.text); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
	// The same name in two sections is two rules, and white space may follow.
	if _, err := loadText(t, `{"name": "t", "primitives": {"P-256": `+rule+`}, "uses": {"key-exchange": {"P-256": `+rule+`}}}`+"\n\n"); err != nil {
		t.Error(err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "none.json"), list.All()); err == nil || !strings.Contains(err.Error(), "cannot read policy file") {
		t.Errorf("a missing file: %v", err)
	}
}

// TestSource: a report says which file its policy came from, and what the file
// started from.
func TestSource(t *testing.T) {
	for extends, more := range map[string]string{"": "", `, "extends": "strict"`: ", extending the built-in strict policy"} {
		path := filepath.Join(t.TempDir(), "p.json")
		if err := os.WriteFile(path, []byte(`{"name": "t"`+extends+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := Load(path, list.All())
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Info().Source; got != path+more {
			t.Errorf("got %q, want %q", got, path+more)
		}
	}
}

// TestWarningsInOrder: warnings come in the same order each time, and only a
// name for the drafts of ML-KEM is offered the draft's.
func TestWarningsInOrder(t *testing.T) {
	const rule = `: {"classification": "compliant"}`
	text := `{"name": "t", "primitives": {"Zeta"` + rule + `, "Kyber768"` + rule + `, "Dilithium3"` + rule + `, "Alpha"` + rule + `, "Mid"` + rule + `, "Beta"` + rule + `},
		"algorithms": {"tls": {"TLS_AES_128_GCM_SHA2567"` + rule + `, "x255199"` + rule + `, "X2551"` + rule + `}, "ssh": {"mlkem768x25519-sha25"` + rule + `}}}`
	var first []string
	for range 10 { // maps come in a different order each time
		p, err := loadText(t, text)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, warning := range p.Warnings {
			_, after, _ := strings.Cut(warning, "p.json: ") // the folder differs
			got = append(got, after)
		}
		if first == nil {
			first = got
		}
		if !slices.Equal(got, first) {
			t.Fatalf("the order changed:\n%q\n%q", first, got)
		}
	}
	all := strings.Join(first, "\n")
	for _, want := range []string{"use ML-KEM-768 for the standard, or Kyber-draft for the draft)", "use ML-DSA-65 for the standard)",
		`did you mean "x25519"?`, `did you mean "mlkem768x25519-sha256"?`} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in:\n%s", want, all)
		}
	}
	if strings.Contains(all, "()") {
		t.Errorf("an empty hint:\n%s", all)
	}
	if strings.Contains(all, `"X2551"`) {
		t.Errorf("a short name was compared:\n%s", all)
	}
	order := []int{}
	for _, name := range []string{`"Alpha"`, `"Beta"`, `"Dilithium3"`, `"Kyber768"`, `"Mid"`, `"Zeta"`, "ssh algorithm", "tls algorithm"} {
		order = append(order, strings.Index(all, name))
	}
	if !slices.IsSorted(order) || order[0] < 0 {
		t.Errorf("not in order (%v):\n%s", order, all)
	}
}

func TestEditDistance(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"", "", 0}, {"", "abc", 3}, {"abc", "", 3}, {"abc", "abc", 0}, {"abc", "axc", 1}, {"abc", "bc", 1}, {"abc", "xabc", 1}, {"abcd", "bcda", 2}} {
		if got := editDistance(c.a, c.b); got != c.want {
			t.Errorf("%q to %q: %d, want %d", c.a, c.b, got, c.want)
		}
	}
	// The nearest wins, and the first in the alphabet of two as near.
	for name, want := range map[string]string{"abcdeg": "abcdef", "abcdxx": "abcdef", "abcxyz": "abcdez", "axyzef": "", "abcdefgh": "abcdef", "abcdefghi": "", "abcde": ""} {
		if got := nearestName(name, []string{"abcdez", "abcdef"}); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}
