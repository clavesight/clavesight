package judge

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// factsOnly are the files that may ask the catalogue itself whether an
// algorithm is post-quantum, because they describe what was found, or work
// out what software can do before the policy file has its say. Everything that
// gives an answer asks judgement.Trust instead.
var factsOnly = map[string]string{
	"data/report/judgement/trust.go":               "Trust itself",
	"data/report/ikereport/report.go":              "whether a server accepted one",
	"data/report/tlsreport/report.go":              "a group's type",
	"judge/policy/policy.go":                       "beside its own check of what is trusted",
	"judge/policy/readiness.go":                    "reading names",
	"render/cbom/oids.go":                          "the CBOM holds facts",
	"data/opensslrules/opensslrules.go":            "whether a setting names one",
	"scan/host/collectors/cryptopolicy/collect.go": "reading names",
	"subject/fallback.go":                          "beside the policy's verdict",
	"scan/protocols/ike/preference.go":             "what to offer, and what was chosen",
	"scan/protocols/ike/scan.go":                   "what to offer",
	"subject/java/abilities.go":                    "whether a setting names one",
	"subject/libraries/readiness.go":               "what the part rests on (ApplyTrust)",
	"subject/openssh/server_readiness.go":          "what the part rests on (ApplyTrust)",
	"subject/openssh/readiness.go":                 "what the part rests on (ApplyTrust)",
	"subject/schannel/subject.go":                  "what the part rests on (ApplyTrust)",
	"subject/summary.go":                           "telling an untrusted one from a classical one",
	"subject/tls/judge.go":                         "beside the policy's verdict",
	"scan/protocols/vnc/scan.go":                   "what to offer next, from what was chosen",
	"subject/vpn/ikeproposal/ikeproposal.go":       "what a proposal names",
}

// TestAnswersAskTrust fails when a new file asks the catalogue whether an
// algorithm is post-quantum. If the file gives an answer, a policy file that
// does not trust the algorithm would be ignored there: ask report.Trust (or
// count with subject.CountKeyExchanges). If it only describes a fact, add it
// to the list above and say why.
func TestAnswersAskTrust(t *testing.T) {
	asks := regexp.MustCompile(`catalogue\.(HasKEM|IsKEM|NamesKEM|HasSignature|IsSignature)\b|\bIsPostQuantum\(\)`)
	used := map[string]bool{}
	err := filepath.WalkDir("..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		text, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(filepath.ToSlash(path), "../")
		if asks.Match(text) {
			used[name] = true
			if factsOnly[name] == "" {
				t.Errorf("%s asks the catalogue whether an algorithm is post-quantum: see the comment above this test", name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name := range factsOnly {
		if !used[name] {
			t.Errorf("%s no longer asks the catalogue: take it off the list", name)
		}
	}
}
