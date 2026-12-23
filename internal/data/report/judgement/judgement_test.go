package judgement

import (
	"encoding/json"
	"testing"
)

// TestOf checks verdicts looked up as they are made, and in a report read back
// from a file, which has no index.
func TestOf(t *testing.T) {
	made := &Report{}
	made.Add("key", "RSA", Because(NonCompliant, "weak"))
	made.Add("key", "RSA", Because(Compliant, "")) // the first stays
	made.Add("key", "P-256", Because(Compliant, ""))
	data, err := json.Marshal(made)
	if err != nil {
		t.Fatal(err)
	}
	read := &Report{}
	if err := json.Unmarshal(data, read); err != nil {
		t.Fatal(err)
	}
	read.Items = append(read.Items, Item{Part: "key", Item: "RSA", Classification: Compliant}) // twice in the file
	for name, report := range map[string]*Report{"made": made, "read": read} {
		if got := report.Of("key", "RSA"); got.Classification != NonCompliant || got.Reason() != "weak" {
			t.Errorf("%s: RSA %+v", name, got)
		}
		if got := report.Of("key", "P-256"); got.Classification != Compliant || len(got.Reasons) != 0 {
			t.Errorf("%s: P-256 %+v", name, got)
		}
		if got := report.Of("other", "RSA"); got.Classification != "" {
			t.Errorf("%s: another part %+v", name, got)
		}
	}
	if len(made.Items) != 2 {
		t.Errorf("%d items", len(made.Items))
	}
	if got := (*Report)(nil).Of("key", "RSA"); got.Classification != "" {
		t.Errorf("no report: %+v", got)
	}
	var none *Verdicts
	if none.Of("tls") == nil || (&Verdicts{Subjects: map[string]*Report{"tls": nil}}).Of("tls") == nil {
		t.Error("a judgement that is not there must be an empty one")
	}
	if (&Verdicts{Subjects: map[string]*Report{"tls": made}}).Of("tls") != made {
		t.Error("the judgement was not given")
	}
}

func TestFailsOnlyFor(t *testing.T) {
	two := Verdict{Classification: NonCompliant, Reasons: []Reason{{Text: "a"}, {Text: "b"}}}
	for name, test := range map[string]struct {
		verdict Verdict
		want    bool
	}{
		"for it":      {Because(NonCompliant, "a"), true},
		"for another": {Because(NonCompliant, "b"), false},
		"for both":    {two, false},
		"not failing": {Because(Compliant, "a"), false},
		"no reason":   {Because(NonCompliant, ""), false},
	} {
		if got := test.verdict.FailsOnlyFor("a"); got != test.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if got := two.Reason(); got != "a; b" {
		t.Errorf("reasons: %q", got)
	}
}
