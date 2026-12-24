package hostreport

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
)

// TestApplyTrust checks what a policy file that does not trust an algorithm
// does to an answer.
func TestApplyTrust(t *testing.T) {
	not := func(names ...string) judgement.Trust {
		entries := []policyinfo.Untrusted{}
		for _, name := range names {
			entries = append(entries, policyinfo.Untrusted{Name: name, Reason: "a reason"})
		}
		return judgement.NewTrust(entries)
	}
	for name, test := range map[string]struct {
		part  PQPart
		trust judgement.Trust
		want  string
		why   string // how the reason ends
		not   bool   // NotTrusted
	}{
		"nothing taken away":     {PQPart{PostQuantum: ReadyYes, Why: "w", RestsOn: []string{"ML-KEM-768"}}, judgement.Trust{}, ReadyYes, "w", false},
		"something else":         {PQPart{PostQuantum: ReadyYes, Why: "w", RestsOn: []string{"ML-KEM-768"}}, not("sntrup761"), ReadyYes, "w", false},
		"all it has":             {PQPart{PostQuantum: ReadyYes, Why: "w", RestsOn: []string{"ML-KEM-768", "ML-KEM-768"}}, not("ML-KEM"), ReadyNo, "w; but ML-KEM-768 is not trusted by the policy file", true},
		"one of two":             {PQPart{PostQuantum: ReadyYes, Why: "w", RestsOn: []string{"ML-KEM-768", "sntrup761"}}, not("ML-KEM"), ReadyYes, "w; but ML-KEM-768 is not trusted by the policy file", false},
		"both":                   {PQPart{PostQuantum: ReadyYes, Why: "w", RestsOn: []string{"ML-KEM-768", "sntrup761"}}, not("lattice"), ReadyNo, "ML-KEM-768, sntrup761 are not trusted by the policy file", true},
		"not known":              {PQPart{PostQuantum: ReadyUnknown, Why: "w", RestsOn: []string{"ML-KEM-768"}}, not("ML-KEM"), ReadyNo, "by the policy file", true},
		"not ready already":      {PQPart{PostQuantum: ReadyNo, Why: "w", RestsOn: []string{"ML-KEM-768"}}, not("ML-KEM"), ReadyNo, "w", false},
		"what TLS has":           {PQPart{Protocol: AnswerTLS, PostQuantum: ReadyYes, Why: "w"}, not("lattice"), ReadyNo, "by the policy file", true},
		"a disk rests on no KEM": {PQPart{Protocol: AnswerDisk, PostQuantum: ReadyYes, Why: "w"}, not("lattice"), ReadyYes, "w", false},
	} {
		part := test.part
		part.ApplyTrust(test.trust)
		if part.PostQuantum != test.want || !strings.HasSuffix(part.Why, test.why) || part.NotTrusted != test.not {
			t.Errorf("%s: %s, %q, not trusted %v", name, part.PostQuantum, part.Why, part.NotTrusted)
		}
	}
}

// An answer that a part has in one image goes by what it rests on there.
func TestApplyTrustInImages(t *testing.T) {
	part := PQPart{Protocol: AnswerSSH, PostQuantum: ReadyNo, Why: "w", InImages: []AnswerInImage{
		{PostQuantum: ReadyYes, Why: "one", RestsOn: []string{"ML-KEM-768"}}, {PostQuantum: ReadyYes, Why: "two", RestsOn: []string{"sntrup761"}}, {PostQuantum: ReadyNo, Why: "three"}}}
	part.ApplyTrust(judgement.NewTrust([]policyinfo.Untrusted{{Name: "ML-KEM", Reason: "a reason"}}))
	for i, want := range []string{ReadyNo, ReadyYes, ReadyNo} {
		if got := part.InImages[i].PostQuantum; got != want {
			t.Errorf("image %d: %s, want %s", i, got, want)
		}
	}
	if part.InImages[1].Why != "two" || !strings.HasSuffix(part.InImages[0].Why, "by the policy file") {
		t.Errorf("the reasons: %+v", part.InImages)
	}
}

func TestAnswers(t *testing.T) {
	answers := NewAnswers(AnswerTLS, ReadyYes, "own", ReadyNo, AnswerTLS, ReadyPartly)
	if len(answers) != 2 || answers.Of(AnswerTLS) != ReadyPartly || answers.Of("own") != ReadyNo || answers.Of(AnswerSSH) != "" {
		t.Errorf("got %+v", answers)
	}
	if answers[0].Label != "TLS" || !answers[0].HarvestNow || answers[1].Label != "own" {
		t.Errorf("the topics: %+v", answers)
	}
}

// TestDisksAndPathlessAreNotGrouped: two disks are two answers although their
// names end the same, and so are two things that are at no path.
func TestDisksAndPathlessAreNotGrouped(t *testing.T) {
	disk := func(path string) PQPart { return PQPart{Protocol: AnswerDisk, What: "LUKS volume", Path: path} }
	library := func(path string) PQPart { return PQPart{Protocol: AnswerTLS, What: "OpenSSL", Path: path} }
	for name, test := range map[string]struct {
		parts []PQPart
		want  int
	}{
		"disks":           {[]PQPart{disk("/dev/a/root"), disk("/dev/b/root")}, 2},
		"libraries":       {[]PQPart{library("/a/libssl.so"), library(`C:\b\LIBSSL.so`)}, 1},
		"with no path":    {[]PQPart{library(""), library("")}, 2},
		"different files": {[]PQPart{library("/a/one"), library("/a/two")}, 2},
	} {
		if got := len(GroupParts(test.parts)); got != test.want {
			t.Errorf("%s: %d groups, want %d", name, got, test.want)
		}
	}
	if !(FileUse{UDPPorts: []int{443}}).Listening() || (FileUse{}).Listening() {
		t.Error("a program that receives on a UDP port listens")
	}
	if got := (*RunningPrograms)(nil).NoUser(); got != "no running program uses it" {
		t.Errorf("with no list of programs: %q", got)
	}
}
