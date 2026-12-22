package policy

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// A CBC or CTR cipher is judged by the MACs that can be chosen with it.
func TestCipherJudgedByItsMACs(t *testing.T) {
	p := Default(list.All())
	verdict := func(macs ...string) Verdict {
		verdicts := []judgement.Verdict{}
		for _, mac := range macs {
			verdicts = append(verdicts, p.Classify(ProtocolSSH, mac, []string{mac}))
		}
		return p.ClassifyAs(ProtocolSSH, subject.CipherUse(verdicts), "aes256-ctr", []string{"AES-256", "CTR"})
	}
	for _, test := range []struct {
		macs []string
		want string
	}{
		{[]string{"HMAC-SHA-256", "UMAC-128"}, Compliant},
		{[]string{"HMAC-SHA-256", "HMAC-SHA-1"}, NonCompliant},
		{[]string{"no-such-MAC", "HMAC-SHA-1"}, NonCompliant},
		{[]string{"HMAC-SHA-256", "no-such-MAC"}, NotPreferred},
		{nil, NotPreferred},
	} {
		if got := verdict(test.macs...); got.Classification != test.want {
			t.Errorf("MACs %v: got %s (%s), want %s", test.macs, got.Classification, got.Reason(), test.want)
		}
	}

	// A mode banned outright stays banned.
	p.Primitives["CTR"] = Rule{Classification: NonCompliant, Reason: "banned"}
	if got := verdict("HMAC-SHA-256"); got.Classification != NonCompliant {
		t.Errorf("banned mode with a strong MAC: got %s", got.Classification)
	}
}
