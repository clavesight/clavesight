package hostanswer

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
)

// TestWord has the word for a machine's answers. One for which nothing was
// found ("none", or none at all) does not count.
func TestWord(t *testing.T) {
	yes, no, partly, unknown, none := hostreport.ReadyYes, hostreport.ReadyNo, hostreport.ReadyPartly, hostreport.ReadyUnknown, hostreport.ReadyNone
	for _, c := range []struct {
		answers []string
		want    string
	}{
		{nil, judgement.Unknown},
		{[]string{none, ""}, judgement.Unknown},
		{[]string{yes, yes}, judgement.PQInAll},
		{[]string{yes, none, ""}, judgement.PQInAll},
		{[]string{yes, no}, judgement.PQInSome},
		{[]string{yes, unknown}, judgement.PQInSome},
		{[]string{partly}, judgement.PQInSome},
		{[]string{partly, no}, judgement.PQInSome},
		{[]string{no, none}, judgement.NoPQ},
		{[]string{no, unknown}, judgement.NoPQ},
		{[]string{unknown}, judgement.Unknown},
	} {
		if got := Word(c.answers...); got != c.want {
			t.Errorf("%q: %q, want %q", c.answers, got, c.want)
		}
	}
}
