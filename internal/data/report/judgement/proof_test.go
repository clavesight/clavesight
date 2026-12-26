package judgement

import "testing"

func TestProof(t *testing.T) {
	for _, c := range []struct {
		summary Summary
		want    string
	}{
		{Summary{}, ""}, // a container image
		{UnknownSummary("no answer"), Unknown},
		{Trust{}.Summarise(Line{State: PQWithFallback}, "Certificate", Line{State: "Classical"}), "Classical"},
		{Trust{}.Summarise(Line{State: NoPQ}, "", Line{}), "Not used"}, // PPTP
	} {
		if got := c.summary.Proof(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.summary, got, c.want)
		}
	}
}
