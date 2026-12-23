package ike

import (
	"testing"
	"time"
)

// TestPrefersMLKEM: what a client that prefers ML-KEM gets from each kind of
// server.
func TestPrefersMLKEM(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	base := serverPolicy{
		encryption: []transform{{transformEncryption, 20, 256}, {transformEncryption, 12, 256}},
		prf:        []uint16{5}, integrity: []uint16{12}, groups: []uint16{20}, additional: []uint16{36},
	}
	cases := []struct {
		name   string
		change func(p *serverPolicy)
		want   *bool
	}{
		{"chooses it", func(*serverPolicy) {}, &yes},
		{"chooses classical", func(p *serverPolicy) { p.preferClassical = true }, &no},
		{"wants a key for another group", func(p *serverPolicy) { p.groups = []uint16{31, 20}; p.groupsFor = map[uint16][]uint16{20: {20}} }, &yes},
		{"cannot use the first group", func(p *serverPolicy) { p.groups = []uint16{31, 20}; p.unusableGroups = []uint16{31} }, &yes},
		{"can use no group", func(p *serverPolicy) { p.unusableGroups = []uint16{20} }, nil},
		{"requires it, so is not asked", func(p *serverPolicy) { p.requireAdditional = true }, nil},
		{"does not have it, so is not asked", func(p *serverPolicy) { p.additional = nil }, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel() // each waits a while for an IKEv1 answer that never comes
			policy := base
			c.change(&policy)
			report := (&Scanner{Address: startServer(t, policy), Timeout: time.Second}).Scan()
			got := report.PostQuantumPreferred
			if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
				t.Errorf("got %v, want %v (required %v, problems %v)", show(got), show(c.want), show(report.PostQuantumRequired), report.Problems)
			}
		})
	}
}

// show writes an answer that may be missing.
func show(answer *bool) string {
	switch {
	case answer == nil:
		return "not known"
	case *answer:
		return "yes"
	}
	return "no"
}

// TestChoseMLKEM: NONE in the server's answer is not a post-quantum exchange.
// FortiOS answers so.
func TestChoseMLKEM(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		chosen []transform
		want   bool
	}{
		{[]transform{{transformKeyExchange, 20, 0}, {transformAdditional1, 36, 0}}, true},
		{[]transform{{transformKeyExchange, 36, 0}}, true},
		{[]transform{{transformKeyExchange, 20, 0}, {transformAdditional1, 0, 0}}, false},
		{[]transform{{transformKeyExchange, 20, 0}}, false},
		{[]transform{{transformEncryption, 36, 0}}, false},
	} {
		if got := choseMLKEM(c.chosen); got != c.want {
			t.Errorf("%v: got %v", c.chosen, got)
		}
	}
}
