package ike

import (
	"slices"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
)

// TestPreferenceAnswers: what each answer to the offer of a choice shows, and
// what is asked next.
func TestPreferenceAnswers(t *testing.T) {
	yes, no := true, false
	invalid := func(group ...byte) func([]byte) []byte {
		return func(request []byte) []byte {
			return reply(request[:8], payload{payloadNotify, notifyBody(notifyInvalidKEPayload, group)})
		}
	}
	chooses := func(transforms ...transform) func([]byte) []byte {
		return func(request []byte) []byte {
			return reply(request[:8], payload{payloadSA, buildSA([]proposal{{Transforms: transforms}})})
		}
	}
	refuses := func(request []byte) []byte { return refusal(request, notifyNoProposalChosen) }
	classical := transform{transformKeyExchange, 20, 0}

	for _, c := range []struct {
		name    string
		answers []func([]byte) []byte // one for each offer; none left is silence
		want    *bool
		asked   int
	}{
		{"picks classical", []func([]byte) []byte{chooses(classical)}, &no, 1},
		{"picks ML-KEM first", []func([]byte) []byte{chooses(transform{transformKeyExchange, 36, 0})}, &yes, 1},
		{"picks ML-KEM as well", []func([]byte) []byte{chooses(classical, transform{transformAdditional1, 37, 0})}, &yes, 1},
		{"wants an ML-KEM key", []func([]byte) []byte{invalid(0, 36)}, &yes, 1},
		{"wants a classical key", []func([]byte) []byte{invalid(0, 20), chooses(classical)}, &no, 2},
		{"wants a group not offered", []func([]byte) []byte{invalid(0, 21), chooses(classical)}, nil, 1},
		{"wants half a group", []func([]byte) []byte{invalid(0), chooses(classical)}, nil, 1},
		{"refuses once", []func([]byte) []byte{refuses, chooses(classical)}, &no, 2},
		{"refuses all it was said to accept", []func([]byte) []byte{refuses, refuses, chooses(classical)}, nil, 2},
		{"another error", []func([]byte) []byte{func(request []byte) []byte { return refusal(request, 7) }, chooses(classical)}, nil, 1},
		{"silence", nil, nil, 1},
		{"never content", slices.Repeat([]func([]byte) []byte{invalid(0, 20)}, 9), nil, preferenceTries},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			offers := map[string]int{} // by SPI, as a lost offer is sent again
			order := make(chan [][]proposal, 1)
			order <- nil
			policy := serverPolicy{alter: func(request, _ []byte) []byte {
				number, repeated := offers[string(request[:8])]
				if !repeated {
					number = len(offers)
					offers[string(request[:8])] = number
					proposals, _ := parseSA(payloadsOf(request)[0].Body)
					order <- append(<-order, proposals)
				}
				if number >= len(c.answers) {
					return nil
				}
				return c.answers[number](request)
			}}
			s := &Scanner{Address: startServer(t, policy), Timeout: 300 * time.Millisecond}
			report := &ikereport.Report{
				Encryption:             []ikereport.AlgorithmReport{{ID: 20, KeyBits: 256}, {ID: 12, KeyBits: 256}},
				PRF:                    []ikereport.AlgorithmReport{{ID: 5}},
				Integrity:              []ikereport.AlgorithmReport{{ID: 12}},
				PostQuantumKeyExchange: []ikereport.AlgorithmReport{ikereport.Describe(ikereport.PostQuantumKeyExchanges[0])},
			}
			got := s.prefersMLKEM(report, []uint16{36, 19, 20})
			if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
				t.Errorf("got %s, want %s", show(got), show(c.want))
			}
			asked := <-order
			if len(asked) != c.asked {
				t.Fatalf("%d offers, want %d", len(asked), c.asked)
			}

			// ML-KEM first in both its forms, classical alone last; each as
			// an AEAD proposal and one with integrity.
			kinds := ""
			for _, p := range asked[0] {
				kind := byte('c')
				if hasPostQuantum([]proposal{p}) {
					kind = 'a' // additional
				} else if slices.Contains(p.Transforms, transform{transformKeyExchange, 36, 0}) {
					kind = 'f' // first
				}
				kinds += string(kind)
				if aead := slices.Contains(p.Transforms, transform{transformEncryption, 20, 256}); aead == slices.Contains(p.Transforms, transform{transformIntegrity, 12, 0}) {
					t.Errorf("proposal %+v: integrity goes with encryption that has none", p)
				}
			}
			if kinds != "aaffcc" {
				t.Errorf("proposals %q", kinds)
			}
		})
	}
}

// TestPreferenceOffersWhatIsKnown: only what the server accepts goes into the
// offer, with nothing for a kind it has none of.
func TestPreferenceOffersWhatIsKnown(t *testing.T) {
	aead := []ikereport.AlgorithmReport{{ID: 20, KeyBits: 256}}
	cbc := []ikereport.AlgorithmReport{{ID: 12, KeyBits: 128}}
	for name, c := range map[string]struct {
		encryption []ikereport.AlgorithmReport
		want       int
	}{"none": {nil, 0}, "AEAD": {aead, 1}, "CBC": {cbc, 1}, "both": {slices.Concat(aead, cbc), 2}} {
		if got := acceptedProposals(&ikereport.Report{Encryption: c.encryption}, []uint16{19}, nil); len(got) != c.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
