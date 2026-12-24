package ike

import (
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/coverage"
	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	ikesubject "github.com/clavesight/clavesight/internal/subject/ike"
)

// has says whether a proposal offers this algorithm.
func (p proposal) has(kind byte, id uint16) bool {
	return slices.ContainsFunc(p.Transforms, func(t transform) bool { return t.Type == kind && t.ID == id })
}

// kinds says which kinds of algorithm a proposal has.
func (p proposal) kinds() map[byte]bool {
	result := map[byte]bool{}
	for _, t := range p.Transforms {
		result[t.Type] = true
	}
	return result
}

// TestStrictServer: every offer has the form a server that checks it insists
// on (RFC 7296, section 3.3): encryption, PRF and group in each proposal, and
// integrity with encryption that needs it and no other.
func TestStrictServer(t *testing.T) {
	t.Parallel()
	bad := make(chan proposal, 1000)
	policy := serverPolicy{
		encryption: []transform{{transformEncryption, 20, 256}, {transformEncryption, 12, 256}},
		prf:        []uint16{5}, integrity: []uint16{12}, groups: []uint16{19}, additional: []uint16{36},
	}
	policy.alter = func(request, answer []byte) []byte {
		if request[17]>>4 != 2 {
			return answer
		}
		proposals, _ := parseSA(payloadsOf(request)[0].Body)
		for _, p := range proposals {
			kinds, aead, other := p.kinds(), false, false
			for _, t := range p.Transforms {
				if t.Type == transformEncryption {
					algorithm, _ := ikereport.FindAlgorithm(ikereport.EncryptionAlgorithms, t.ID, t.KeyBits)
					aead, other = aead || algorithm.AEAD, other || !algorithm.AEAD
				}
			}
			if !kinds[transformPRF] || !kinds[transformKeyExchange] || aead == other || kinds[transformIntegrity] != other {
				select {
				case bad <- p:
				default:
				}
				return refusal(request, notifyNoProposalChosen)
			}
		}
		return answer
	}
	report := scanPolicy(t, policy)
	checkNames(t, "encryption", report.Encryption, []string{"AES-GCM-16 (256-bit key)", "AES-CBC (256-bit key)"})
	checkNames(t, "integrity", report.Integrity, []string{"HMAC-SHA2-256-128"})
	checkNames(t, "post-quantum", report.PostQuantumKeyExchange, []string{"ML-KEM-768"})
	if len(bad) != 0 {
		t.Errorf("%d offers of the wrong form, such as %+v", len(bad), <-bad)
	}
}

// TestLostOffersNamed: the ML-KEM offers that got no answer are named, each
// once, and those refused are not.
func TestLostOffersNamed(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		lose func(proposal) bool
		want string // "" when nothing is in doubt
	}{
		{"as the first exchange", func(p proposal) bool { return p.has(transformKeyExchange, 36) && !p.has(transformKeyExchange, 19) }, "(ML-KEM-768)"},
		{"as well as a group", func(p proposal) bool { return p.has(transformAdditional1, 37) && !p.has(transformAdditional1, 36) }, "(ML-KEM-1024)"},
		{"both", func(p proposal) bool {
			return p.has(transformKeyExchange, 36) && !p.has(transformKeyExchange, 19) || p.has(transformAdditional1, 36) && !p.has(transformAdditional1, 37)
		}, "(ML-KEM-768)"},
		{"a classical group", func(p proposal) bool { return p.has(transformKeyExchange, 20) && !p.has(transformKeyExchange, 19) }, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			policy := plainPolicy()
			policy.alter = func(request, answer []byte) []byte {
				if request[17]>>4 == 2 {
					if proposals, _ := parseSA(payloadsOf(request)[0].Body); c.lose(proposals[0]) {
						return nil
					}
				}
				return answer
			}
			report := scanPolicy(t, policy)
			checkNames(t, "key exchange", report.KeyExchange, []string{"ECP-256 (NIST P-256)"})
			wantProblem(t, report, "some IKEv2 offers got no answer")
			if !slices.Contains(report.Incomplete, coverage.NoAnswer) {
				t.Errorf("incomplete %v", report.Incomplete)
			}
			wanted := hostreport.ReadyNo
			if c.want != "" {
				wantProblem(t, report, ikereport.UnansweredPostQuantum+" "+c.want)
				wanted = hostreport.ReadyUnknown
			}
			if report.PostQuantumUnanswered() != (c.want != "") || strings.Contains(strings.Join(report.Notes, "\n"), "No post-quantum") != (c.want == "") {
				t.Errorf("problems %q, notes %q", report.Problems, report.Notes)
			}
			if got := (ikesubject.Subject{}).Readiness(&netreport.Server{IKE: report}); got.Answer != wanted {
				t.Errorf("readiness %+v", got)
			}
		})
	}
}

// TestAddedOffersAnsweredOnce: a server that has answered one offer with
// ML-KEM added is asked with it each time, however many are lost later.
func TestAddedOffersAnsweredOnce(t *testing.T) {
	s := &Scanner{addedLost: addedLostLimit}
	if !s.dropsAdded() {
		t.Error("a server that never answered one is not said to drop them")
	}
	if s.addedAnswered = true; s.dropsAdded() {
		t.Error("a server that answered one is said to drop them")
	}
}

// TestIKEv1ProbeAsWritten: the IKEv1 offer read by the listener's own reader,
// and the marks that say where its list ends.
func TestIKEv1ProbeAsWritten(t *testing.T) {
	for i, offer := range ikev1Offers {
		message := buildIKEv1Probe(newSPI(), offer)
		report, _ := ScanClient(message)
		if len(report.Problems) != 0 || len(report.IKEv1Transforms) == 0 {
			t.Fatalf("offer %d: problems %q", i, report.Problems)
		}
		transforms := payloadsOf(message)[0].Body[8+8:] // after the DOI, the situation and the proposal's header
		count := 0
		for len(transforms) > 0 {
			length := int(binary.BigEndian.Uint16(transforms[2:4]))
			if last := length == len(transforms); (transforms[0] == 0) != last {
				t.Errorf("offer %d, transform %d: marked %d, last %v", i, count, transforms[0], last)
			}
			// A lifetime in seconds, which some servers insist on.
			if !strings.Contains(string(transforms[:length]), string([]byte{0x80, 11, 0, 1, 0x80, 12, 0x70, 0x80})) {
				t.Errorf("offer %d, transform %d has no lifetime: %x", i, count, transforms[:length])
			}
			transforms, count = transforms[length:], count+1
		}
		if count != len(report.IKEv1Transforms) {
			t.Errorf("offer %d: %d transforms, %d read", i, count, len(report.IKEv1Transforms))
		}
	}
	// The accepted proposal need not be the first payload of the reply.
	if _, accepted := describeIKEv1Reply(v1Message(payload{ikev1PayloadVendorID, []byte{1}}, payload{ikev1PayloadSA, nil})); !accepted {
		t.Error("a proposal after a vendor ID was missed")
	}
	if _, accepted := describeIKEv1Reply(v1Message(payload{ikev1PayloadVendorID, []byte{ikev1PayloadSA}})); accepted {
		t.Error("a vendor ID was taken for a proposal")
	}
}
