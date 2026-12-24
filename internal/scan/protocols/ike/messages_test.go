package ike

import (
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
)

// payloadStarts gives where each payload of a message starts, and its end.
func payloadStarts(message []byte) []int {
	starts := []int{28}
	for next, at := message[16], 28; next != 0; {
		next = message[at]
		at += int(binary.BigEndian.Uint16(message[at+2:]))
		starts = append(starts, at)
	}
	return starts
}

// TestMessagesCutShort: wherever a message ends early, reading it is an error
// and never a panic, in both versions of IKE and in both directions.
func TestMessagesCutShort(t *testing.T) {
	group, key := realKeyExchange([]uint16{31})
	request := buildIKEv2Request(ikeRequest{InitiatorSPI: newSPI(), Proposals: allProposals([]uint16{31}, mlkemRound), KeyExchangeGroup: group, KeyExchangeData: key})
	probe := buildIKEv1Probe(newSPI(), ikev1Offers[0])
	for name, message := range map[string][]byte{"IKEv2": request, "IKEv1": probe} {
		if report, _ := ScanClient(message); len(report.Problems) != 0 {
			t.Fatalf("%s: whole message: %q", name, report.Problems)
		}
		for length := range message {
			if report, reply := ScanClient(message[:length]); len(report.Problems) != 1 || reply != nil {
				t.Errorf("%s: %d of %d bytes: problems %q", name, length, len(message), report.Problems)
			}
		}
	}
	for length := range request {
		if _, err := parseIKEv2Message(request[:length]); err == nil {
			t.Errorf("reply: %d of %d bytes: no error", length, len(request))
		}
	}

	// A length that is too small, or past the end, in each payload.
	for _, at := range payloadStarts(request)[:3] {
		for _, wrong := range []uint16{3, 0xFFFF} {
			broken := slices.Clone(request)
			binary.BigEndian.PutUint16(broken[at+2:], wrong)
			report, _ := ScanClient(broken)
			_, err := parseIKEv2Message(broken)
			if len(report.Problems) != 1 || err == nil {
				t.Errorf("payload at %d with length %d: problems %q, %v", at, wrong, report.Problems, err)
			}
		}
	}

	// The same inside the proposals: the proposal's length, then the first
	// transform's.
	sa := buildSA([]proposal{{Transforms: []transform{{Type: transformEncryption, ID: 12, KeyBits: 128}}}})
	if got, err := parseSA(sa); err != nil || len(got) != 1 || got[0].Transforms[0].KeyBits != 128 {
		t.Errorf("proposals: %+v, %v", got, err)
	}
	for _, at := range []int{2, 10} {
		for _, wrong := range []uint16{7, 0xFFFF} {
			broken := slices.Clone(sa)
			binary.BigEndian.PutUint16(broken[at:], wrong)
			if _, err := parseSA(broken); err == nil {
				t.Errorf("proposals: length %d at %d accepted", wrong, at)
			}
		}
	}
	more := slices.Clone(sa)
	more[7]++ // one transform more than there is
	if _, err := parseSA(more); err == nil {
		t.Error("a missing transform was not noticed")
	}
}

// TestNotAnOpeningMessage: an answer, or another kind of exchange, is not a
// client's first message.
func TestNotAnOpeningMessage(t *testing.T) {
	request := buildIKEv2Request(ikeRequest{InitiatorSPI: newSPI(), Proposals: allProposals([]uint16{31}, nil), KeyExchangeGroup: 31, KeyExchangeData: make([]byte, 32)})
	for at, value := range map[int]byte{18: 35, 19: flagResponse} {
		changed := slices.Clone(request)
		changed[at] = value
		if report, _ := ScanClient(changed); len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "not an IKE_SA_INIT request") {
			t.Errorf("byte %d: %q", at, report.Problems)
		}
	}
	probe := buildIKEv1Probe(newSPI(), ikev1Offers[0])
	probe[18] = ikev1ExchangeInfo
	if report, _ := ScanClient(probe); len(report.Problems) != 1 || !strings.Contains(report.Problems[0], "not a Main Mode") {
		t.Errorf("IKEv1: %q", report.Problems)
	}
}

// TestAggressiveMode: named, with its danger.
func TestAggressiveMode(t *testing.T) {
	probe := buildIKEv1Probe(newSPI(), ikev1Offers[0])
	probe[18] = ikev1ExchangeAggressive
	report, _ := ScanClient(probe)
	if report.IKEv1Mode != "Aggressive Mode" || !strings.Contains(strings.Join(report.Notes, "\n"), "guess the key offline") {
		t.Errorf("mode %q, notes %q", report.IKEv1Mode, report.Notes)
	}
}

// TestIKEv1Attributes: values given at length are passed over, and unknown
// numbers are shown.
func TestIKEv1Attributes(t *testing.T) {
	long := []byte{0, 12, 0, 4, 0, 0, 0x70, 0x80} // a lifetime in 4 bytes
	attributes := slices.Concat(long, appendTV(appendTV(appendTV(appendTV(nil, 1, 5), 2, 2), 3, 1), 4, 14))
	if got := describeIKEv1Attributes(attributes); got != "3DES-CBC, SHA-1, pre-shared key, MODP-2048" {
		t.Errorf("got %q", got)
	}
	if got := describeIKEv1Attributes(appendTV(appendTV(nil, 1, 99), 14, 192)); !strings.HasPrefix(got, "unknown 99 192-bit, unknown 0, unknown 0, ") {
		t.Errorf("unknown numbers: %q", got)
	}
	if got := describeIKEv1Attributes([]byte{0, 12, 0, 9, 1}); !strings.HasPrefix(got, "unknown 0") {
		t.Errorf("cut short: %q", got)
	}
}

// TestClientAnnouncements: each feature once, unknown ones by number, and
// each signature hash.
func TestClientAnnouncements(t *testing.T) {
	report := &ikereport.ClientReport{}
	noteClientNotify(report, 40000, nil)
	noteClientNotify(report, 40000, nil)
	noteClientNotify(report, notifySignatureHashAlgorithms, []byte{0, 2, 0, 99, 7})
	if len(report.Features) != 2 || report.Features[0] != "notify type 40000" {
		t.Errorf("features %q", report.Features)
	}
	if got := names(report.SignatureHashes); len(got) != 2 || got[1] != "unknown hash 99" {
		t.Errorf("hashes %q", got)
	}
	if printable([]byte("ok\x7f")) || printable([]byte("ok\x1f")) || printable(nil) || !printable([]byte(" ~")) {
		t.Error("printable text not told from the rest")
	}
}

// TestInitiatorSPI: the same with and without the marker for port 4500.
func TestInitiatorSPI(t *testing.T) {
	message := append([]byte{1, 2, 3, 4, 5, 6, 7, 8}, make([]byte, 20)...)
	if got := InitiatorSPI(message); got != "0102030405060708" {
		t.Errorf("got %q", got)
	}
	if got := InitiatorSPI(append([]byte{0, 0, 0, 0}, message...)); got != "0102030405060708" {
		t.Errorf("with the marker: %q", got)
	}
	if InitiatorSPI(message[:27]) != "" || InitiatorSPI(nil) != "" {
		t.Error("a message too short to have one got one")
	}
}

// TestIKEv1Replies: only an accepted proposal shows IKEv1 to be enabled, in
// whichever payload it comes.
func TestIKEv1Replies(t *testing.T) {
	reply := func(first byte, body ...byte) []byte {
		message := append(make([]byte, 16), first, 0x10, ikev1ExchangeMainMode, 0)
		return append(append(message, make([]byte, 8)...), body...)
	}
	for name, test := range map[string]struct {
		message []byte
		want    string
		enabled bool
	}{
		"accepted":               {reply(ikev1PayloadSA, 0, 0, 0, 4), "IKEv1 is enabled", true},
		"accepted, second":       {reply(ikev1PayloadVendorID, ikev1PayloadSA, 0, 0, 5, 9, 0, 0, 0, 4), "IKEv1 is enabled", true},
		"no proposal":            {reply(ikev1PayloadVendorID, 0, 0, 0, 4), ikev1Refused, false},
		"nothing at all":         {reply(0), ikev1Refused, false},
		"length too small":       {reply(ikev1PayloadSA, 0, 0, 0, 3), ikev1Refused, false},
		"length past the end":    {reply(ikev1PayloadSA, 0, 0, 0, 5), ikev1Refused, false},
		"too short for a header": {make([]byte, 27), "", false},
		"IKEv2":                  {append(append(make([]byte, 17), 0x20), make([]byte, 10)...), "", false},
	} {
		if got, enabled := describeIKEv1Reply(test.message); enabled != test.enabled || !strings.HasPrefix(got, test.want) || (test.want == "") != (got == "") {
			t.Errorf("%s: %q, %v", name, got, enabled)
		}
	}
}

// TestRefusedGroupsNote words one group and several.
func TestRefusedGroupsNote(t *testing.T) {
	if one, two := refusedGroupsNote([]string{"A"}), refusedGroupsNote([]string{"A", "B"}); !strings.Contains(one, "genuine key for it") || !strings.Contains(two, "accepts A, B when") {
		t.Errorf("%q\n%q", one, two)
	}
}
