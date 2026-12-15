package ikescan

// These tests check the client side (listening mode): decoding an IKE
// client's first message. The messages come from the server scanner's own
// builders, which make genuine initiator messages.

import (
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"strings"
	"testing"
)

// mlkemRound is an optional ML-KEM-768 additional key exchange (round 1),
// as a client adding post-quantum security would offer it.
var mlkemRound = []transform{
	{Type: transformAdditional1, ID: 36},
	{Type: transformAdditional1, ID: 0}, // "none": the round is optional
}

func TestScanClientIKEv2(t *testing.T) {
	group, key := realKeyExchange([]uint16{31})
	request := buildIKEv2Request(ikeRequest{
		InitiatorSPI:     newSPI(),
		Proposals:        allProposals([]uint16{31, 19, 14}, mlkemRound),
		KeyExchangeGroup: group,
		KeyExchangeData:  key,
	})

	report, reply := ScanClient(request)
	if len(report.Problems) != 0 {
		t.Fatalf("problems: %v", report.Problems)
	}
	if report.Version != "IKEv2" || len(report.Proposals) != 2 {
		t.Fatalf("version %q, %d proposals", report.Version, len(report.Proposals))
	}

	// Proposal 1 is AEAD only: no integrity algorithms.
	first := report.Proposals[0]
	if len(first.Encryption) != len(aeadOnly(ikereport.EncryptionAlgorithms)) || len(first.Integrity) != 0 || len(first.PRF) != len(ikereport.PRFAlgorithms) {
		t.Errorf("proposal 1: %d encryption, %d integrity, %d PRF", len(first.Encryption), len(first.Integrity), len(first.PRF))
	}
	if len(first.KeyExchange) != 3 || first.KeyExchange[0].Name != "Curve25519" {
		t.Errorf("proposal 1 groups: %+v", first.KeyExchange)
	}
	if len(first.AdditionalKeyExchanges) != 1 || !first.AdditionalKeyExchanges[0].Optional ||
		first.AdditionalKeyExchanges[0].Algorithms[0].Name != "ML-KEM-768" {
		t.Errorf("additional key exchanges: %+v", first.AdditionalKeyExchanges)
	}
	if len(report.Proposals[1].Integrity) != len(ikereport.IntegrityAlgorithms) {
		t.Errorf("proposal 2 integrity: %d", len(report.Proposals[1].Integrity))
	}

	if report.KeyExchangeSent == nil || report.KeyExchangeSent.Name != "Curve25519" || report.KeyExchangeBytes != 32 {
		t.Errorf("key sent: %+v, %d bytes", report.KeyExchangeSent, report.KeyExchangeBytes)
	}
	if len(report.SignatureHashes) != len(ikereport.SignatureHashes) {
		t.Errorf("signature hashes: %+v", report.SignatureHashes)
	}
	features := strings.Join(report.Features, "\n")
	for _, want := range []string{"IKE fragmentation", "intermediate exchange", "RFC 7427"} {
		if !strings.Contains(features, want) {
			t.Errorf("features lack %q: %v", want, report.Features)
		}
	}

	// The reply: an IKE_SA_INIT response saying NO_PROPOSAL_CHOSEN, for
	// the client's SPI.
	response, err := parseIKEv2Message(reply)
	if err != nil {
		t.Fatal(err)
	}
	if !response.IsResponse || string(response.InitiatorSPI) != string(request[0:8]) {
		t.Errorf("reply is not a response for this client: %+v", response)
	}
	if _, found := response.findNotify(notifyNoProposalChosen); !found {
		t.Errorf("reply lacks NO_PROPOSAL_CHOSEN: %+v", response.Notifies)
	}
}

func TestScanClientNATTraversalMarker(t *testing.T) {
	request := buildIKEv2Request(ikeRequest{
		InitiatorSPI: newSPI(), Proposals: allProposals([]uint16{19}, nil), KeyExchangeGroup: 19, KeyExchangeData: make([]byte, 64),
	})
	datagram := append([]byte{0, 0, 0, 0}, request...)
	report, reply := ScanClient(datagram)
	if len(report.Problems) != 0 || len(reply) < 4 || string(reply[:4]) != "\x00\x00\x00\x00" {
		t.Errorf("problems %v, reply starts % x", report.Problems, reply[:4])
	}
	if InitiatorSPI(datagram) != InitiatorSPI(request) || InitiatorSPI(request) == "" {
		t.Error("the SPI should be the same with or without the marker")
	}
}

// TestDescribeCamelliaCCM checks the Camellia-CCM IDs strongSwan clients
// offer by default (25, 26 and 27), which were once reported as "unknown".
func TestDescribeCamelliaCCM(t *testing.T) {
	cases := []struct {
		id         uint16
		name       string
		primitives string
	}{
		{25, "Camellia-CCM-8 (256-bit key)", "Camellia-256,CCM-8"},
		{26, "Camellia-CCM-12 (256-bit key)", "Camellia-256,CCM-12"},
		{27, "Camellia-CCM-16 (256-bit key)", "Camellia-256,CCM"},
	}
	for _, c := range cases {
		got := describeTransform(ikereport.EncryptionAlgorithms, transform{Type: transformEncryption, ID: c.id, KeyBits: 256})
		if got.Name != c.name || strings.Join(got.Primitives, ",") != c.primitives {
			t.Errorf("ID %d: %+v", c.id, got)
		}
	}
}

func TestDescribeTransformOtherKeyLength(t *testing.T) {
	// A key length the table does not list (Camellia-CBC with a 512-bit
	// key is not real; it only shows the name and primitives are adjusted).
	camellia := describeTransform(ikereport.EncryptionAlgorithms, transform{Type: transformEncryption, ID: 23, KeyBits: 512})
	if camellia.Name != "Camellia-CBC (512-bit key)" || strings.Join(camellia.Primitives, ",") != "Camellia-512,CBC" {
		t.Errorf("Camellia 512: %+v", camellia)
	}
	unknown := describeTransform(ikereport.PRFAlgorithms, transform{Type: transformPRF, ID: 99})
	if unknown.Name != "unknown (ID 99)" || len(unknown.Primitives) != 0 {
		t.Errorf("unknown PRF: %+v", unknown)
	}
}

func TestScanClientIKEv1(t *testing.T) {
	probe := buildIKEv1Probe(newSPI(), ikev1Offers[0])
	report, reply := ScanClient(probe)
	if len(report.Problems) != 0 || report.Version != "IKEv1" || report.IKEv1Mode != "Main Mode" {
		t.Fatalf("report: %+v", report)
	}
	// 4 encryptions x 3 hashes x 2 authentication methods x 2 groups.
	if len(report.IKEv1Transforms) != 48 || report.IKEv1Transforms[0] != "AES-CBC 256-bit, SHA2-256, pre-shared key, MODP-2048" {
		t.Errorf("%d transforms, first %q", len(report.IKEv1Transforms), report.IKEv1Transforms[0])
	}
	if answer, enabled := describeIKEv1Reply(reply); enabled || answer != ikev1Refused {
		t.Errorf("reply not understood as a refusal: %q", answer)
	}
}

func TestScanClientNotIKE(t *testing.T) {
	// Too short, and a 28-byte header claiming IKE version 3.
	version3 := make([]byte, 28)
	version3[17] = 0x30
	for _, datagram := range [][]byte{[]byte("hello"), version3} {
		report, reply := ScanClient(datagram)
		if reply != nil || len(report.Problems) != 1 {
			t.Errorf("%q: reply %v, problems %v", datagram, reply, report.Problems)
		}
	}
}

// TestBestFirstHasEachNameOnce: a name listed twice would have two places,
// and the policy would use the first, which may be in the wrong kind.
func TestBestFirstHasEachNameOnce(t *testing.T) {
	seen := map[string]bool{}
	for _, name := range ikereport.BestFirst() {
		if seen[name] {
			t.Errorf("%q is listed twice", name)
		}
		seen[name] = true
	}
	if len(seen) != len(ikereport.AllAlgorithmNames()) {
		t.Errorf("BestFirst has %d names, the tables %d", len(seen), len(ikereport.AllAlgorithmNames()))
	}
}
