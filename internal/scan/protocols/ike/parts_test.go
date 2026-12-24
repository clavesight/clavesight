package ike

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
)

// TestRequestAsWritten: the request byte by byte where a server would refuse a
// wrong one: the marks that end each list, the key lengths and the nonce.
func TestRequestAsWritten(t *testing.T) {
	cbc, gcm := transform{transformEncryption, 12, 128}, transform{transformEncryption, 20, 256}
	want := []byte{
		2, 0, 0, 28, 1, protocolIKE, 0, 2, // proposal 1 of 2, two transforms
		3, 0, 0, 12, 1, 0, 0, 12, 0x80, 14, 0, 128,
		0, 0, 0, 8, 2, 0, 0, 5,
		0, 0, 0, 20, 2, protocolIKE, 0, 1, // the last proposal
		0, 0, 0, 12, 1, 0, 0, 20, 0x80, 14, 1, 0,
	}
	if got := buildSA([]proposal{{Transforms: []transform{cbc, {transformPRF, 5, 0}}}, {Transforms: []transform{gcm}}}); !bytes.Equal(got, want) {
		t.Errorf("got  %x\nwant %x", got, want)
	}

	types := func(r ikeRequest) (kinds []byte, nonce []byte) {
		for _, p := range payloadsOf(buildIKEv2Request(r)) {
			kinds = append(kinds, p.Type)
			if p.Type == payloadNonce {
				nonce = p.Body
			}
		}
		return kinds, nonce
	}
	r := ikeRequest{InitiatorSPI: newSPI(), Proposals: []proposal{{Transforms: []transform{gcm}}}}
	plain := []byte{payloadSA, payloadKeyExchange, payloadNonce, payloadNotify, payloadNotify, payloadNotify}
	kinds, first := types(r)
	_, second := types(r)
	if !bytes.Equal(kinds, plain) || len(first) != 32 || bytes.Equal(first, second) {
		t.Errorf("payloads %v, nonces %x and %x", kinds, first, second)
	}
	r.Cookie, r.Nonce = []byte("c"), bytes.Repeat([]byte{7}, 32)
	if kinds, nonce := types(r); !bytes.Equal(kinds, append([]byte{payloadNotify}, plain...)) || !bytes.Equal(nonce, r.Nonce) {
		t.Errorf("with a cookie: payloads %v, nonce %x", kinds, nonce)
	}
}

// TestShortPartsOfAReply: a payload too short to hold its fields is passed
// over, and damaged proposals are an error.
func TestShortPartsOfAReply(t *testing.T) {
	response, err := parseIKEv2Message(reply(newSPI(),
		payload{payloadNotify, []byte{0, 0, 0}},
		payload{payloadNotify, []byte{0, 4, 0, 14, 1, 2, 3}},           // says 4 bytes of SPI, has 3
		payload{payloadNotify, []byte{0, 4, 0, 17, 1, 2, 3, 4, 0, 31}}, // has them
		payload{payloadKeyExchange, []byte{0}},
		payload{payloadCertificateRequest, nil},
		payload{payloadCertificateRequest, []byte{1}},
		payload{payloadCertificateRequest, append([]byte{certificateEncodingX509Sign}, make([]byte, 40)...)},
		payload{payloadSA, nil},
	))
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Notifies) != 1 || response.Notifies[0].Type != 17 || !bytes.Equal(response.Notifies[0].Data, []byte{0, 31}) {
		t.Errorf("notifies %+v", response.Notifies)
	}
	if response.Chosen != nil || response.KeyExchangeGroup != 0 || response.CertificateRequests != 1 || response.CertificateAuthorities != 2 {
		t.Errorf("read %+v", response)
	}
	if _, err := parseIKEv2Message(append(reply(newSPI(), payload{payloadNonce, nil})[:28], 41, 0, 0, 4)); err == nil {
		t.Error("a chain that goes on past the end was accepted")
	}

	whole := buildSA([]proposal{{Transforms: []transform{{transformEncryption, 20, 256}, {transformPRF, 5, 0}}}})
	for name, change := range map[string]func(sa []byte) []byte{
		"proposal header cut":  func(sa []byte) []byte { return sa[:7] },
		"proposal too long":    func(sa []byte) []byte { sa[3]++; return sa },
		"proposal too short":   func(sa []byte) []byte { sa[3] = 7; return sa },
		"SPI past the end":     func(sa []byte) []byte { sa[6] = 200; return sa },
		"a transform too many": func(sa []byte) []byte { sa[7]++; return sa },
		"transform too long":   func(sa []byte) []byte { sa[8+12+3]++; return sa },
		"transform too short":  func(sa []byte) []byte { sa[8+3] = 7; return sa },
	} {
		if got, err := parseSA(change(slices.Clone(whole))); err == nil {
			t.Errorf("%s: read as %+v", name, got)
		}
	}
	// Another attribute is not the key length.
	other := slices.Clone(whole)
	other[8+8+1] = 15
	if got, err := parseSA(other); err != nil || got[0].Transforms[0].KeyBits != 0 {
		t.Errorf("another attribute: %+v, %v", got, err)
	}
}

// clientMessage is an opening message holding these payloads.
func clientMessage(payloads ...payload) []byte { return buildMessage(newSPI(), payloads) }

// TestClientProposalsInFull: every kind of transform a client can offer, in
// its place.
func TestClientProposalsInFull(t *testing.T) {
	offer := proposal{Transforms: []transform{
		{transformEncryption, 23, 192}, {transformPRF, 5, 0}, {transformIntegrity, 0, 0}, {transformIntegrity, 12, 0},
		{transformKeyExchange, 0, 0}, {transformKeyExchange, 31, 0}, {transformKeyExchange, 999, 0},
		{transformAdditional1, 36, 0}, {transformAdditional1, 0, 0}, {transformAdditional1 + 6, 19, 0}, {transformAdditional1 + 7, 36, 0}, {5, 1, 0},
	}}
	report, answer := ScanClient(clientMessage(
		payload{payloadSA, buildSA([]proposal{offer, {Transforms: []transform{{transformEncryption, 20, 256}}}})},
		payload{payloadKeyExchange, []byte{0, 31, 0}},
		payload{payloadNotify, []byte{0, 0, 0}},
		payload{payloadNotify, []byte{0, 9, 0, 1}},
		payload{payloadVendorID, []byte("Test VPN")},
		payload{payloadVendorID, unhex(t, "882fe56d6fd20dbc2251613b2ebe5beb01")},
	))
	if answer == nil || len(report.Problems) != 0 || len(report.Proposals) != 2 {
		t.Fatalf("problems %q, proposals %+v", report.Problems, report.Proposals)
	}
	got := report.Proposals[0]
	checkNames(t, "encryption", got.Encryption, []string{"Camellia-CBC (192-bit key)"})
	if got.Encryption[0].KeyBits != 192 {
		t.Errorf("key bits %v", got.Encryption[0].KeyBits)
	}
	checkNames(t, "PRF", got.PRF, []string{"HMAC-SHA2-256"})
	checkNames(t, "integrity", got.Integrity, []string{"HMAC-SHA2-256-128"})
	checkNames(t, "key exchange", got.KeyExchange, []string{"Curve25519", "unknown (ID 999)"})
	rounds := got.AdditionalKeyExchanges
	if len(rounds) != 2 || rounds[0].Round != 1 || !rounds[0].Optional || rounds[1].Round != 7 || rounds[1].Optional {
		t.Fatalf("rounds %+v", rounds)
	}
	checkNames(t, "round 1", rounds[0].Algorithms, []string{"ML-KEM-768"})
	checkNames(t, "round 7", rounds[1].Algorithms, []string{"ECP-256 (NIST P-256)"})

	if report.KeyExchangeSent != nil || len(report.Features) != 0 {
		t.Errorf("short payloads were read: key %+v, features %q", report.KeyExchangeSent, report.Features)
	}
	if want := []string{`"Test VPN" (546573742056504e)`, "strongSwan (882fe56d6fd20dbc2251613b2ebe5beb01)"}; !slices.Equal(report.VendorIDs, want) {
		t.Errorf("vendors %q", report.VendorIDs)
	}
	notes := strings.Join(report.Notes, "\n")
	if strings.Count(notes, "additional key exchanges (RFC 9370)") != 1 || !strings.Contains(notes, "order of preference") {
		t.Errorf("notes %q", report.Notes)
	}

	// Without an additional exchange, nothing is said of one.
	report, _ = ScanClient(clientMessage(payload{payloadSA, buildSA([]proposal{{Transforms: []transform{{transformKeyExchange, 19, 0}}}})}))
	if strings.Contains(strings.Join(report.Notes, "\n"), "RFC 9370") {
		t.Errorf("notes %q", report.Notes)
	}
}

// TestDamagedClientMessages: each is a problem, with no answer sent back.
func TestDamagedClientMessages(t *testing.T) {
	sa := payload{payloadSA, buildSA([]proposal{{Transforms: []transform{{transformKeyExchange, 19, 0}}}})}
	version := func(message []byte, v byte) []byte { message[17] = v; return message }
	goesOn := clientMessage(sa)
	goesOn[28] = payloadNonce
	for name, c := range map[string]struct {
		message []byte
		problem string
	}{
		"nothing":          {nil, "too short"},
		"marker only":      {[]byte{0, 0, 0, 0}, "too short"},
		"three bytes":      {[]byte{0, 0, 0}, "too short"},
		"version 3":        {version(clientMessage(sa), 0x30), "unknown IKE version 3"},
		"no proposals":     {clientMessage(payload{payloadNonce, make([]byte, 16)}), "has no proposals"},
		"damaged proposal": {clientMessage(payload{payloadSA, []byte{1}}), "could not read the client's proposals"},
		"chain goes on":    {goesOn, "is cut short"},
	} {
		report, answer := ScanClient(c.message)
		if answer != nil || len(report.Problems) != 1 || !strings.Contains(report.Problems[0], c.problem) {
			t.Errorf("%s: problems %q, answer %x", name, report.Problems, answer)
		}
	}
}

// v1Message is an IKEv1 Main Mode opening holding these payloads.
func v1Message(payloads ...payload) []byte {
	message := buildMessage(newSPI(), payloads)
	message[17], message[18], message[19] = 0x10, ikev1ExchangeMainMode, 0
	return message
}

// TestIKEv1ClientInFull: every transform, key and vendor of an IKEv1 client,
// and the answer it is given.
func TestIKEv1ClientInFull(t *testing.T) {
	attributes := []byte{0x80, 1, 0, 7, 0x80, 14, 1, 0, 0x80, 2, 0, 4, 0x80, 3, 0, 1, 0x80, 4, 0, 14}
	one := append([]byte{3, 0, 0, byte(8 + len(attributes)), 1, 1, 0, 0}, attributes...)
	last := slices.Clone(one)
	last[0] = 0
	body := slices.Concat(one, last)
	single := append([]byte{0, 0, 0, byte(8 + len(body)), 1, 1, 0, 2}, body...)
	start := []byte{0, 0, 0, 1, 0, 0, 0, 1} // DOI and situation
	const line = "AES-CBC 256-bit, SHA2-256, pre-shared key, MODP-2048"

	message := v1Message(payload{ikev1PayloadSA, slices.Concat(start, single, single)},
		payload{ikev1PayloadKeyExchange, make([]byte, 256)}, payload{ikev1PayloadVendorID, []byte{1, 2}})
	report, answer := ScanClient(message)
	if want := []string{line, line, line, line}; !slices.Equal(report.IKEv1Transforms, want) || report.KeyExchangeBytes != 256 || !slices.Equal(report.VendorIDs, []string{"0102"}) {
		t.Errorf("read %+v", report)
	}
	want := slices.Concat(message[:8], make([]byte, 8), []byte{ikev1PayloadNotification, 0x10, ikev1ExchangeInfo, 0, 0, 0, 0, 0, 0, 0, 0, 40,
		0, 0, 0, 12, 0, 0, 0, 1, 1, 0}, binary.BigEndian.AppendUint16(nil, ikev1NoProposalChosen))
	if !bytes.Equal(answer, want) {
		t.Errorf("answer %x\nwant   %x", answer, want)
	}

	// Damage: what came before it is kept, and with nothing kept there is a
	// problem.
	change := func(at int, value byte) []byte {
		changed := slices.Clone(single)
		changed[at] = value
		return changed
	}
	second := 8 + len(one)
	for name, c := range map[string]struct {
		sa    []byte
		lines int
	}{
		"second transform too short": {change(second+3, 7), 1}, "second transform too long": {change(second+3, 200), 1},
		"proposal too long": {change(3, 200), 0}, "proposal too short": {change(3, 7), 0}, "SPI past the end": {change(6, 200), 0},
	} {
		if got := ikev1Transforms(c.sa); len(got) != c.lines {
			t.Errorf("%s: %q", name, got)
		}
	}
	goesOn := v1Message(payload{ikev1PayloadSA, slices.Concat(start, single)})
	goesOn[28] = ikev1PayloadVendorID
	for name, c := range map[string]struct {
		message []byte
		problem string
	}{
		"no transforms": {v1Message(payload{ikev1PayloadVendorID, []byte{1}}), "has no transforms"},
		"short SA":      {v1Message(payload{ikev1PayloadSA, start[:7]}), "SA payload is too short"},
		"chain goes on": {goesOn, "is cut short"},
	} {
		if report, answer := ScanClient(c.message); answer != nil || len(report.Problems) != 1 || !strings.Contains(report.Problems[0], c.problem) {
			t.Errorf("%s: problems %q", name, report.Problems)
		}
	}
}

// TestClientHashes: known and unknown hashes, from that announcement alone.
func TestClientHashes(t *testing.T) {
	report := &ikereport.ClientReport{}
	noteClientNotify(report, notifyFragmentationSupported, []byte{0, 2})
	if len(report.SignatureHashes) != 0 {
		t.Errorf("hashes read from another announcement: %v", names(report.SignatureHashes))
	}
	noteClientNotify(report, notifySignatureHashAlgorithms, []byte{0, 2, 0, 99, 1})
	checkNames(t, "hashes", report.SignatureHashes, []string{"SHA2-256", "unknown hash 99"})
}
