package ike

// These tests run the scanner against a stand-in IKE server on this
// computer. The stand-in reads our real requests, applies a configurable
// list of supported algorithms, and answers the way RFC 7296 says a server
// must: accept, reject with NO_PROPOSAL_CHOSEN, ask for a different group
// with INVALID_KE_PAYLOAD, ask for a cookie, or answer in IKEv1.

import (
	"bytes"
	"encoding/binary"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	ikesubject "github.com/clavesight/clavesight/internal/subject/ike"
)

// serverPolicy says what the stand-in server supports.
type serverPolicy struct {
	encryption      []transform // ID and key length
	prf             []uint16
	integrity       []uint16
	groups          []uint16
	additional      []uint16 // post-quantum additional key exchanges
	requireCookie   bool
	speaksIKEv1     bool // answer IKEv1, refusing unless acceptsIKEv1
	acceptsIKEv1    bool
	natTraversal    bool // expect and send the 4-byte non-ESP marker
	silent          bool // never answer at all
	signatureHashes []uint16

	// groupsFor limits an encryption algorithm (by number) to certain
	// groups, like a server with several proposals.
	groupsFor map[uint16][]uint16

	// requireAdditional refuses offers without a post-quantum exchange.
	requireAdditional bool

	// preferClassical chooses a proposal without a post-quantum exchange if
	// there is one, whatever the client's order.
	preferClassical bool

	// loseClassical gives no answer to an offer without a post-quantum
	// exchange, as if every such message or reply were lost.
	loseClassical bool

	// loseAdditional gives no answer to an offer with one, as a device that
	// drops messages it does not understand would.
	loseAdditional bool

	// ignoreAdditional accepts offers whatever post-quantum exchange they
	// name, as Windows does.
	ignoreAdditional bool

	// unusableGroups are agreed to in the offer but refused once a key for
	// them is sent (NO_PROPOSAL_CHOSEN), as strongSwan in FIPS mode does
	// with Curve25519.
	unusableGroups []uint16

	// alter, if set, changes a reply (nil for silence) before it is sent, or
	// makes up another: for servers that answer oddly.
	alter func(request, reply []byte) []byte
}

// supports reports whether the policy includes a transform.
func (p serverPolicy) supports(t transform) bool {
	switch t.Type {
	case transformEncryption:
		for _, e := range p.encryption {
			if e.ID == t.ID && e.KeyBits == t.KeyBits {
				return true
			}
		}
	case transformPRF:
		return containsID(p.prf, t.ID)
	case transformIntegrity:
		return containsID(p.integrity, t.ID)
	case transformKeyExchange:
		return containsID(p.groups, t.ID)
	case transformAdditional1:
		return containsID(p.additional, t.ID)
	}
	return false
}

// startServer starts the stand-in server and returns its address.
func startServer(t *testing.T, policy serverPolicy) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	go func() {
		buffer := make([]byte, 65536)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			request := append([]byte{}, buffer[:n]...)
			if policy.natTraversal {
				if len(request) < 4 || !bytes.Equal(request[:4], []byte{0, 0, 0, 0}) {
					continue
				}
				request = request[4:]
			}
			reply := policy.answer(request)
			if policy.alter != nil {
				reply = policy.alter(request, reply)
			}
			if reply == nil {
				continue // stay silent
			}
			if policy.natTraversal {
				reply = append([]byte{0, 0, 0, 0}, reply...)
			}
			conn.WriteTo(reply, from)
		}
	}()
	return conn.LocalAddr().String()
}

// answer works out the server's reply to one request, or nil for silence.
func (p serverPolicy) answer(request []byte) []byte {
	if p.silent || len(request) < 28 {
		return nil
	}
	spi := request[:8]

	if request[17]>>4 == 1 { // IKEv1
		if !p.speaksIKEv1 {
			return nil
		}
		if p.acceptsIKEv1 {
			// An (empty) SA payload is what shows acceptance.
			message := append([]byte{}, spi...)
			message = append(message, make([]byte, 8)...)
			message = append(message, ikev1PayloadSA, 0x10, ikev1ExchangeMainMode, 0, 0, 0, 0, 0)
			message = binary.BigEndian.AppendUint32(message, 32)
			return append(message, 0, 0, 0, 4)
		}
		// IKEv1 notification: NO-PROPOSAL-CHOSEN.
		body := []byte{0, 0, 0, 1, 1, 0}
		body = binary.BigEndian.AppendUint16(body, ikev1NoProposalChosen)
		message := append([]byte{}, spi...)
		message = append(message, make([]byte, 8)...)
		message = append(message, ikev1PayloadNotification, 0x10, 5, 0, 0, 0, 0, 0)
		message = binary.BigEndian.AppendUint32(message, uint32(28+4+len(body)))
		message = append(message, 0, 0)
		message = binary.BigEndian.AppendUint16(message, uint16(4+len(body)))
		return append(message, body...)
	}

	// Read the IKEv2 request: the proposals, our key's group, any cookie.
	var proposals []proposal
	var keyGroup uint16
	hasCookie := false
	next := request[16]
	rest := request[28:]
	for next != payloadNone && len(rest) >= 4 {
		length := int(binary.BigEndian.Uint16(rest[2:4]))
		body := rest[4:length]
		switch next {
		case payloadSA:
			proposals, _ = parseSA(body)
		case payloadKeyExchange:
			keyGroup = binary.BigEndian.Uint16(body[0:2])
		case payloadNotify:
			if binary.BigEndian.Uint16(body[2:4]) == notifyCookie {
				hasCookie = true
			}
		}
		next = rest[0]
		rest = rest[length:]
	}

	if p.requireCookie && !hasCookie {
		return reply(spi, payload{payloadNotify, notifyBody(notifyCookie, []byte("cookie-123"))})
	}

	// Accept the first proposal where every type of transform offered
	// has at least one supported choice.
	if p.preferClassical {
		slices.SortStableFunc(proposals, func(a, b proposal) int {
			extra := func(p proposal) int {
				if hasPostQuantum([]proposal{p}) {
					return 1
				}
				return 0
			}
			return extra(a) - extra(b)
		})
	}
	for _, offered := range proposals {
		chosen := map[byte]transform{}
		ok := true
		for _, transformType := range []byte{transformEncryption, transformPRF, transformIntegrity, transformKeyExchange, transformAdditional1} {
			present := false
			for _, t := range offered.Transforms {
				if t.Type != transformType || (p.ignoreAdditional && t.Type == transformAdditional1) {
					continue
				}
				present = true
				if transformType == transformAdditional1 && p.loseAdditional {
					return nil
				}
				// The encryption is chosen first, so its limit on groups
				// can be applied when the group is chosen.
				allowed, limited := p.groupsFor[chosen[transformEncryption].ID]
				if transformType == transformKeyExchange && limited && !containsID(allowed, t.ID) {
					continue
				}
				if _, done := chosen[transformType]; !done && p.supports(t) {
					chosen[transformType] = t
				}
			}
			if _, found := chosen[transformType]; present && !found {
				ok = false
			}
		}
		if _, found := chosen[transformAdditional1]; p.loseClassical && !found {
			return nil
		}
		if _, found := chosen[transformAdditional1]; p.requireAdditional && !found {
			ok = false
		}
		if !ok {
			continue
		}

		group := chosen[transformKeyExchange].ID
		if group != keyGroup {
			return reply(spi, payload{payloadNotify, notifyBody(notifyInvalidKEPayload, binary.BigEndian.AppendUint16(nil, group))})
		}
		if containsID(p.unusableGroups, group) {
			return reply(spi, payload{payloadNotify, notifyBody(notifyNoProposalChosen, nil)})
		}

		// A full, successful reply.
		picked := proposal{}
		for _, transformType := range []byte{transformEncryption, transformPRF, transformIntegrity, transformKeyExchange, transformAdditional1} {
			if t, found := chosen[transformType]; found {
				picked.Transforms = append(picked.Transforms, t)
			}
		}
		hashes := []byte{}
		for _, h := range p.signatureHashes {
			hashes = binary.BigEndian.AppendUint16(hashes, h)
		}
		keyExchange := binary.BigEndian.AppendUint16(nil, group)
		keyExchange = append(keyExchange, 0, 0)
		keyExchange = append(keyExchange, make([]byte, keyExchangeSize(group))...)
		return reply(spi,
			payload{payloadSA, buildSA([]proposal{picked})},
			payload{payloadKeyExchange, keyExchange},
			payload{payloadNonce, make([]byte, 32)},
			payload{payloadCertificateRequest, append([]byte{certificateEncodingX509Sign}, make([]byte, 20)...)},
			payload{payloadNotify, notifyBody(notifySignatureHashAlgorithms, hashes)},
			payload{payloadNotify, notifyBody(notifyFragmentationSupported, nil)},
		)
	}
	return reply(spi, payload{payloadNotify, notifyBody(notifyNoProposalChosen, nil)})
}

// reply builds an IKE_SA_INIT response message.
func reply(spi []byte, payloads ...payload) []byte {
	message := buildMessage(spi, payloads)
	copy(message[8:16], []byte("RESPONDR")) // responder SPI
	message[19] = flagResponse
	return message
}

// names returns just the algorithm names from a report list.
func names(list []ikereport.AlgorithmReport) []string {
	result := []string{}
	for _, a := range list {
		result = append(result, a.Name)
	}
	return result
}

// checkNames checks a report list holds exactly the expected names.
func checkNames(t *testing.T, what string, got []ikereport.AlgorithmReport, want []string) {
	t.Helper()
	if strings.Join(names(got), " | ") != strings.Join(want, " | ") {
		t.Errorf("%s:\n got  %v\n want %v", what, names(got), want)
	}
}

func TestModernServer(t *testing.T) {
	t.Parallel()
	address := startServer(t, serverPolicy{
		encryption:      []transform{{transformEncryption, 20, 256}, {transformEncryption, 12, 256}},
		prf:             []uint16{5, 6},
		integrity:       []uint16{12},
		groups:          []uint16{19, 31, 14},
		additional:      []uint16{36},
		requireCookie:   true,
		signatureHashes: []uint16{2, 3, 4},
	})

	report := (&Scanner{Address: address, Timeout: time.Second}).Scan()

	if !report.IKEv2Supported {
		t.Fatalf("IKEv2 not detected; problems: %v", report.Problems)
	}
	if len(report.Problems) != 0 {
		t.Errorf("unexpected problems: %v", report.Problems)
	}
	checkNames(t, "key exchange", report.KeyExchange, []string{"Curve25519", "ECP-256 (NIST P-256)", "MODP-2048"})
	checkNames(t, "encryption", report.Encryption, []string{"AES-GCM-16 (256-bit key)", "AES-CBC (256-bit key)"})
	checkNames(t, "PRF", report.PRF, []string{"HMAC-SHA2-384", "HMAC-SHA2-256"})
	checkNames(t, "integrity", report.Integrity, []string{"HMAC-SHA2-256-128"})
	checkNames(t, "post-quantum", report.PostQuantumKeyExchange, []string{"ML-KEM-768"})
	checkNames(t, "signature hashes", report.SignatureHashes, []string{"SHA2-256", "SHA2-384", "SHA2-512"})
	if report.PostQuantumRequired == nil || *report.PostQuantumRequired {
		t.Errorf("ML-KEM required = %v, want no: it is only accepted", report.PostQuantumRequired)
	}

	if report.IKEv1Detected || report.IKEv1 != "not detected" {
		t.Errorf("IKEv1 = %q, want not detected", report.IKEv1)
	}
	if report.ServerChoice == nil || report.ServerChoice.Encryption != "AES-GCM-16 (256-bit key)" || report.ServerChoice.KeyExchange != "Curve25519" {
		t.Errorf("server choice = %+v", report.ServerChoice)
	}
	if !report.CertificateRequested || report.CertificateAuthoritiesRequested != 1 {
		t.Errorf("certificate request = %v / %d, want true / 1", report.CertificateRequested, report.CertificateAuthoritiesRequested)
	}
}

func TestLegacyServer(t *testing.T) {
	t.Parallel()
	// Similar to an old VPN gateway: 3DES, SHA-1, MODP-1024, and IKEv1.
	address := startServer(t, serverPolicy{
		encryption:      []transform{{transformEncryption, 3, 0}, {transformEncryption, 12, 128}},
		prf:             []uint16{2, 5},
		integrity:       []uint16{2, 12},
		groups:          []uint16{2, 14},
		speaksIKEv1:     true,
		acceptsIKEv1:    true,
		signatureHashes: []uint16{1, 2},
	})

	report := (&Scanner{Address: address, Timeout: time.Second}).Scan()

	// The scanner reports facts; classifying them is the policy
	// package's job (and is tested there).
	checkNames(t, "key exchange", report.KeyExchange, []string{"MODP-2048", "MODP-1024"})
	checkNames(t, "encryption", report.Encryption, []string{"AES-CBC (128-bit key)", "3DES"})
	checkNames(t, "PRF", report.PRF, []string{"HMAC-SHA2-256", "HMAC-SHA1"})
	checkNames(t, "integrity", report.Integrity, []string{"HMAC-SHA2-256-128", "HMAC-SHA1-96"})
	checkNames(t, "signature hashes", report.SignatureHashes, []string{"SHA-1", "SHA2-256"})
	if !report.IKEv1Detected || !strings.Contains(report.IKEv1, "IKEv1 is enabled") {
		t.Errorf("IKEv1 = %v / %q, want detected", report.IKEv1Detected, report.IKEv1)
	}
	if report.KeyExchange[0].Primitives[0] != "FFDH-2048" {
		t.Errorf("MODP-2048 primitives = %v, want FFDH-2048", report.KeyExchange[0].Primitives)
	}
	if len(report.PostQuantumKeyExchange) != 0 {
		t.Errorf("unexpected post-quantum support: %v", names(report.PostQuantumKeyExchange))
	}
}

// A server may allow an algorithm with some groups only. All of them must
// still be found.
func TestAlgorithmsTiedToGroups(t *testing.T) {
	t.Parallel()
	address := startServer(t, serverPolicy{
		encryption: []transform{{transformEncryption, 20, 256}, {transformEncryption, 12, 256}},
		prf:        []uint16{5},
		integrity:  []uint16{12},
		groups:     []uint16{20, 14},
		groupsFor:  map[uint16][]uint16{20: {20}, 12: {14}},
	})

	report := (&Scanner{Address: address, Timeout: time.Second}).Scan()
	checkNames(t, "encryption", report.Encryption, []string{"AES-GCM-16 (256-bit key)", "AES-CBC (256-bit key)"})
	checkNames(t, "integrity", report.Integrity, []string{"HMAC-SHA2-256-128"})
}

// A hardened server may refuse any offer without ML-KEM.
func TestServerRequiringPostQuantum(t *testing.T) {
	t.Parallel()
	address := startServer(t, serverPolicy{
		encryption:        []transform{{transformEncryption, 20, 256}},
		prf:               []uint16{6},
		groups:            []uint16{31},
		additional:        []uint16{36},
		requireAdditional: true,
	})

	report := (&Scanner{Address: address, Timeout: time.Second}).Scan()
	checkNames(t, "key exchange", report.KeyExchange, []string{"Curve25519"})
	checkNames(t, "encryption", report.Encryption, []string{"AES-GCM-16 (256-bit key)"})
	checkNames(t, "post-quantum", report.PostQuantumKeyExchange, []string{"ML-KEM-768"})
	if !report.RequiresPostQuantum() {
		t.Error("ML-KEM not reported as required")
	}
	if len(report.Problems) != 0 || report.ServerChoice == nil {
		t.Errorf("problems = %v, server choice = %+v", report.Problems, report.ServerChoice)
	}
}

// A lost answer to the offer without ML-KEM must not count as a refusal.
func TestRequirementNotKnown(t *testing.T) {
	t.Parallel()
	address := startServer(t, serverPolicy{
		encryption:    []transform{{transformEncryption, 20, 256}},
		prf:           []uint16{6},
		groups:        []uint16{31},
		additional:    []uint16{36},
		loseClassical: true,
	})

	// The probe alone: a server losing every offer without ML-KEM would
	// not get as far as this in a whole scan.
	s := &Scanner{Address: address, Timeout: 300 * time.Millisecond}
	if required := s.requiresMLKEM([]uint16{31}); required != nil {
		t.Errorf("ML-KEM required = %v, want not known", *required)
	}
	if len(s.problems) != 1 {
		t.Errorf("problems = %v, want one saying it could not be checked", s.problems)
	}
}

// ML-KEM can be the first exchange, with no Diffie-Hellman group at all, or
// offered beside one, which leaves it optional.
func TestMLKEMAsFirstExchange(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		groups   []uint16
		want     []string
		required bool
	}{
		{"alone", []uint16{36}, []string{"ML-KEM-768"}, true},
		{"512 alone, with the built-in key", []uint16{35}, []string{"ML-KEM-512"}, true},
		{"beside a group", []uint16{36, 19}, []string{"ML-KEM-768", "ECP-256 (NIST P-256)"}, false},
	} {
		address := startServer(t, serverPolicy{
			encryption: []transform{{transformEncryption, 20, 256}},
			prf:        []uint16{6},
			groups:     c.groups,
		})

		report := (&Scanner{Address: address, Timeout: time.Second}).Scan()
		checkNames(t, c.name+": key exchange", report.KeyExchange, c.want)
		if report.PostQuantumRequired == nil || *report.PostQuantumRequired != c.required {
			t.Errorf("%s: ML-KEM required = %v, want %v", c.name, report.PostQuantumRequired, c.required)
		}
		if len(report.Problems) != 0 || report.ServerChoice == nil {
			t.Errorf("%s: problems = %v, server choice = %+v", c.name, report.Problems, report.ServerChoice)
		}
		line := ikesubject.Subject{}.Summary(&netreport.Server{IKE: report}).KeyExchange.String()
		if strings.HasPrefix(line, "PQ only") != c.required {
			t.Errorf("%s: key exchange = %q", c.name, line)
		}
	}
}

// Every real key must be the size the table gives, or a server refuses it.
func TestRealKeySizes(t *testing.T) {
	t.Parallel()
	for _, group := range ikereport.FirstExchanges() {
		if key := realKey(group.ID); key != nil && len(key) != group.KeyExchangeBytes {
			t.Errorf("%s: key of %d bytes, want %d", group.Name, len(key), group.KeyExchangeBytes)
		}
	}
}

// A refusal in IKEv1 does not show that IKEv1 is switched on.
func TestIKEv1Refusal(t *testing.T) {
	t.Parallel()
	address := startServer(t, serverPolicy{
		encryption:  []transform{{transformEncryption, 20, 256}},
		prf:         []uint16{5},
		groups:      []uint16{19},
		speaksIKEv1: true,
	})

	report := (&Scanner{Address: address, Timeout: time.Second}).Scan()
	if report.IKEv1Detected || report.IKEv1 != ikev1Refused {
		t.Errorf("IKEv1 = %v / %q, want not detected, refused", report.IKEv1Detected, report.IKEv1)
	}
}

// A server that ignores the post-quantum part of an offer must not be
// reported as supporting it.
func TestServerIgnoringPostQuantum(t *testing.T) {
	t.Parallel()
	address := startServer(t, serverPolicy{
		encryption:       []transform{{transformEncryption, 12, 128}},
		prf:              []uint16{2},
		integrity:        []uint16{2},
		groups:           []uint16{2},
		ignoreAdditional: true,
	})

	report := (&Scanner{Address: address, Timeout: time.Second}).Scan()
	checkNames(t, "post-quantum", report.PostQuantumKeyExchange, []string{})
	if len(report.Problems) != 0 || report.ServerChoice == nil {
		t.Errorf("problems = %v, server choice = %+v", report.Problems, report.ServerChoice)
	}
	if !strings.Contains(strings.Join(report.Notes, "\n"), "ignores the post-quantum part") {
		t.Errorf("notes %q", report.Notes)
	}
}

func TestNATTraversalPort(t *testing.T) {
	t.Parallel()
	address := startServer(t, serverPolicy{
		encryption:   []transform{{transformEncryption, 20, 256}},
		prf:          []uint16{5},
		groups:       []uint16{19},
		natTraversal: true,
	})

	report := (&Scanner{Address: address, Timeout: time.Second, NATTraversal: true}).Scan()
	if !report.IKEv2Supported {
		t.Fatalf("IKEv2 not detected over NAT traversal; problems: %v", report.Problems)
	}
	checkNames(t, "key exchange", report.KeyExchange, []string{"ECP-256 (NIST P-256)"})
}

func TestSilentServer(t *testing.T) {
	t.Parallel()
	// A server that never answers.
	address := startServer(t, serverPolicy{silent: true})

	report := (&Scanner{Address: address, Timeout: 600 * time.Millisecond}).Scan()
	if report.IKEv2Supported {
		t.Error("IKEv2 reported as supported by a silent server")
	}
	if !report.Silent {
		t.Error("not said to be silent")
	}
	if len(report.Problems) == 0 || !strings.Contains(report.Problems[0], "no IKEv2 answer") {
		t.Errorf("problems = %v, want a 'no IKEv2 answer' problem", report.Problems)
	}
}

// A server set up for IKEv1 only still answers IKEv2, refusing every offer
// (strongSwan, as in OPNsense, does this).
func TestIKEv1OnlyServer(t *testing.T) {
	t.Parallel()
	address := startServer(t, serverPolicy{speaksIKEv1: true, acceptsIKEv1: true})

	report := (&Scanner{Address: address, Timeout: time.Second}).Scan()
	if report.IKEv2Supported || !report.IKEv2Refused {
		t.Errorf("IKEv2 supported = %v, refused = %v; want false, true", report.IKEv2Supported, report.IKEv2Refused)
	}
	if !report.IKEv1Detected {
		t.Error("IKEv1 not detected")
	}
}

// TestServerRefusingItsFirstGroup: a server that agrees to Curve25519 but
// cannot use it (strongSwan in FIPS mode) refuses the full offer made with
// it. The scan then tries the next group, so the server's choice is still
// found, and a note says which group failed.
func TestServerRefusingItsFirstGroup(t *testing.T) {
	t.Parallel()
	address := startServer(t, serverPolicy{
		encryption:      []transform{{transformEncryption, 20, 256}},
		prf:             []uint16{6},
		groups:          []uint16{31, 19},
		unusableGroups:  []uint16{31},
		signatureHashes: []uint16{2},
	})

	report := (&Scanner{Address: address, Timeout: time.Second}).Scan()

	if len(report.Problems) != 0 {
		t.Errorf("unexpected problems: %v", report.Problems)
	}
	checkNames(t, "key exchange", report.KeyExchange, []string{"Curve25519", "ECP-256 (NIST P-256)"})
	if report.ServerChoice == nil || report.ServerChoice.KeyExchange != "ECP-256 (NIST P-256)" {
		t.Errorf("server choice = %+v", report.ServerChoice)
	}
	if !slices.Contains(report.Notes, refusedGroupsNote([]string{"Curve25519"})) {
		t.Errorf("notes = %q", report.Notes)
	}
}
