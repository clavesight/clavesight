package ike

// This file is the client side of the IKE scanner: it reads the first
// message an IPsec VPN client (an IKE "initiator") sends when it connects
// to clavesight in listening mode (clavesight listen ... --protocol ike),
// and describes what it offers.
//
// As with TLS and SSH, the client lists everything in its first message:
//
//   - IKEv2: the IKE_SA_INIT request (RFC 7296), whose SA payload holds
//     the client's proposals (encryption, PRF, integrity, key exchange
//     groups and, since RFC 9370, additional key exchanges such as
//     ML-KEM), a public key for its favourite group, and notify payloads
//     announcing features such as the signature hashes it supports.
//   - IKEv1: the opening Main Mode or Aggressive Mode message, whose SA
//     payload lists transforms (encryption, hash, authentication method
//     and group, all in one).
//
// clavesight answers with "no proposal chosen", so the client gives up
// politely. UDP has no connections, so the listener hands this file one
// message at a time.

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/scalar"
)

// nonESPMarker is the 4 zero bytes in front of IKE messages on port 4500
// (NAT traversal, RFC 3948).
var nonESPMarker = []byte{0, 0, 0, 0}

// More payload and notify numbers needed only for clients.
const (
	ikev1PayloadKeyExchange = 4
	ikev1PayloadVendorID    = 13
	ikev1ExchangeAggressive = 4
	ikev1ExchangeInfo       = 5

	notifyNATDetectionSource = 16388
	notifyNATDetectionDest   = 16389
	notifyRedirectSupported  = 16406
	notifyChildlessSupported = 16418
)

// clientNotifyFeatures names the notify payloads that announce features.
var clientNotifyFeatures = map[uint16]string{
	notifyNATDetectionSource:        "NAT detection (RFC 7296)",
	notifyNATDetectionDest:          "NAT detection (RFC 7296)",
	notifyFragmentationSupported:    "IKE fragmentation (RFC 7383)",
	notifyIntermediateExchangeAllow: "intermediate exchange (RFC 9242, needed for post-quantum key exchange)",
	notifyUsePPK:                    "post-quantum preshared keys (RFC 8784)",
	notifyRedirectSupported:         "redirection to another gateway (RFC 5685)",
	notifyChildlessSupported:        "IKE SA without a first Child SA (RFC 6023)",
	notifySignatureHashAlgorithms:   "signature authentication with negotiated hash algorithms (RFC 7427)",
}

// vendorIDNames names well-known vendor ID payloads, by the start of their
// hex value. Vendor IDs are fixed strings (often hashes) that identify the
// software or a feature.
var vendorIDNames = map[string]string{
	"882fe56d6fd20dbc2251613b2ebe5beb": "strongSwan",
	"1e2b516905991c7d7c96fcbfb587e461": "Microsoft Windows",
	"4a131c81070358455c5728f20e95452f": "NAT traversal (RFC 3947)",
	"90cb80913ebb696e086381b5ec427b1f": "NAT traversal (draft 2)",
	"afcad71368a1f1c96b8696fc77570100": "dead peer detection (RFC 3706)",
	"09002689dfd6b712":                 "XAUTH (extended authentication)",
	"12f5f28c457168a9702d9fe274cc0100": "Cisco Unity",
	"4048b7d56ebce88525e7de7f00d6c2d3": "IKE fragmentation (Microsoft/Cisco, IKEv1)",
	"fb1de3cdf341b7ea16b7e5be0855f120": "Microsoft Windows (MS-Negotiation Discovery)",
	"8299031757a36082c6a621de00000000": "Microsoft Windows (vid-initial-contact)",
}

// ScanClient decodes one message from an IKE client and returns the report
// and the reply to send back: "no proposal chosen", in the client's IKE
// version. The reply is nil if the message is not an IKE opening message
// (there is nothing sensible to answer). Problems are listed in the report.
//
// A message starting with the 4-byte non-ESP marker (port 4500) is
// understood, and the reply gets the marker too.
func ScanClient(datagram []byte) (*ikereport.ClientReport, []byte) {
	report := &ikereport.ClientReport{
		Proposals:       []ikereport.ClientProposal{},
		SignatureHashes: []ikereport.AlgorithmReport{},
		Features:        []string{},
		VendorIDs:       []string{},
		Notes:           []string{},
		Problems:        []string{},
	}

	marker := len(datagram) >= 4 && string(datagram[:4]) == string(nonESPMarker)
	message := datagram
	if marker {
		message = datagram[4:]
	}

	var reply []byte
	var err error
	switch {
	case len(message) < 28:
		err = errors.New("the message is too short to be an IKE message")
	case message[17]>>4 == 2:
		report.Version = "IKEv2"
		if err = parseInitiatorV2(message, report); err == nil {
			reply = noProposalChosenV2(message[0:8])
		}
	case message[17]>>4 == 1:
		report.Version = "IKEv1"
		if err = parseInitiatorV1(message, report); err == nil {
			reply = noProposalChosenV1(message[0:8])
		}
	default:
		err = fmt.Errorf("unknown IKE version %d", message[17]>>4)
	}
	if err != nil {
		report.Problems = append(report.Problems, err.Error())
		return report, nil
	}
	if marker {
		reply = append(append([]byte{}, nonESPMarker...), reply...)
	}

	report.Notes = append(report.Notes,
		"Proposals and the algorithms in them are listed in the client's order of preference.",
		"Clavesight answered \"no proposal chosen\", so the client will report that the server refused its proposals.",
		"How the client authenticates (certificate, pre-shared key or EAP) is only sent later, encrypted, so it is not shown.")
	return report, reply
}

// InitiatorSPI returns the client's SPI (the first 8 bytes of the IKE
// header, after any non-ESP marker), which identifies one attempt. Clients
// resend their first message if no answer comes, so the listener uses this
// to recognise repeats. It returns "" for a message too short to have one.
func InitiatorSPI(datagram []byte) string {
	if len(datagram) >= 4 && string(datagram[:4]) == string(nonESPMarker) {
		datagram = datagram[4:]
	}
	if len(datagram) < 28 {
		return ""
	}
	return hex.EncodeToString(datagram[0:8])
}

// ---------------------------------------------------------------------------
// IKEv2
// ---------------------------------------------------------------------------

// parseInitiatorV2 reads an IKE_SA_INIT request into the report.
func parseInitiatorV2(message []byte, report *ikereport.ClientReport) error {
	if message[18] != exchangeIKESAInit || message[19]&flagResponse != 0 {
		return fmt.Errorf("the client's message is not an IKE_SA_INIT request (exchange type %d)", message[18])
	}

	next := message[16]
	rest := message[28:]
	for next != payloadNone {
		if len(rest) < 4 {
			return errors.New("the client's IKE message is cut short")
		}
		length := int(binary.BigEndian.Uint16(rest[2:4]))
		if length < 4 || length > len(rest) {
			return errors.New("the client's IKE message has a bad payload length")
		}
		body := rest[4:length]

		switch next {
		case payloadSA:
			proposals, err := parseSA(body)
			if err != nil {
				return fmt.Errorf("could not read the client's proposals: %w", err)
			}
			for i, p := range proposals {
				report.Proposals = append(report.Proposals, describeProposal(i+1, p))
			}
		case payloadKeyExchange:
			if len(body) >= 4 {
				group := describeTransform(ikereport.FirstExchanges(), transform{ID: binary.BigEndian.Uint16(body[0:2])})
				report.KeyExchangeSent = &group
				report.KeyExchangeBytes = scalar.Bits(len(body) - 4)
			}
		case payloadNotify:
			if len(body) >= 4 && len(body) >= 4+int(body[1]) {
				noteClientNotify(report, binary.BigEndian.Uint16(body[2:4]), body[4+int(body[1]):])
			}
		case payloadVendorID:
			report.VendorIDs = append(report.VendorIDs, describeVendorID(body))
		}
		next = rest[0]
		rest = rest[length:]
	}

	if len(report.Proposals) == 0 {
		return errors.New("the client's IKE_SA_INIT request has no proposals")
	}
	for _, p := range report.Proposals {
		if len(p.AdditionalKeyExchanges) > 0 {
			report.Notes = append(report.Notes,
				"The client offers additional key exchanges (RFC 9370), which is how IKEv2 adds post-quantum ML-KEM to a classic group.")
			break
		}
	}
	return nil
}

// describeProposal sorts a proposal's transforms by type and names them.
func describeProposal(number int, p proposal) ikereport.ClientProposal {
	result := ikereport.ClientProposal{
		Number:                 number,
		Encryption:             []ikereport.AlgorithmReport{},
		PRF:                    []ikereport.AlgorithmReport{},
		Integrity:              []ikereport.AlgorithmReport{},
		KeyExchange:            []ikereport.AlgorithmReport{},
		AdditionalKeyExchanges: []ikereport.AdditionalKeyExchange{},
	}
	for _, t := range p.Transforms {
		switch {
		case t.Type == transformEncryption:
			result.Encryption = append(result.Encryption, describeTransform(ikereport.EncryptionAlgorithms, t))
		case t.Type == transformPRF:
			result.PRF = append(result.PRF, describeTransform(ikereport.PRFAlgorithms, t))
		case t.Type == transformIntegrity:
			if t.ID != 0 { // 0 means "none", sent with AEAD encryption
				result.Integrity = append(result.Integrity, describeTransform(ikereport.IntegrityAlgorithms, t))
			}
		case t.Type == transformKeyExchange:
			if t.ID != 0 {
				result.KeyExchange = append(result.KeyExchange, describeTransform(ikereport.FirstExchanges(), t))
			}
		case t.Type >= transformAdditional1 && t.Type <= transformAdditional1+6:
			round := int(t.Type-transformAdditional1) + 1
			addition := findRound(&result, round)
			if t.ID == 0 {
				addition.Optional = true
				continue
			}
			list := ikereport.PostQuantumKeyExchanges
			if _, found := ikereport.FindAlgorithm(list, t.ID, 0); !found {
				list = ikereport.KeyExchangeGroups // a classic group used as an extra round
			}
			addition.Algorithms = append(addition.Algorithms, describeTransform(list, t))
		}
	}
	return result
}

// findRound returns the additional key exchange round with this number,
// adding it if it is not there yet.
func findRound(p *ikereport.ClientProposal, round int) *ikereport.AdditionalKeyExchange {
	for i := range p.AdditionalKeyExchanges {
		if p.AdditionalKeyExchanges[i].Round == round {
			return &p.AdditionalKeyExchanges[i]
		}
	}
	p.AdditionalKeyExchanges = append(p.AdditionalKeyExchanges, ikereport.AdditionalKeyExchange{Round: round, Algorithms: []ikereport.AlgorithmReport{}})
	return &p.AdditionalKeyExchanges[len(p.AdditionalKeyExchanges)-1]
}

// describeTransform names a transform from one of the tables in
// registry.go. The tables list the key lengths the server scan tests, so
// a client may offer one that is not there (for example Camellia with a
// 192-bit key). Then the entry for the same algorithm is used with the key
// length changed, in the name and in the primitives (so "AES-128" becomes
// "AES-192").
func describeTransform(list []ikereport.Algorithm, t transform) ikereport.AlgorithmReport {
	if a, found := ikereport.FindAlgorithm(list, t.ID, t.KeyBits); found {
		return ikereport.Describe(a)
	}
	for _, a := range list {
		if a.ID != t.ID || a.KeyBits == 0 || t.KeyBits == 0 {
			continue
		}
		oldBits, newBits := fmt.Sprint(a.KeyBits), fmt.Sprint(t.KeyBits)
		result := ikereport.Describe(a)
		result.Name = strings.Replace(a.Name, oldBits+"-bit", newBits+"-bit", 1)
		result.KeyBits = scalar.Bits(int(t.KeyBits))
		result.Primitives = []string{}
		for _, primitive := range a.Primitives {
			if strings.HasSuffix(primitive, "-"+oldBits) {
				primitive = strings.TrimSuffix(primitive, oldBits) + newBits
			}
			result.Primitives = append(result.Primitives, primitive)
		}
		return result
	}
	return ikereport.AlgorithmReport{Name: fmt.Sprintf("unknown (ID %d)", t.ID), ID: int(t.ID), KeyBits: scalar.Bits(int(t.KeyBits))}
}

// noteClientNotify records what a notify payload says about the client.
func noteClientNotify(report *ikereport.ClientReport, notifyType uint16, data []byte) {
	feature, known := clientNotifyFeatures[notifyType]
	if !known {
		// Types below 16384 are errors, which a client should not send
		// in its first message; others are features we have no name for.
		feature = fmt.Sprintf("notify type %d", notifyType)
	}
	for _, existing := range report.Features {
		if existing == feature {
			return
		}
	}
	report.Features = append(report.Features, feature)

	if notifyType == notifySignatureHashAlgorithms {
		for i := 0; i+1 < len(data); i += 2 {
			id := binary.BigEndian.Uint16(data[i : i+2])
			if h, found := ikereport.FindAlgorithm(ikereport.SignatureHashes, id, 0); found {
				report.SignatureHashes = append(report.SignatureHashes, ikereport.Describe(h))
			} else {
				report.SignatureHashes = append(report.SignatureHashes, ikereport.AlgorithmReport{Name: fmt.Sprintf("unknown hash %d", id), ID: int(id)})
			}
		}
	}
}

// describeVendorID names a vendor ID payload, or shows it in hex.
func describeVendorID(body []byte) string {
	value := hex.EncodeToString(body)
	for prefix, name := range vendorIDNames {
		if strings.HasPrefix(value, prefix) {
			return name + " (" + value + ")"
		}
	}
	if printable(body) {
		return fmt.Sprintf("%q (%s)", body, value)
	}
	return value
}

// printable says whether bytes are all printable text (some vendor IDs
// are plain text, such as a product name).
func printable(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	for _, b := range data {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

// noProposalChosenV2 builds an IKEv2 IKE_SA_INIT response holding only a
// NO_PROPOSAL_CHOSEN notify. The responder SPI stays zero, as RFC 7296
// allows for an error answer.
func noProposalChosenV2(initiatorSPI []byte) []byte {
	reply := append([]byte{}, initiatorSPI...)
	reply = append(reply, make([]byte, 8)...)                                   // responder SPI
	reply = append(reply, payloadNotify, 0x20, exchangeIKESAInit, flagResponse) // first payload, version 2.0, exchange, flags
	reply = append(reply, 0, 0, 0, 0)                                           // message ID 0
	reply = binary.BigEndian.AppendUint32(reply, 28+8)
	reply = append(reply, payloadNone, 0, 0, 8) // the notify payload's header
	return append(reply, notifyBody(notifyNoProposalChosen, nil)...)
}

// ---------------------------------------------------------------------------
// IKEv1
// ---------------------------------------------------------------------------

// IKEv1 attribute values (RFC 2409 appendix A, and common extensions).
var (
	ikev1Encryptions = map[uint16]string{1: "DES-CBC", 2: "IDEA", 3: "Blowfish", 4: "RC5", 5: "3DES-CBC", 6: "CAST", 7: "AES-CBC", 8: "Camellia-CBC"}
	ikev1Hashes      = map[uint16]string{1: "MD5", 2: "SHA-1", 3: "Tiger", 4: "SHA2-256", 5: "SHA2-384", 6: "SHA2-512"}
	ikev1AuthMethods = map[uint16]string{
		1: "pre-shared key", 2: "DSS signatures", 3: "RSA signatures", 4: "RSA encryption", 5: "revised RSA encryption",
		64221: "hybrid (XAUTH and RSA)", 65001: "XAUTH with pre-shared key", 65005: "XAUTH with RSA signatures",
	}
)

// parseInitiatorV1 reads an IKEv1 Main Mode or Aggressive Mode opening
// message into the report. IKEv1 is deprecated (RFC 9395), so the policy
// classifies it as a whole; the offers are listed for information.
func parseInitiatorV1(message []byte, report *ikereport.ClientReport) error {
	switch message[18] {
	case ikev1ExchangeMainMode:
		report.IKEv1Mode = "Main Mode"
	case ikev1ExchangeAggressive:
		report.IKEv1Mode = "Aggressive Mode"
		report.Notes = append(report.Notes,
			"Aggressive Mode sends the client's identity unencrypted and, with a pre-shared key, lets an eavesdropper try to guess the key offline.")
	default:
		return fmt.Errorf("the client's IKEv1 message is not a Main Mode or Aggressive Mode opening (exchange type %d)", message[18])
	}

	next := message[16]
	rest := message[28:]
	for next != 0 {
		if len(rest) < 4 {
			return errors.New("the client's IKEv1 message is cut short")
		}
		length := int(binary.BigEndian.Uint16(rest[2:4]))
		if length < 4 || length > len(rest) {
			return errors.New("the client's IKEv1 message has a bad payload length")
		}
		body := rest[4:length]
		switch next {
		case ikev1PayloadSA:
			if len(body) < 8 {
				return errors.New("the client's IKEv1 SA payload is too short")
			}
			report.IKEv1Transforms = append(report.IKEv1Transforms, ikev1Transforms(body[8:])...) // after DOI and situation
		case ikev1PayloadKeyExchange:
			report.KeyExchangeBytes = scalar.Bits(len(body))
		case ikev1PayloadVendorID:
			report.VendorIDs = append(report.VendorIDs, describeVendorID(body))
		}
		next = rest[0]
		rest = rest[length:]
	}
	if len(report.IKEv1Transforms) == 0 {
		return errors.New("the client's IKEv1 message has no transforms")
	}
	return nil
}

// ikev1Transforms describes every transform in a chain of IKEv1 proposal
// payloads, one line each.
func ikev1Transforms(proposals []byte) []string {
	lines := []string{}
	for len(proposals) >= 8 {
		length := int(binary.BigEndian.Uint16(proposals[2:4]))
		spiSize := int(proposals[6])
		if length < 8+spiSize || length > len(proposals) {
			break
		}
		transforms := proposals[8+spiSize : length]
		for len(transforms) >= 8 {
			transformLength := int(binary.BigEndian.Uint16(transforms[2:4]))
			if transformLength < 8 || transformLength > len(transforms) {
				break
			}
			lines = append(lines, describeIKEv1Attributes(transforms[8:transformLength]))
			transforms = transforms[transformLength:]
		}
		proposals = proposals[length:]
	}
	return lines
}

// describeIKEv1Attributes turns one transform's attributes into a line
// such as "AES-CBC 256-bit, SHA2-256, pre-shared key, MODP-2048".
//
// Each attribute is either fixed-size (top bit of the type set; the value
// is the next 2 bytes) or variable (a 2-byte length, then the value).
func describeIKEv1Attributes(attributes []byte) string {
	values := map[uint16]uint16{}
	for len(attributes) >= 4 {
		attributeType := binary.BigEndian.Uint16(attributes[0:2])
		if attributeType&0x8000 != 0 {
			values[attributeType&0x7fff] = binary.BigEndian.Uint16(attributes[2:4])
			attributes = attributes[4:]
			continue
		}
		length := int(binary.BigEndian.Uint16(attributes[2:4]))
		if 4+length > len(attributes) {
			break
		}
		attributes = attributes[4+length:] // variable-size values (such as long lifetimes) are not needed
	}

	name := func(table map[uint16]string, id uint16) string {
		if text, found := table[id]; found {
			return text
		}
		return fmt.Sprintf("unknown %d", id)
	}
	encryption := name(ikev1Encryptions, values[1])
	if bits := values[14]; bits != 0 {
		encryption += fmt.Sprintf(" %d-bit", bits)
	}
	group := describeTransform(ikereport.KeyExchangeGroups, transform{ID: values[4]}).Name // IKEv1 groups use the same numbers
	return strings.Join([]string{encryption, name(ikev1Hashes, values[2]), name(ikev1AuthMethods, values[3]), group}, ", ")
}

// noProposalChosenV1 builds an IKEv1 Informational message holding a
// NO-PROPOSAL-CHOSEN notification.
func noProposalChosenV1(initiatorCookie []byte) []byte {
	reply := append([]byte{}, initiatorCookie...)
	reply = append(reply, make([]byte, 8)...)                                   // responder cookie
	reply = append(reply, ikev1PayloadNotification, 0x10, ikev1ExchangeInfo, 0) // first payload, version 1.0, exchange, flags
	reply = append(reply, 0, 0, 0, 0)                                           // message ID
	reply = binary.BigEndian.AppendUint32(reply, 28+12)
	reply = append(reply, 0, 0, 0, 12) // payload header: no next payload, length 12
	reply = append(reply, 0, 0, 0, 1)  // domain of interpretation: IPsec
	reply = append(reply, 1, 0)        // protocol ISAKMP, no SPI
	return binary.BigEndian.AppendUint16(reply, ikev1NoProposalChosen)
}
