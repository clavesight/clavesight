package ikescan

// IKEv1 detection.
//
// IKEv1 is deprecated (RFC 9395), so we do not list its algorithms. We only
// want to know whether the server still speaks it at all: if it does, that
// alone is flagged as non-compliant.
//
// We send an IKEv1 "Main Mode" opening message offering a broad mix of
// algorithms (RFC 2408 and RFC 2409). Only an accepted proposal shows that
// IKEv1 is enabled. A refusal does not: strongSwan set to IKEv2 only still
// answers "no proposal chosen". So after a refusal we try further mixes, and
// if all are refused we report that IKEv1 answered but may be switched off.

import (
	"encoding/binary"
)

// IKEv1 numbers we need.
const (
	ikev1PayloadSA           = 1
	ikev1PayloadProposal     = 2
	ikev1PayloadTransform    = 3
	ikev1PayloadNotification = 11
	ikev1ExchangeMainMode    = 2
	ikev1NoProposalChosen    = 14
)

// ikev1Encryption is an encryption algorithm and, for AES, its key length.
type ikev1Encryption struct{ id, keyBits uint16 }

// ikev1Offer is the algorithms put in one message. Every combination of one
// from each list is offered.
type ikev1Offer struct {
	encryptions []ikev1Encryption
	hashes      []uint16
	authMethods []uint16
	groups      []uint16
}

// The numbers used below:
//
//	hashes:          1 MD5, 2 SHA-1, 4 SHA2-256, 5 SHA2-384, 6 SHA2-512
//	authentication:  1 pre-shared key, 3 RSA signature,
//	                 65001 and 65005 the same with a user name and password
//	                 as well (XAUTH, used by remote-access VPNs)
//	groups:          2, 5, 14 MODP-1024, -1536, -2048; 19, 20 ECP-256, -384
var (
	aesAnd3DES = []ikev1Encryption{{7, 256}, {7, 128}, {5, 0}} // AES-256, AES-128, 3DES

	// ikev1Offers are sent one after another until one is accepted. Several
	// small messages are more likely to arrive than one large one.
	ikev1Offers = []ikev1Offer{
		{append(aesAnd3DES[:3:3], ikev1Encryption{1, 0}), []uint16{4, 2, 1}, []uint16{1, 3}, []uint16{14, 2}}, // and DES
		{aesAnd3DES, []uint16{5, 6}, []uint16{1, 3}, []uint16{14, 2, 5}},
		{aesAnd3DES, []uint16{4, 2, 5}, []uint16{1, 3}, []uint16{19, 20}},
		{aesAnd3DES, []uint16{4, 2}, []uint16{65001, 65005}, []uint16{14, 2, 5}},
	}
)

// buildIKEv1Probe returns an IKEv1 Main Mode opening message.
func buildIKEv1Probe(initiatorCookie []byte, offer ikev1Offer) []byte {
	// One transform for each combination.
	transforms := [][]byte{}
	for _, e := range offer.encryptions {
		for _, h := range offer.hashes {
			for _, a := range offer.authMethods {
				for _, g := range offer.groups {
					attributes := []byte{}
					attributes = appendTV(attributes, 1, e.id) // encryption
					if e.keyBits != 0 {
						attributes = appendTV(attributes, 14, e.keyBits) // key length
					}
					attributes = appendTV(attributes, 2, h)      // hash
					attributes = appendTV(attributes, 3, a)      // authentication method
					attributes = appendTV(attributes, 4, g)      // group
					attributes = appendTV(attributes, 11, 1)     // life type: seconds
					attributes = appendTV(attributes, 12, 28800) // life: 8 hours
					transforms = append(transforms, attributes)
				}
			}
		}
	}

	// Transform payloads.
	transformBytes := []byte{}
	for i, attributes := range transforms {
		next := byte(ikev1PayloadTransform)
		if i == len(transforms)-1 {
			next = 0
		}
		transformBytes = append(transformBytes, next, 0)
		transformBytes = binary.BigEndian.AppendUint16(transformBytes, uint16(8+len(attributes)))
		transformBytes = append(transformBytes, byte(i+1), 1, 0, 0) // number, KEY_IKE, reserved
		transformBytes = append(transformBytes, attributes...)
	}

	// The proposal holding them.
	proposalBytes := []byte{0, 0}
	proposalBytes = binary.BigEndian.AppendUint16(proposalBytes, uint16(8+len(transformBytes)))
	proposalBytes = append(proposalBytes, 1, 1, 0, byte(len(transforms))) // number, ISAKMP, SPI size, count
	proposalBytes = append(proposalBytes, transformBytes...)

	// The SA payload: domain of interpretation 1 (IPsec), situation 1.
	saBody := []byte{0, 0, 0, 1, 0, 0, 0, 1}
	saBody = append(saBody, proposalBytes...)
	sa := []byte{0, 0}
	sa = binary.BigEndian.AppendUint16(sa, uint16(4+len(saBody)))
	sa = append(sa, saBody...)

	// The header.
	message := append([]byte{}, initiatorCookie...)
	message = append(message, make([]byte, 8)...) // responder cookie: zero
	message = append(message, ikev1PayloadSA, 0x10, ikev1ExchangeMainMode, 0)
	message = append(message, 0, 0, 0, 0) // message ID
	message = binary.BigEndian.AppendUint32(message, uint32(28+len(sa)))
	return append(message, sa...)
}

// appendTV adds a fixed-size ("type/value") IKEv1 attribute.
func appendTV(data []byte, attributeType uint16, value uint16) []byte {
	data = binary.BigEndian.AppendUint16(data, 0x8000|attributeType)
	return binary.BigEndian.AppendUint16(data, value)
}

// What a server that answers IKEv1 without accepting anything is reported
// as. It is not classified: IKEv1 may well be switched off.
const ikev1Refused = "answered in IKEv1 but accepted nothing offered: IKEv1 may be switched off, or on with other algorithms"

// describeIKEv1Reply says what an IKEv1 reply means, or returns "" if the
// reply is not IKEv1. enabled is true only if a proposal was accepted.
func describeIKEv1Reply(data []byte) (description string, enabled bool) {
	if len(data) < 28 || data[17]>>4 != 1 {
		return "", false
	}

	// Walk the payloads looking for an accepted SA.
	next := data[16]
	rest := data[28:]
	for next != 0 && len(rest) >= 4 {
		length := int(binary.BigEndian.Uint16(rest[2:4]))
		if length < 4 || length > len(rest) {
			break
		}
		if next == ikev1PayloadSA {
			return "IKEv1 is enabled: the server accepted an IKEv1 proposal", true
		}
		next = rest[0]
		rest = rest[length:]
	}
	return ikev1Refused, false
}
