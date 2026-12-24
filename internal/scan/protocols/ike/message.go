package ike

// This file builds the IKEv2 message we send, and reads the server's reply.
//
// We only ever send the first message of an IKEv2 connection, called
// IKE_SA_INIT (RFC 7296 section 1.2). It is not encrypted. It holds:
//
//	SA       our proposals: lists of algorithms we are offering
//	KE       our public key exchange value, for one group
//	Ni       a random "nonce"
//	N        "notify" payloads announcing features we support
//
// The server answers with its own IKE_SA_INIT (it accepts one proposal), or
// with a notify payload saying why not. The answers we care about are:
//
//	NO_PROPOSAL_CHOSEN    nothing we offered is acceptable
//	INVALID_KE_PAYLOAD    "I accept your proposal, but send a key for group
//	                      X instead" - see scan.go for how we use this
//	COOKIE                "send that again with this cookie" (protection
//	                      against flooding)
//
// The layout of every IKEv2 message is: a 28-byte header, then a chain of
// "payloads". Each payload starts with the type of the NEXT payload, a
// flags byte, and its own length.

import (
	"crypto/rand"
	"encoding/binary"
	"errors"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
)

// Payload types (IANA "IKEv2 Payload Types").
const (
	payloadNone                 = 0
	payloadSA                   = 33
	payloadKeyExchange          = 34
	payloadCertificateRequest   = 38
	payloadNonce                = 40
	payloadNotify               = 41
	payloadVendorID             = 43
	exchangeIKESAInit           = 34
	flagInitiator               = 0x08
	flagResponse                = 0x20
	protocolIKE                 = 1
	attributeKeyLength          = 14
	certificateEncodingX509Sign = 4
)

// Notify message types we send or look for.
const (
	notifyInvalidMajorVersion       = 5
	notifyInvalidSyntax             = 7
	notifyNoProposalChosen          = 14
	notifyInvalidKEPayload          = 17
	notifyCookie                    = 16390
	notifyFragmentationSupported    = 16430
	notifySignatureHashAlgorithms   = 16431
	notifyUsePPK                    = 16435
	notifyIntermediateExchangeAllow = 16438
)

// transform is one algorithm in a proposal.
type transform struct {
	Type    byte
	ID      uint16
	KeyBits uint16 // 0 if the algorithm takes no key length
}

// proposal is one complete offer: one or more algorithms of each type. The
// server picks one algorithm of each type from a single proposal.
type proposal struct {
	Transforms []transform
}

// ikeRequest says what to put in an IKE_SA_INIT request.
type ikeRequest struct {
	InitiatorSPI     []byte // 8 random bytes identifying this attempt
	Proposals        []proposal
	KeyExchangeGroup uint16
	KeyExchangeData  []byte
	Nonce            []byte // 32 random bytes, or nil for buildIKEv2Request to choose them
	Cookie           []byte // set when the server asked for a cookie
}

// notify is one notify payload from the server.
type notify struct {
	Type uint16
	Data []byte
}

// ikeResponse is what we learn from the server's reply.
type ikeResponse struct {
	MajorVersion int
	IsResponse   bool
	InitiatorSPI []byte
	Notifies     []notify

	// Chosen is the proposal the server accepted (only in a successful
	// IKE_SA_INIT reply).
	Chosen *proposal

	// KeyExchangeGroup is the group of the server's key exchange value.
	KeyExchangeGroup uint16

	// CertificateRequests counts the CERTREQ payloads asking for X.509
	// certificates, and CertificateAuthorities the CAs they name.
	CertificateRequests    int
	CertificateAuthorities int
}

// findNotify returns the first notify of the given type, if any.
func (r *ikeResponse) findNotify(notifyType uint16) (notify, bool) {
	for _, n := range r.Notifies {
		if n.Type == notifyType {
			return n, true
		}
	}
	return notify{}, false
}

// newSPI returns a fresh random 8-byte SPI (Security Parameter Index): the
// number that identifies our side of this attempt.
func newSPI() []byte {
	spi := make([]byte, 8)
	_, _ = rand.Read(spi)
	return spi
}

// newNonce returns the 32 random bytes that a request carries.
func newNonce() []byte {
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	return nonce
}

// ---------------------------------------------------------------------------
// Building the request
// ---------------------------------------------------------------------------

// payload is one payload's type and contents, before chaining.
type payload struct {
	Type byte
	Body []byte
}

// buildIKEv2Request returns a complete IKE_SA_INIT request.
func buildIKEv2Request(r ikeRequest) []byte {
	payloads := []payload{}

	// A cookie, if the server asked for one, must come first.
	if r.Cookie != nil {
		payloads = append(payloads, payload{payloadNotify, notifyBody(notifyCookie, r.Cookie)})
	}

	payloads = append(payloads, payload{payloadSA, buildSA(r.Proposals)})

	keyExchange := binary.BigEndian.AppendUint16(nil, r.KeyExchangeGroup)
	keyExchange = append(keyExchange, 0, 0) // reserved
	keyExchange = append(keyExchange, r.KeyExchangeData...)
	payloads = append(payloads, payload{payloadKeyExchange, keyExchange})

	nonce := r.Nonce
	if nonce == nil {
		nonce = newNonce()
	}
	payloads = append(payloads, payload{payloadNonce, nonce})

	// Announce features, so the server tells us about its own:
	//  - the signature hash algorithms we support (RFC 7427)
	//  - the intermediate exchange (RFC 9242), which servers require
	//    before they will agree to post-quantum additional key exchanges
	//  - IKE fragmentation (RFC 7383)
	hashes := []byte{}
	for _, h := range ikereport.SignatureHashes {
		hashes = binary.BigEndian.AppendUint16(hashes, h.ID)
	}
	payloads = append(payloads,
		payload{payloadNotify, notifyBody(notifySignatureHashAlgorithms, hashes)},
		payload{payloadNotify, notifyBody(notifyIntermediateExchangeAllow, nil)},
		payload{payloadNotify, notifyBody(notifyFragmentationSupported, nil)},
	)

	return buildMessage(r.InitiatorSPI, payloads)
}

// buildMessage puts the header in front of a chain of payloads.
func buildMessage(initiatorSPI []byte, payloads []payload) []byte {
	body := []byte{}
	for i, p := range payloads {
		next := byte(payloadNone)
		if i+1 < len(payloads) {
			next = payloads[i+1].Type
		}
		body = append(body, next, 0) // next payload, flags
		body = binary.BigEndian.AppendUint16(body, uint16(4+len(p.Body)))
		body = append(body, p.Body...)
	}

	header := append([]byte{}, initiatorSPI...)
	header = append(header, make([]byte, 8)...) // responder SPI: unknown yet, so zero
	header = append(header, payloads[0].Type)   // first payload
	header = append(header, 0x20)               // version 2.0
	header = append(header, exchangeIKESAInit)
	header = append(header, flagInitiator)
	header = append(header, 0, 0, 0, 0) // message ID 0
	header = binary.BigEndian.AppendUint32(header, uint32(28+len(body)))

	return append(header, body...)
}

// buildSA writes an SA payload holding the given proposals.
func buildSA(proposals []proposal) []byte {
	sa := []byte{}
	for i, p := range proposals {
		transforms := []byte{}
		for j, t := range p.Transforms {
			more := byte(3) // 3 = another transform follows
			if j == len(p.Transforms)-1 {
				more = 0 // 0 = last transform
			}
			attributes := []byte{}
			if t.KeyBits != 0 {
				// Key length, written as a fixed-size attribute: the
				// top bit of the type says "value follows directly".
				attributes = binary.BigEndian.AppendUint16(attributes, 0x8000|attributeKeyLength)
				attributes = binary.BigEndian.AppendUint16(attributes, t.KeyBits)
			}
			transforms = append(transforms, more, 0)
			transforms = binary.BigEndian.AppendUint16(transforms, uint16(8+len(attributes)))
			transforms = append(transforms, t.Type, 0)
			transforms = binary.BigEndian.AppendUint16(transforms, t.ID)
			transforms = append(transforms, attributes...)
		}

		more := byte(2) // 2 = another proposal follows
		if i == len(proposals)-1 {
			more = 0
		}
		sa = append(sa, more, 0)
		sa = binary.BigEndian.AppendUint16(sa, uint16(8+len(transforms)))
		sa = append(sa, byte(i+1), protocolIKE, 0, byte(len(p.Transforms))) // number, protocol, SPI size, count
		sa = append(sa, transforms...)
	}
	return sa
}

// notifyBody writes the body of a notify payload.
func notifyBody(notifyType uint16, data []byte) []byte {
	body := []byte{0, 0} // protocol ID 0, SPI size 0
	body = binary.BigEndian.AppendUint16(body, notifyType)
	return append(body, data...)
}

// ---------------------------------------------------------------------------
// Reading the response
// ---------------------------------------------------------------------------

// parseIKEv2Message reads an IKEv2 message.
func parseIKEv2Message(data []byte) (*ikeResponse, error) {
	if len(data) < 28 {
		return nil, errors.New("reply too short to be an IKE message")
	}
	response := &ikeResponse{
		InitiatorSPI: data[0:8],
		MajorVersion: int(data[17] >> 4),
		IsResponse:   data[19]&flagResponse != 0,
	}
	if response.MajorVersion != 2 {
		return response, nil // IKEv1 or something else: no more to read
	}

	next := data[16]
	rest := data[28:]
	for next != payloadNone {
		if len(rest) < 4 {
			return nil, errors.New("IKE reply is cut short")
		}
		length := int(binary.BigEndian.Uint16(rest[2:4]))
		if length < 4 || length > len(rest) {
			return nil, errors.New("IKE reply has a bad payload length")
		}
		body := rest[4:length]

		switch next {
		case payloadNotify:
			if len(body) >= 4 {
				spiSize := int(body[1])
				if len(body) >= 4+spiSize {
					response.Notifies = append(response.Notifies, notify{
						Type: binary.BigEndian.Uint16(body[2:4]),
						Data: body[4+spiSize:],
					})
				}
			}
		case payloadSA:
			proposals, err := parseSA(body)
			if err != nil {
				return nil, err
			}
			if len(proposals) > 0 {
				response.Chosen = &proposals[0]
			}
		case payloadKeyExchange:
			if len(body) >= 2 {
				response.KeyExchangeGroup = binary.BigEndian.Uint16(body[0:2])
			}
		case payloadCertificateRequest:
			if len(body) >= 1 && body[0] == certificateEncodingX509Sign {
				response.CertificateRequests++
				response.CertificateAuthorities += (len(body) - 1) / 20 // 20-byte hash per CA
			}
		}

		next = rest[0]
		rest = rest[length:]
	}
	return response, nil
}

// parseSA reads the proposals in an SA payload. The scanner uses this for
// the server's reply, and the tests use it to read our requests.
func parseSA(data []byte) ([]proposal, error) {
	errBad := errors.New("IKE SA payload is malformed")
	proposals := []proposal{}

	for len(data) > 0 {
		if len(data) < 8 {
			return nil, errBad
		}
		length := int(binary.BigEndian.Uint16(data[2:4]))
		spiSize := int(data[6])
		count := int(data[7])
		if length < 8+spiSize || length > len(data) {
			return nil, errBad
		}
		transforms := data[8+spiSize : length]

		p := proposal{}
		for i := 0; i < count; i++ {
			if len(transforms) < 8 {
				return nil, errBad
			}
			transformLength := int(binary.BigEndian.Uint16(transforms[2:4]))
			if transformLength < 8 || transformLength > len(transforms) {
				return nil, errBad
			}
			t := transform{
				Type: transforms[4],
				ID:   binary.BigEndian.Uint16(transforms[6:8]),
			}
			// The only attribute we look for is the key length.
			attributes := transforms[8:transformLength]
			if len(attributes) >= 4 && binary.BigEndian.Uint16(attributes[0:2]) == 0x8000|attributeKeyLength {
				t.KeyBits = binary.BigEndian.Uint16(attributes[2:4])
			}
			p.Transforms = append(p.Transforms, t)
			transforms = transforms[transformLength:]
		}
		proposals = append(proposals, p)
		data = data[length:]
	}
	return proposals, nil
}
