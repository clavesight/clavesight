package tlsscan

// This file reads and understands the server's reply to our ClientHello.
//
// The server replies in one of these ways:
//
//   - An "alert": a short message saying it will not go on, usually because
//     it supports nothing we offered. We treat this as "not supported".
//   - It just closes the connection. Also "not supported".
//   - A "ServerHello": it picked a version, a cipher suite and so on from
//     what we offered. This is the answer we want.
//   - In TLS 1.3, a "HelloRetryRequest": a ServerHello that says "I like
//     your offer, but send a key for group X instead". For our purposes it
//     still tells us the server accepts X.
//
// In TLS 1.2 and older, the ServerHello is followed by more messages we can
// read, because encryption has not started yet:
//
//   - Certificate:        the server's certificate chain
//   - ServerKeyExchange:  the server's ephemeral DH/ECDH key, signed. It tells
//     us which curve or DH group size and which signature scheme the
//     server really used.
//   - ServerHelloDone:    "that's all from me for now"
//
// In TLS 1.3 everything after the ServerHello is encrypted, so we stop there.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TLS record types (the first byte of every record).
const (
	recordChangeCipherSpec byte = 20
	recordAlert            byte = 21
	recordHandshake        byte = 22
)

// Handshake message types we look for.
const (
	handshakeServerHello       byte = 2
	handshakeCertificate       byte = 11
	handshakeServerKeyExchange byte = 12
	handshakeServerHelloDone   byte = 14
)

// helloRetryRequestRandom is a fixed value. A ServerHello whose "random"
// field equals it is really a HelloRetryRequest (RFC 8446 section 4.1.3).
var helloRetryRequestRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// errRefused means the server would not go on: it sent an alert or closed
// the connection. For a probe, this simply means "not supported".
var errRefused = errors.New("server refused the handshake")

// alertUnrecognizedName is the TLS alert a server sends when it needs a
// server name (SNI) it knows, as nginx does with ssl_reject_handshake.
const alertUnrecognizedName = 112

// alertLevelWarning is the first byte of an alert that does not end the
// handshake.
const alertLevelWarning = 1

// alertError is errRefused with the description of the alert the server sent.
type alertError struct{ description byte }

func (e *alertError) Error() string {
	return fmt.Sprintf("%v (TLS alert %d)", errRefused, e.description)
}

func (e *alertError) Is(target error) bool { return target == errRefused }

// errNotTLS means the server answered with something that is not TLS, such
// as a plain-text greeting.
var errNotTLS = errors.New("the server did not reply with TLS")

// notTLSError is errNotTLS with the first bytes the server sent, which are
// usually a greeting.
type notTLSError struct{ start []byte }

func (e *notTLSError) Error() string {
	return fmt.Sprintf("%v (it starts %q)", errNotTLS, e.start)
}

func (e *notTLSError) Is(target error) bool { return target == errNotTLS }

// serverHello is what we learn from the server's ServerHello.
type serverHello struct {
	// Version is the version the server picked. For TLS 1.3 this comes
	// from the supported_versions extension.
	Version uint16

	// CipherSuite is the suite the server picked.
	CipherSuite uint16

	// IsHelloRetryRequest is true if this was a TLS 1.3
	// HelloRetryRequest rather than a real ServerHello.
	IsHelloRetryRequest bool

	// KeyShareGroup is the TLS 1.3 group the server picked (or, in a
	// HelloRetryRequest, the group it asks for). Zero if absent.
	KeyShareGroup uint16

	// CompressionMethod is the compression the server picked: 0 for
	// none, 1 for DEFLATE.
	CompressionMethod byte

	// Extensions lists the numbers of the extensions in the ServerHello.
	// A server only sends back an extension the client asked for, so
	// each one says "yes, I do that" (see sessionfeatures.go).
	Extensions []uint16
}

// serverResponse gathers everything we read from the server.
type serverResponse struct {
	Hello *serverHello

	// Certificates is the server's certificate chain, leaf first, in raw
	// DER form. Only filled in for TLS 1.2 and older.
	Certificates [][]byte

	// ServerKeyExchange is the raw body of the ServerKeyExchange message,
	// or nil if there was none. See parseServerKeyExchange.
	ServerKeyExchange []byte
}

// maxHandshakeMessage is the largest handshake message we will gather. The
// length field allows 16 MiB, but even a long certificate chain is far
// smaller than 1 MiB; a server claiming more is not behaving, and waiting
// for it would let it make us hold as much memory as it likes.
const maxHandshakeMessage = 1 << 20

// readServerResponse reads the server's reply until we have all we can use.
// It returns errRefused if the server refused.
func readServerResponse(conn net.Conn) (*serverResponse, error) {
	response := &serverResponse{}

	// Handshake messages may be split across records, or several may share
	// one record. We gather handshake bytes here and take whole messages
	// off the front as they become complete.
	pending := []byte{}

	// A server that does not know the name we sent may only warn, then go on
	// (RFC 6066, section 3; OpenSSL's s_server and some web servers do). The
	// warning is kept in case it turns out to be all the server says.
	var warning *alertError

	for {
		recordType, payload, err := readRecord(conn)
		if err != nil {
			switch {
			case errors.Is(err, errNotTLS):
				return nil, err
			case warning != nil:
				return nil, warning
			case HungUp(err):
				return nil, errHungUp
			}
			return nil, err
		}

		switch recordType {
		case recordAlert:
			description := byte(0)
			if len(payload) >= 2 {
				description = payload[1]
				if payload[0] == alertLevelWarning && description == alertUnrecognizedName && warning == nil {
					warning = &alertError{description: description}
					continue
				}
			}
			return nil, &alertError{description: description}
		case recordChangeCipherSpec:
			continue // a compatibility message with no content; skip it
		case recordHandshake:
			pending = append(pending, payload...)
		default:
			return nil, fmt.Errorf("%w: unexpected record type %d", errNotTLS, recordType)
		}

		// Take whole handshake messages off the front of "pending".
		// Each has a 1-byte type and a 3-byte length.
		for len(pending) >= 4 {
			messageType := pending[0]
			length := int(pending[1])<<16 | int(pending[2])<<8 | int(pending[3])
			if length > maxHandshakeMessage {
				return nil, fmt.Errorf("the server sent a handshake message claiming %d bytes: too large to be real", length)
			}
			if len(pending) < 4+length {
				break // the rest of this message is in the next record
			}
			message := pending[4 : 4+length]
			pending = pending[4+length:]

			done, err := handleMessage(response, messageType, message)
			if err != nil {
				return nil, err
			}
			if done {
				return response, nil
			}
		}
	}
}

// HungUp says whether reading failed because the server ended the connection:
// it sent an alert (as crypto/tls reports one), closed it, or reset it, which is how Windows refuses an offer (it sends
// no alert). A reply that did not come in time is not that.
func HungUp(err error) bool {
	var network net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || (errors.As(err, &network) && !network.Timeout())
}

// handleMessage stores what we need from one handshake message. It returns
// true once there is nothing more worth reading.
func handleMessage(response *serverResponse, messageType byte, message []byte) (bool, error) {
	switch messageType {
	case handshakeServerHello:
		hello, err := parseServerHello(message)
		if err != nil {
			return false, err
		}
		response.Hello = hello
		// In TLS 1.3 the rest is encrypted, so we are done.
		return hello.Version == tlsreport.VersionTLS13, nil

	case handshakeCertificate:
		certificates, err := parseCertificateMessage(message)
		if err != nil {
			return false, err
		}
		response.Certificates = certificates

	case handshakeServerKeyExchange:
		response.ServerKeyExchange = message

	case handshakeServerHelloDone:
		return true, nil
	}

	// Anything else (for example a request for a client certificate) is of
	// no interest; keep reading.
	return false, nil
}

// readRecord reads one TLS record: a 5-byte header (type, version, length)
// and then its contents.
func readRecord(conn net.Conn) (byte, []byte, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return 0, nil, err
	}

	recordType := header[0]
	length := int(header[3])<<8 | int(header[4])

	// A TLS record starts with a type from 20 to 24 and a version whose
	// first byte is 3. Text such as "220 mail ESMTP" does not, and is
	// noticed at once rather than waited on for the "length" it seems to
	// claim.
	if recordType < 20 || recordType > 24 || header[1] != 3 {
		// Read what else came with it, to show what the server said.
		start := slices.Clone(header)
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		more := make([]byte, 256)
		n, _ := conn.Read(more)
		return 0, nil, &notTLSError{start: append(start, more[:n]...)}
	}

	// No real TLS record is bigger than this. A larger value means we are
	// not talking to a TLS server at all.
	if length > 18432 {
		return 0, nil, fmt.Errorf("%w (record length %d)", errNotTLS, length)
	}

	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return 0, nil, err
	}
	return recordType, payload, nil
}

// parseServerHello reads the fields we need from a ServerHello.
func parseServerHello(message []byte) (*serverHello, error) {
	reader := &byteReader{data: message}
	hello := &serverHello{}

	hello.Version = reader.uint16()
	random := reader.bytes(32)
	reader.bytes(int(reader.uint8())) // session id: not needed
	hello.CipherSuite = reader.uint16()
	hello.CompressionMethod = byte(reader.uint8())

	hello.IsHelloRetryRequest = string(random) == string(helloRetryRequestRandom)

	// Extensions are optional in TLS 1.2 and older.
	if reader.remaining() > 0 {
		extensions := &byteReader{data: reader.bytes(int(reader.uint16()))}
		for extensions.remaining() > 0 && !extensions.failed {
			extensionType := extensions.uint16()
			data := &byteReader{data: extensions.bytes(int(extensions.uint16()))}
			hello.Extensions = append(hello.Extensions, extensionType)

			switch extensionType {
			case extensionSupportedVersions:
				// TLS 1.3 says its real version here.
				hello.Version = data.uint16()
			case extensionKeyShare:
				// The group comes first, both in a ServerHello
				// and in a HelloRetryRequest.
				hello.KeyShareGroup = data.uint16()
			}
		}
		if extensions.failed {
			reader.failed = true
		}
	}

	if reader.failed {
		return nil, errors.New("could not read the server's ServerHello")
	}
	return hello, nil
}

// parseCertificateMessage splits a TLS 1.2 Certificate message into the
// individual certificates.
func parseCertificateMessage(message []byte) ([][]byte, error) {
	reader := &byteReader{data: message}
	list := &byteReader{data: reader.bytes(reader.uint24())}

	certificates := [][]byte{}
	for list.remaining() > 0 && !list.failed {
		certificates = append(certificates, list.bytes(list.uint24()))
	}

	if reader.failed || list.failed {
		return nil, errors.New("could not read the server's Certificate message")
	}
	return certificates, nil
}

// keyExchangeDetails is what a ServerKeyExchange message tells us.
type keyExchangeDetails struct {
	// Curve is the named curve used for ECDHE (zero for DHE).
	Curve uint16

	// DHPrimeBits is the size of the DHE prime in bits (zero for ECDHE).
	DHPrimeBits int

	// SignatureScheme is the scheme the server used to sign the message.
	// Only TLS 1.2 says this; zero otherwise.
	SignatureScheme uint16
}

// parseServerKeyExchange reads a ServerKeyExchange message. Its layout
// depends on the key exchange of the chosen cipher suite, so the caller
// passes that in ("DHE", "DHE_EXPORT", "ECDHE", or the pre-shared key kinds
// "ECDHE_PSK" and "DHE_PSK"), with the TLS version.
func parseServerKeyExchange(message []byte, keyExchange string, version uint16) (keyExchangeDetails, error) {
	reader := &byteReader{data: message}
	details := keyExchangeDetails{}

	// The pre-shared key kinds start with an identity hint, then go on
	// like their plain Diffie-Hellman twins (and are not signed).
	switch keyExchange {
	case "ECDHE_PSK":
		reader.bytes(int(reader.uint16()))
		keyExchange = "ECDHE"
	case "DHE_PSK":
		reader.bytes(int(reader.uint16()))
		keyExchange = "DHE"
	}

	switch keyExchange {
	case "ECDHE":
		// curve type (3 = named curve), curve number, public key.
		if reader.uint8() != 3 {
			return details, errors.New("server used an unnamed (explicit) curve, which Clavesight does not decode")
		}
		details.Curve = reader.uint16()
		reader.bytes(int(reader.uint8())) // the public key itself

	case "DHE", "DHE_EXPORT":
		// The prime p, the generator g, the public value. We only need
		// the size of p.
		prime := reader.bytes(int(reader.uint16()))
		reader.bytes(int(reader.uint16())) // g
		reader.bytes(int(reader.uint16())) // public value
		details.DHPrimeBits = bitLength(prime)

	default:
		return details, fmt.Errorf("no ServerKeyExchange decoding for key exchange %q", keyExchange)
	}

	// TLS 1.2 then names the signature scheme. Anonymous suites have no
	// signature at all, so the message ends here for them.
	if version == tlsreport.VersionTLS12 && reader.remaining() >= 2 {
		details.SignatureScheme = reader.uint16()
	}

	if reader.failed {
		return details, errors.New("could not read the server's ServerKeyExchange message")
	}
	return details, nil
}

// bitLength returns the size in bits of a big number stored as bytes, most
// significant first, ignoring any leading zero bytes and bits.
func bitLength(number []byte) int {
	for i, b := range number {
		if b == 0 {
			continue
		}
		bits := (len(number) - i - 1) * 8
		for b > 0 {
			bits++
			b >>= 1
		}
		return bits
	}
	return 0
}

// ---------------------------------------------------------------------------
// byteReader: reading numbers and byte strings from a message, front to back
// ---------------------------------------------------------------------------

// byteReader hands out a message's bytes in order. If the message is too
// short it sets "failed" and returns zeros from then on, so callers only
// need to check "failed" once, at the end.
type byteReader struct {
	data   []byte
	failed bool
}

// remaining returns how many bytes are left to read.
func (r *byteReader) remaining() int {
	return len(r.data)
}

// bytes takes the next n bytes.
func (r *byteReader) bytes(n int) []byte {
	if r.failed || n < 0 || n > len(r.data) {
		r.failed = true
		return nil
	}
	result := r.data[:n]
	r.data = r.data[n:]
	return result
}

// uint8 reads a 1-byte number.
func (r *byteReader) uint8() int {
	b := r.bytes(1)
	if b == nil {
		return 0
	}
	return int(b[0])
}

// uint16 reads a 2-byte number.
func (r *byteReader) uint16() uint16 {
	b := r.bytes(2)
	if b == nil {
		return 0
	}
	return uint16(b[0])<<8 | uint16(b[1])
}

// uint24 reads a 3-byte number.
func (r *byteReader) uint24() int {
	b := r.bytes(3)
	if b == nil {
		return 0
	}
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2])
}
