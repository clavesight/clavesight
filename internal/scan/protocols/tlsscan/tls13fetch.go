package tlsscan

// A small TLS 1.3 client that does one thing: read the server's certificate
// chain. It exists because Go's crypto/tls cannot do this for a server that
// signs only with ML-DSA: Go leaves ML-DSA out of the "signature_algorithms_cert"
// extension it sends (on purpose, to avoid trouble with old middleboxes), and
// OpenSSL, which checks the server's chain against that list, then finds
// nothing it may send and answers "handshake failure". The ClientHello built
// in clienthello.go does list ML-DSA there.
//
// In TLS 1.3 the Certificate message is encrypted, so the handshake has to be
// followed far enough to decrypt it (RFC 8446):
//
//  1. Send a ClientHello with a key share (X25519, and X25519MLKEM768 for
//     servers that insist on a post-quantum group).
//  2. Read the ServerHello: it gives the cipher suite and the server's share.
//  3. Work out the shared secret, and from it the server's "handshake traffic
//     key" (the key schedule, RFC 8446 section 7.1).
//  4. Read the encrypted records, decrypt them, and take the Certificate
//     message out of them.
//
// Then it stops and closes the connection. It never sends a Finished message,
// so it cannot become part of a real session, and it never checks the
// server's signature (CertificateVerify) or Finished: it only reads what the
// server says its certificates are, as the rest of the scan does. The server
// may log a failed handshake.
//
// Only the standard library's building blocks are used (crypto/ecdh,
// crypto/mlkem, crypto/hkdf, AES-GCM, ChaCha20-Poly1305). A server that asks
// for a different group in a HelloRetryRequest is not followed.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// The TLS 1.3 cipher suites and groups used here.
const (
	suiteAES128GCM uint16 = 0x1301
	suiteAES256GCM uint16 = 0x1302
	suiteChaCha    uint16 = 0x1303

	// The hybrid post-quantum group (the others are in registry.go).
	groupX25519MLKEM768 uint16 = 0x11EC

	handshakeEncryptedExtensions byte = 8
	handshakeCertificate13       byte = 11
	recordApplicationData        byte = 23

	// maxEncryptedRecord is the largest encrypted record TLS 1.3 allows
	// (16384 bytes of content plus up to 255 of expansion).
	maxEncryptedRecord = 16384 + 256
	// maxRecordsRead stops a server that never gets to the certificate.
	maxRecordsRead = 64
)

// fetchCertificatesWithOwnTLS13 reads a server's certificates with the
// handshake described above. serverName is sent as the SNI.
func (s *Scanner) fetchCertificatesWithOwnTLS13() ([]*x509.Certificate, error) {
	conn, err := s.connect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return readCertificatesTLS13(conn, s.ServerName, []uint16{suiteAES128GCM, suiteAES256GCM, suiteChaCha})
}

// readCertificatesTLS13 does the handshake on a connection. suites is the
// list of cipher suites offered, in order (the tests vary it).
func readCertificatesTLS13(conn net.Conn, serverName string, suites []uint16) ([]*x509.Certificate, error) {
	// Our keys: X25519, and the two halves of X25519MLKEM768.
	x25519Key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mlkemKey, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	hybridShare := append(mlkemKey.EncapsulationKey().Bytes(), x25519Key.PublicKey().Bytes()...)

	hello := buildClientHello(clientHelloOptions{
		Version:      tlsreport.VersionTLS13,
		CipherSuites: suites,
		Groups:       []uint16{groupX25519MLKEM768, tlsreport.GroupX25519, tlsreport.GroupSecp256r1, tlsreport.GroupSecp384r1},
		KeyShares: []keyShare{
			{Group: groupX25519MLKEM768, PublicKey: hybridShare},
			{Group: tlsreport.GroupX25519, PublicKey: x25519Key.PublicKey().Bytes()},
		},
		SignatureSchemes: tlsreport.SignatureSchemeIDs(),
		ServerName:       serverName,
	})
	if _, err := conn.Write(hello); err != nil {
		return nil, err
	}
	transcript := append([]byte{}, hello[5:]...) // the handshake message, without its record header

	// The ServerHello is the first message, and is not encrypted.
	recordType, payload, err := readRecord(conn)
	if err != nil {
		return nil, err
	}
	if recordType == recordAlert {
		return nil, fmt.Errorf("the server sent an alert: %s", alertText(payload))
	}
	if recordType != recordHandshake || len(payload) < 4 || payload[0] != handshakeServerHello {
		return nil, errors.New("the server's first message was not a ServerHello")
	}
	length := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if length > len(payload)-4 {
		return nil, errors.New("the ServerHello is split across records, which is not followed")
	}
	serverHello := payload[:4+length]
	transcript = append(transcript, serverHello...)

	suite, group, share, retry, err := parseServerHelloShare(serverHello[4:])
	if err != nil {
		return nil, err
	}
	if retry {
		return nil, errors.New("the server sent a HelloRetryRequest, which is not followed")
	}

	// The shared secret.
	var secret []byte
	switch group {
	case tlsreport.GroupX25519:
		secret, err = x25519Secret(x25519Key, share)
	case groupX25519MLKEM768:
		if len(share) != mlkem.CiphertextSize768+32 {
			return nil, errors.New("the server's X25519MLKEM768 share has the wrong length")
		}
		var fromMLKEM, fromX25519 []byte
		if fromMLKEM, err = mlkemKey.Decapsulate(share[:mlkem.CiphertextSize768]); err != nil {
			return nil, err
		}
		if fromX25519, err = x25519Secret(x25519Key, share[mlkem.CiphertextSize768:]); err != nil {
			return nil, err
		}
		secret = append(fromMLKEM, fromX25519...)
	default:
		return nil, fmt.Errorf("the server chose group 0x%04X, which was not offered a key", group)
	}
	if err != nil {
		return nil, err
	}

	// The server's handshake traffic key (RFC 8446 section 7.1).
	newHash, keyLength := sha256.New, 16
	switch suite {
	case suiteAES256GCM:
		newHash, keyLength = sha512.New384, 32
	case suiteChaCha:
		keyLength = 32
	case suiteAES128GCM:
	default:
		return nil, fmt.Errorf("the server chose cipher suite 0x%04X, which was not offered", suite)
	}
	aead, iv, err := serverHandshakeCipher(newHash, keyLength, suite, secret, transcript)
	if err != nil {
		return nil, err
	}

	// Read the encrypted records until the Certificate message is in them.
	var pending []byte // handshake bytes not yet made into whole messages
	for sequence := uint64(0); sequence < maxRecordsRead; {
		header := make([]byte, 5)
		recordType, body, err := readRecordKeepingHeader(conn, header)
		if err != nil {
			return nil, err
		}
		switch recordType {
		case recordChangeCipherSpec:
			continue // a compatibility record, not encrypted and not counted
		case recordAlert:
			return nil, fmt.Errorf("the server sent an alert: %s", alertText(body))
		case recordApplicationData:
		default:
			return nil, fmt.Errorf("unexpected TLS record type %d", recordType)
		}
		if len(body) > maxEncryptedRecord {
			return nil, errors.New("an encrypted record is longer than TLS allows")
		}

		// The nonce is the IV with the record number mixed into its end; the
		// record header is the "additional data".
		nonce := append([]byte{}, iv...)
		for i := 0; i < 8; i++ {
			nonce[len(nonce)-1-i] ^= byte(sequence >> (8 * i))
		}
		sequence++
		plain, err := aead.Open(nil, nonce, body, header)
		if err != nil {
			return nil, errors.New("could not decrypt the server's handshake: the keys do not match")
		}
		// The real type is the last non-zero byte of the plaintext.
		end := len(plain)
		for end > 0 && plain[end-1] == 0 {
			end--
		}
		if end == 0 {
			continue
		}
		innerType, content := plain[end-1], plain[:end-1]
		if innerType == recordAlert {
			return nil, fmt.Errorf("the server sent an alert: %s", alertText(content))
		}
		if innerType != recordHandshake {
			continue
		}

		pending = append(pending, content...)
		for len(pending) >= 4 {
			messageType := pending[0]
			messageLength := int(pending[1])<<16 | int(pending[2])<<8 | int(pending[3])
			if messageLength > maxHandshakeMessage {
				return nil, fmt.Errorf("the server sent a handshake message claiming %d bytes: too large to be real", messageLength)
			}
			if len(pending) < 4+messageLength {
				break
			}
			message := pending[4 : 4+messageLength]
			pending = pending[4+messageLength:]
			if messageType == handshakeCertificate13 {
				return parseCertificates13(message)
			}
			// EncryptedExtensions and CertificateRequest come before it: of no interest.
		}
	}
	return nil, errors.New("the server's Certificate message did not arrive")
}

// readRecordKeepingHeader is readRecord, but also hands back the record's
// five header bytes (the "additional data" for decryption) in header.
func readRecordKeepingHeader(conn net.Conn, header []byte) (byte, []byte, error) {
	recordType, payload, err := readRecord(conn)
	if err != nil {
		return 0, nil, err
	}
	header[0], header[1], header[2] = recordType, 0x03, 0x03
	binary.BigEndian.PutUint16(header[3:], uint16(len(payload)))
	return recordType, payload, nil
}

// x25519Secret works out the shared secret from our key and the server's
// public key.
func x25519Secret(own *ecdh.PrivateKey, peer []byte) ([]byte, error) {
	public, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, errors.New("the server's X25519 key is not valid")
	}
	return own.ECDH(public)
}

// parseServerHelloShare reads from a ServerHello (without its 4-byte
// handshake header) the cipher suite and the server's key share, and says
// whether it is really a HelloRetryRequest.
func parseServerHelloShare(body []byte) (suite, group uint16, share []byte, retry bool, err error) {
	reader := &byteReader{data: body}
	reader.uint16() // legacy version
	random := reader.bytes(32)
	reader.bytes(reader.uint8()) // session id
	suite = reader.uint16()
	reader.uint8() // compression
	retry = string(random) == string(helloRetryRequestRandom)

	extensions := &byteReader{data: reader.bytes(int(reader.uint16()))}
	version := uint16(0)
	for extensions.remaining() > 0 && !extensions.failed {
		extensionType := extensions.uint16()
		data := &byteReader{data: extensions.bytes(int(extensions.uint16()))}
		switch extensionType {
		case extensionSupportedVersions:
			version = data.uint16()
		case extensionKeyShare:
			group = data.uint16()
			if !retry { // a HelloRetryRequest names a group and has no key
				share = data.bytes(int(data.uint16()))
			}
		}
	}
	if reader.failed || extensions.failed {
		return 0, 0, nil, false, errors.New("could not read the server's ServerHello")
	}
	if version != tlsreport.VersionTLS13 {
		return 0, 0, nil, false, errors.New("the server did not agree to TLS 1.3")
	}
	return suite, group, share, retry, nil
}

// serverHandshakeCipher works out the server's handshake traffic key (RFC
// 8446 section 7.1): from the shared secret and a hash of the ClientHello and
// ServerHello, through HKDF, to the AEAD and IV that decrypt the records.
func serverHandshakeCipher(newHash func() hash.Hash, keyLength int, suite uint16, secret, transcript []byte) (cipher.AEAD, []byte, error) {
	size := newHash().Size()
	empty := newHash().Sum(nil)

	early, err := hkdf.Extract(newHash, make([]byte, size), nil)
	if err != nil {
		return nil, nil, err
	}
	derived, err := expandLabel(newHash, early, "derived", empty, size)
	if err != nil {
		return nil, nil, err
	}
	handshake, err := hkdf.Extract(newHash, secret, derived)
	if err != nil {
		return nil, nil, err
	}
	hasher := newHash()
	hasher.Write(transcript)
	trafficSecret, err := expandLabel(newHash, handshake, "s hs traffic", hasher.Sum(nil), size)
	if err != nil {
		return nil, nil, err
	}
	key, err := expandLabel(newHash, trafficSecret, "key", nil, keyLength)
	if err != nil {
		return nil, nil, err
	}
	iv, err := expandLabel(newHash, trafficSecret, "iv", nil, 12)
	if err != nil {
		return nil, nil, err
	}

	if suite == suiteChaCha {
		aead, err := chacha20poly1305.New(key)
		return aead, iv, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	return aead, iv, err
}

// expandLabel is HKDF-Expand-Label (RFC 8446 section 7.1): HKDF's expand with
// the label "tls13 <label>" and a context.
func expandLabel(newHash func() hash.Hash, secret []byte, label string, context []byte, length int) ([]byte, error) {
	info := binary.BigEndian.AppendUint16(nil, uint16(length))
	info = append(info, byte(len("tls13 "+label)))
	info = append(info, "tls13 "+label...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdf.Expand(newHash, secret, string(info), length)
}

// parseCertificates13 reads a TLS 1.3 Certificate message: a "request
// context" (empty from a server), then a list of certificates each followed
// by its extensions.
func parseCertificates13(message []byte) ([]*x509.Certificate, error) {
	reader := &byteReader{data: message}
	reader.bytes(reader.uint8()) // request context
	list := &byteReader{data: reader.bytes(reader.uint24())}

	chain := []*x509.Certificate{}
	for list.remaining() > 0 && !list.failed {
		der := list.bytes(list.uint24())
		list.bytes(int(list.uint16())) // this certificate's extensions (OCSP and the like)
		if list.failed {
			break
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("could not read a certificate: %w", err)
		}
		chain = append(chain, certificate)
	}
	if reader.failed || list.failed {
		return nil, errors.New("could not read the server's Certificate message")
	}
	return chain, nil
}

// alertText names an alert from its two bytes (level, description).
func alertText(payload []byte) string {
	if len(payload) < 2 {
		return "(unreadable)"
	}
	names := map[byte]string{
		40: "handshake_failure", 42: "bad_certificate", 47: "illegal_parameter", 70: "protocol_version",
		71: "insufficient_security", 80: "internal_error", 109: "missing_extension", 112: "unrecognized_name",
		116: "certificate_required", 120: "no_application_protocol",
	}
	if name, known := names[payload[1]]; known {
		return name
	}
	return fmt.Sprintf("alert %d", payload[1])
}
