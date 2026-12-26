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
//  1. Send a ClientHello with a key share for a group the server accepts (see
//     groupsForFetch).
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
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"slices"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// The TLS 1.3 cipher suites and groups used here.
const (
	suiteAES128GCM uint16 = 0x1301
	suiteAES256GCM uint16 = 0x1302
	suiteChaCha    uint16 = 0x1303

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
// handshake described above. accepted are the groups the scan found.
func (s *Scanner) fetchCertificatesWithOwnTLS13(accepted []tlsreport.GroupReport) ([]*x509.Certificate, error) {
	conn, err := s.connect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	groups := groupsForFetch(accepted)
	if s.Datagram {
		groups = smallGroup(accepted, groups)
	}
	return readCertificatesTLS13(conn, s.ServerName, s.alpn, groups, []uint16{suiteAES128GCM, suiteAES256GCM, suiteChaCha})
}

// groupsForFetch chooses the groups to send keys for: X25519, by itself and with
// ML-KEM, which nearly every server takes. For one that takes neither, it is the
// first group the scan found accepted that we can make a key for: a server set
// up for ML-KEM-1024 only, for example.
func groupsForFetch(accepted []tlsreport.GroupReport) []uint16 {
	usual := []uint16{groupX25519MLKEM768, tlsreport.GroupX25519}
	usable := []uint16{}
	for _, report := range accepted {
		for _, group := range tlsreport.TLS13Groups {
			if tlsreport.HexID(group.ID) != report.ID {
				continue
			}
			if slices.Contains(usual, group.ID) {
				return usual
			}
			if _, err := newGroupKey(group.ID); err == nil {
				usable = append(usable, group.ID)
			}
		}
	}
	if len(usable) == 0 {
		return usual
	}
	return usable[:1]
}

// smallGroup chooses one ordinary group that the server accepts, if there is one, so that the
// ClientHello fits in one UDP packet: a DTLS server may not put together one that comes in
// several. The group has no effect on the certificate.
func smallGroup(accepted []tlsreport.GroupReport, otherwise []uint16) []uint16 {
	for _, group := range []uint16{tlsreport.GroupX25519, tlsreport.GroupSecp256r1, tlsreport.GroupSecp384r1} {
		if slices.ContainsFunc(accepted, func(r tlsreport.GroupReport) bool { return r.ID == tlsreport.HexID(group) }) {
			return []uint16{group}
		}
	}
	return otherwise
}

// readCertificatesTLS13 does the handshake on a connection. alpn names the
// application protocols, for a server that insists (see alpn.go); a key is sent
// for each of groups; suites are the cipher suites offered, in order.
func readCertificatesTLS13(conn net.Conn, serverName string, alpn []string, groups, suites []uint16) ([]*x509.Certificate, error) {
	keys := map[uint16]*groupKey{}
	shares := []keyShare{}
	for _, group := range groups {
		key, err := newGroupKey(group)
		if err != nil {
			return nil, err
		}
		keys[group] = key
		shares = append(shares, key.share)
	}

	hello := buildClientHello(clientHelloOptions{
		Version:          tlsreport.VersionTLS13,
		CipherSuites:     suites,
		Groups:           groups,
		KeyShares:        shares,
		SignatureSchemes: tlsreport.SignatureSchemeIDs(),
		ServerName:       serverName,
		ALPN:             alpn,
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
	key, offered := keys[group]
	if !offered {
		return nil, fmt.Errorf("the server chose group 0x%04X, which was not offered a key", group)
	}
	secret, err := key.secret(share)
	if err != nil {
		return nil, err
	}

	// Over UDP the connection does the rest itself, as DTLS encrypts in its own way.
	var next func() (kind byte, content []byte, err error)
	if own, is := conn.(ownDecryption); is {
		if err := own.Decrypt(suite, secret); err != nil {
			return nil, err
		}
		next = func() (byte, []byte, error) { return readRecord(conn) }
	} else {
		keys, err := serverHandshakeKeys(suite, secret, "tls13 ", func(newHash func() hash.Hash) []byte {
			hasher := newHash()
			hasher.Write(transcript)
			return hasher.Sum(nil)
		})
		if err != nil {
			return nil, err
		}
		next = (&encryptedRecords{conn: conn, keys: keys}).next
	}

	// Read the encrypted records until the Certificate message is in them.
	var pending []byte // handshake bytes not yet made into whole messages
	for range maxRecordsRead {
		innerType, content, err := next()
		if err != nil {
			return nil, err
		}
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

// ownDecryption is a connection that decrypts what the server sends by itself, once it is
// told the cipher suite and the shared secret. It then gives the handshake messages in
// records that are not encrypted. DTLS 1.3's is one (package dtls).
type ownDecryption interface {
	Decrypt(suite uint16, secret []byte) error
}

// encryptedRecords reads the records that a TLS 1.3 server encrypts with its handshake key.
type encryptedRecords struct {
	conn     net.Conn
	keys     *HandshakeKeys
	sequence uint64 // the number of the next record
}

// next gives the content of the next record and its real type. Empty ones are passed over.
func (r *encryptedRecords) next() (byte, []byte, error) {
	for r.sequence < maxRecordsRead {
		header := make([]byte, 5)
		recordType, body, err := readRecordKeepingHeader(r.conn, header)
		if err != nil {
			return 0, nil, err
		}
		switch recordType {
		case recordChangeCipherSpec:
			continue // a compatibility record, not encrypted and not counted
		case recordAlert:
			return recordAlert, body, nil
		case recordApplicationData:
		default:
			return 0, nil, fmt.Errorf("unexpected TLS record type %d", recordType)
		}
		if len(body) > maxEncryptedRecord {
			return 0, nil, errors.New("an encrypted record is longer than TLS allows")
		}
		kind, content, err := r.keys.Open(r.sequence, header, body)
		if err != nil {
			return 0, nil, errors.New("could not decrypt the server's handshake: the keys do not match")
		}
		r.sequence++
		if len(content) > 0 {
			return kind, content, nil
		}
	}
	return 0, nil, errors.New("the server's Certificate message did not arrive")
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

// HandshakeKeys are what decrypts the records of a server's handshake.
type HandshakeKeys struct {
	aead cipher.AEAD
	iv   []byte
	// Numbers is the key that DTLS 1.3 hides the records' numbers with.
	Numbers []byte
}

// Open decrypts a record, given its number and its header, and gives its content and real
// type: the last byte of what is encrypted that is not zero.
func (k *HandshakeKeys) Open(number uint64, header, body []byte) (kind byte, content []byte, err error) {
	// The nonce is the IV with the record number mixed into its end; the
	// record header is the "additional data".
	nonce := append([]byte{}, k.iv...)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(number >> (8 * i))
	}
	plain, err := k.aead.Open(nil, nonce, body, header)
	if err != nil {
		return 0, nil, err
	}
	end := len(plain)
	for end > 0 && plain[end-1] == 0 {
		end--
	}
	if end == 0 {
		return 0, nil, nil
	}
	return plain[end-1], plain[:end-1], nil
}

// serverHandshakeKeys works out the server's handshake traffic keys (RFC
// 8446 section 7.1): from the shared secret and a hash of the ClientHello and
// ServerHello, through HKDF, to the AEAD and IV that decrypt the records.
// labels is what every label starts with, "tls13 " or "dtls13", and transcript
// gives the hash of the messages, with the hash of the cipher suite.
func serverHandshakeKeys(suite uint16, secret []byte, labels string, transcript func(newHash func() hash.Hash) []byte) (*HandshakeKeys, error) {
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
	size := newHash().Size()
	empty := newHash().Sum(nil)

	// Each step's error is kept, and the steps after it do nothing.
	var failed error
	extract := func(secret, salt []byte) []byte {
		if failed != nil {
			return nil
		}
		var key []byte
		key, failed = hkdf.Extract(newHash, secret, salt)
		return key
	}
	expand := func(secret []byte, label string, context []byte, length int) []byte {
		if failed != nil {
			return nil
		}
		var key []byte
		key, failed = expandLabel(newHash, secret, labels+label, context, length)
		return key
	}
	early := extract(make([]byte, size), nil)
	handshake := extract(secret, expand(early, "derived", empty, size))
	traffic := expand(handshake, "s hs traffic", transcript(newHash), size)
	key := expand(traffic, "key", nil, keyLength)
	keys := &HandshakeKeys{iv: expand(traffic, "iv", nil, 12), Numbers: expand(traffic, "sn", nil, keyLength)}
	if failed != nil {
		return nil, failed
	}

	if suite == suiteChaCha {
		aead, err := chacha20poly1305.New(key)
		keys.aead = aead
		return keys, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	keys.aead, err = cipher.NewGCM(block)
	return keys, err
}

// expandLabel is HKDF-Expand-Label (RFC 8446 section 7.1): HKDF's expand with
// a label ("tls13 key") and a context.
func expandLabel(newHash func() hash.Hash, secret []byte, label string, context []byte, length int) ([]byte, error) {
	info := binary.BigEndian.AppendUint16(nil, uint16(length))
	info = append(info, byte(len(label)))
	info = append(info, label...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdf.Expand(newHash, secret, string(info), length)
}

// parseCertificates13 reads a TLS 1.3 Certificate message: a "request
// context" (empty from a server), then a list of certificates each followed
// by its extensions. If one cannot be read, the chain ends there: the first is
// the server's own, and must be readable.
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
		if err != nil && len(chain) > 0 {
			return chain, nil
		}
		if err != nil {
			return nil, fmt.Errorf("could not read a certificate: %w", err)
		}
		chain = append(chain, certificate)
	}
	if reader.failed || list.failed {
		return nil, errors.New("could not read the server's Certificate message")
	}
	if len(chain) == 0 {
		return nil, errors.New("the server's Certificate message has no certificate in it")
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
