package tlsscan

// This file is the client side of the TLS scanner: it reads the
// ClientHello a TLS *client* sends when it connects to clavesight in
// listening mode (clavesight listen), and describes what it offers.
//
// This is much simpler than scanning a server. A server never lists what
// it supports, so the server scan has to probe it many times. A client
// lists everything in its first message, the ClientHello: its TLS
// versions, cipher suites, key exchange groups and signature schemes, all
// in its order of preference. So the client scan is: read one message,
// decode it, and politely refuse the connection.
//
// The ClientHello's layout is described at the top of clienthello.go,
// which builds one for the server scan. This file reads one back, using
// the same tables (registry.go) to put names to the numbers.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TLS extension numbers that only matter when reading a client's
// ClientHello. (The ones the server scan sends are in clienthello.go.)
const (
	extensionALPN uint16 = 16
)

// extensionNames names the extensions a client is likely to send, for the
// report's list of extensions. Unknown ones are shown by number.
var extensionNames = map[uint16]string{
	0:      "server_name",
	1:      "max_fragment_length",
	5:      "status_request",
	10:     "supported_groups",
	11:     "ec_point_formats",
	13:     "signature_algorithms",
	15:     "heartbeat",
	16:     "application_layer_protocol_negotiation",
	17:     "status_request_v2",
	18:     "signed_certificate_timestamp",
	21:     "padding",
	22:     "encrypt_then_mac",
	23:     "extended_master_secret",
	27:     "compress_certificate",
	28:     "record_size_limit",
	34:     "delegated_credential",
	35:     "session_ticket",
	41:     "pre_shared_key",
	42:     "early_data",
	43:     "supported_versions",
	44:     "cookie",
	45:     "psk_key_exchange_modes",
	47:     "certificate_authorities",
	49:     "post_handshake_auth",
	50:     "signature_algorithms_cert",
	51:     "key_share",
	57:     "quic_transport_parameters",
	0x4469: "application_settings",
	0x44CD: "application_settings",
	0xFE0D: "encrypted_client_hello",
	0xFF01: "renegotiation_info",
}

// Cipher suite numbers that are signals rather than real suites.
const (
	suiteEmptyRenegotiationInfo uint16 = 0x00FF // secure renegotiation (RFC 5746)
	suiteFallback               uint16 = 0x5600 // downgrade protection (RFC 7507)
)

// ScanClient reads one TLS client's ClientHello from reader, describes it,
// and then sends the client a "handshake failure" alert through writer, so
// the client sees a clean refusal rather than a hang. Problems are listed
// in the report rather than returned as an error.
//
// reader and writer are normally the same network connection. They are
// separate so the caller can first peek at the opening bytes (to tell TLS
// from SSH) through a buffered reader.
func ScanClient(reader io.Reader, writer io.Writer) *tlsreport.ClientReport {
	report := &tlsreport.ClientReport{
		ALPNProtocols:               []string{},
		ProtocolVersions:            []tlsreport.VersionReport{},
		CipherSuites:                []tlsreport.CipherSuiteReport{},
		Groups:                      []tlsreport.GroupReport{},
		KeyShares:                   []tlsreport.KeyShareReport{},
		SignatureSchemes:            []tlsreport.SchemeReport{},
		CertificateSignatureSchemes: []tlsreport.SchemeReport{},
		Signals:                     []string{},
		Extensions:                  []string{},
		Notes:                       []string{},
		Problems:                    []string{},
	}

	body, err := readClientHello(reader)
	if err != nil {
		report.Problems = append(report.Problems, err.Error())
		return report
	}
	if err := parseClientHello(body, report); err != nil {
		report.Problems = append(report.Problems, err.Error())
	}

	// Refuse the connection politely: a fatal "handshake_failure" alert.
	// Errors do not matter; the client may already have gone.
	_, _ = writer.Write(handshakeFailureAlert)

	report.Notes = append(report.Notes,
		"Everything is listed in the client's order of preference.",
		"This is what the client offered in one connection. It may offer something different to other servers, "+
			"or try again with older settings if a connection fails.",
		"Clavesight refused the connection after reading the ClientHello, so the client will report a failed connection. "+
			"No certificate was sent, so nothing is known about how the client checks certificates.")
	if len(report.KeyShares) > 0 {
		report.Notes = append(report.Notes,
			"Key shares are the groups the client sent a public key for up front; it can still use any of its groups if the server asks for one.")
	}
	return report
}

// handshakeFailureAlert is a TLS alert record: type 21 (alert), version
// TLS 1.2, length 2, level 2 (fatal), description 40 (handshake_failure).
var handshakeFailureAlert = []byte{21, 3, 3, 0, 2, 2, 40}

// readClientHello reads TLS records until it has a whole ClientHello
// message, and returns the message's body (without its 4-byte handshake
// header). A ClientHello usually fits in one record, but may be split over
// several; post-quantum key shares make it bigger than it used to be.
func readClientHello(reader io.Reader) ([]byte, error) {
	handshake := []byte{}
	for {
		header := make([]byte, 5)
		if _, err := io.ReadFull(reader, header); err != nil {
			return nil, fmt.Errorf("did not receive a ClientHello: %w", err)
		}

		// Very old clients start with an SSL 2.0-style hello, whose
		// first byte has the top bit set.
		if len(handshake) == 0 && header[0]&0x80 != 0 {
			return nil, errors.New("the client sent an old SSL 2.0-style hello, which Clavesight does not decode; the client is very old or deliberately compatible with SSL 2.0")
		}
		if header[0] != 22 {
			return nil, fmt.Errorf("the client did not send a TLS handshake (it starts % x)", header)
		}

		length := int(header[3])<<8 | int(header[4])
		if length == 0 || length > 18432 {
			return nil, fmt.Errorf("the client sent a malformed TLS record (length %d)", length)
		}
		fragment := make([]byte, length)
		if _, err := io.ReadFull(reader, fragment); err != nil {
			return nil, fmt.Errorf("the ClientHello was cut short: %w", err)
		}
		handshake = append(handshake, fragment...)

		// Once the 4-byte handshake header is in, we know how much to
		// wait for.
		if len(handshake) >= 4 {
			if handshake[0] != 1 {
				return nil, fmt.Errorf("the client's first handshake message is not a ClientHello (type %d)", handshake[0])
			}
			messageLength := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			if messageLength > 131072 {
				return nil, fmt.Errorf("the client's ClientHello is implausibly long (%d bytes)", messageLength)
			}
			if len(handshake) >= 4+messageLength {
				return handshake[4 : 4+messageLength], nil
			}
		}
	}
}

// HelloIsWhole says whether TLS bytes hold a whole ClientHello, or can never hold one, so
// that there is no more to wait for. It is for protocols that carry TLS in packets.
func HelloIsWhole(data []byte) bool {
	_, err := readClientHello(bytes.NewReader(data))
	return !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF)
}

// parseClientHello decodes a ClientHello body into the report.
func parseClientHello(body []byte, report *tlsreport.ClientReport) error {
	reader := &byteReader{data: body}

	legacyVersion := reader.uint16()
	reader.bytes(32)                  // random
	reader.bytes(int(reader.uint8())) // session id

	suites := &byteReader{data: reader.bytes(int(reader.uint16()))}
	compression := reader.bytes(int(reader.uint8())) // nearly always only "none" nowadays
	report.SessionFeatures.Compression = []string{}
	for _, method := range compression {
		report.SessionFeatures.Compression = append(report.SessionFeatures.Compression, compressionName(method))
	}
	if reader.failed {
		return errors.New("could not read the client's ClientHello")
	}

	// The cipher suites, in the client's order.
	sawGREASE := false
	for suites.remaining() >= 2 {
		id := suites.uint16()
		switch {
		case isGREASE(id):
			sawGREASE = true
		case id == suiteEmptyRenegotiationInfo:
			report.SessionFeatures.SecureRenegotiation = true
			report.Signals = append(report.Signals, "TLS_EMPTY_RENEGOTIATION_INFO_SCSV (0x00FF): supports secure renegotiation")
		case id == suiteFallback:
			report.Signals = append(report.Signals, "TLS_FALLBACK_SCSV (0x5600): this is a retry with older settings after a failed connection")
		default:
			report.CipherSuites = append(report.CipherSuites, describeOfferedSuite(id))
		}
	}

	// The extensions. Very old clients send none.
	supportedVersions := []uint16{}
	if reader.remaining() > 0 {
		extensions := &byteReader{data: reader.bytes(int(reader.uint16()))}
		for extensions.remaining() > 0 && !extensions.failed {
			extensionType := extensions.uint16()
			data := &byteReader{data: extensions.bytes(int(extensions.uint16()))}
			if isGREASE(extensionType) {
				sawGREASE = true
				continue
			}
			report.Extensions = append(report.Extensions, extensionName(extensionType))

			switch extensionType {
			case extensionServerName:
				report.ServerNameRequested = readServerName(data)
			case extensionALPN:
				list := &byteReader{data: data.bytes(int(data.uint16()))}
				for list.remaining() > 0 && !list.failed {
					report.ALPNProtocols = append(report.ALPNProtocols, string(list.bytes(list.uint8())))
				}
			case extensionSupportedVersions:
				list := &byteReader{data: data.bytes(data.uint8())}
				for _, id := range readNumbers(list) {
					if isGREASE(id) {
						sawGREASE = true
					} else {
						supportedVersions = append(supportedVersions, id)
					}
				}
			case extensionSupportedGroups:
				list := &byteReader{data: data.bytes(int(data.uint16()))}
				for _, id := range readNumbers(list) {
					if isGREASE(id) {
						sawGREASE = true
					} else {
						report.Groups = append(report.Groups, describeOfferedGroup(id))
					}
				}
			case extensionKeyShare:
				list := &byteReader{data: data.bytes(int(data.uint16()))}
				for list.remaining() > 0 && !list.failed {
					id := list.uint16()
					key := list.bytes(int(list.uint16()))
					if isGREASE(id) {
						sawGREASE = true
						continue
					}
					report.KeyShares = append(report.KeyShares, tlsreport.KeyShareReport{ID: tlsreport.HexID(id), Name: describeOfferedGroup(id).Name, KeyBytes: len(key)})
				}
			case extensionSignatureAlgorithms:
				list := &byteReader{data: data.bytes(int(data.uint16()))}
				report.SignatureSchemes = describeOfferedSchemes(readNumbers(list), &sawGREASE)
			case extensionSignatureAlgsCert:
				list := &byteReader{data: data.bytes(int(data.uint16()))}
				report.CertificateSignatureSchemes = describeOfferedSchemes(readNumbers(list), &sawGREASE)
			case extensionRenegotiationInfo:
				report.SessionFeatures.SecureRenegotiation = true
				report.Signals = append(report.Signals, "renegotiation_info extension: supports secure renegotiation")
			case extensionExtendedMasterSecret:
				report.SessionFeatures.ExtendedMasterSecret = true
				report.Signals = append(report.Signals, "extended_master_secret: protects against the triple handshake attack")
			case extensionEncryptThenMAC:
				report.SessionFeatures.EncryptThenMAC = true
			case extensionSessionTicket:
				report.SessionFeatures.SessionTickets = true
			case extensionStatusRequest:
				report.SessionFeatures.OCSPStapling = true
			}
		}
		if reader.failed || extensions.failed { // (reader: the list as a whole is cut short)
			return errors.New("could not read the extensions in the client's ClientHello")
		}
	}

	// The versions. Since TLS 1.3, clients list every version they will
	// use in the supported_versions extension. Older clients only give
	// their newest version, in the ClientHello itself.
	if len(supportedVersions) > 0 {
		for _, version := range supportedVersions {
			report.ProtocolVersions = append(report.ProtocolVersions, describeOfferedVersion(version))
		}
	} else {
		report.ProtocolVersions = append(report.ProtocolVersions, describeOfferedVersion(legacyVersion))
		report.Notes = append(report.Notes,
			"The client did not send a list of versions (supported_versions), so only its newest version is known. "+
				"It may also accept older versions.")
	}

	// A client that cannot use TLS 1.3 offers its signature schemes with
	// their TLS 1.2 meaning: the ECDSA schemes named after a curve then
	// accept a key on any curve (see describeTLS12Scheme).
	offersTLS13 := false
	for _, version := range supportedVersions {
		if version == tlsreport.VersionTLS13 {
			offersTLS13 = true
		}
	}
	if !offersTLS13 {
		report.SignatureSchemes = withTLS12Meaning(report.SignatureSchemes)
		report.CertificateSignatureSchemes = withTLS12Meaning(report.CertificateSignatureSchemes)
	}

	// Encrypted Client Hello hides the real server name. Browsers also send
	// a dummy one, which looks the same, so we cannot say which this is.
	if slices.Contains(report.Extensions, extensionName(0xFE0D)) {
		report.Signals = append(report.Signals, "encrypted_client_hello: either hides the real server name, or is the dummy that browsers send; the two cannot be told apart")
	}
	if sawGREASE {
		report.Signals = append(report.Signals, "GREASE: random placeholder values (RFC 8701) mixed into the lists to keep servers tolerant; they are left out of this report")
	}
	return nil
}

// withTLS12Meaning redescribes a client's offered signature schemes as
// TLS 1.2 uses them, for a client that does not offer TLS 1.3.
func withTLS12Meaning(schemes []tlsreport.SchemeReport) []tlsreport.SchemeReport {
	result := []tlsreport.SchemeReport{}
	for _, offered := range schemes {
		for _, known := range tlsreport.SignatureSchemes {
			if tlsreport.HexID(known.ID) == offered.ID {
				offered = tlsreport.DescribeTLS12Scheme(known, "")
			}
		}
		result = append(result, offered)
	}
	return result
}

// readServerName reads the host name from a server_name extension.
func readServerName(data *byteReader) string {
	list := &byteReader{data: data.bytes(int(data.uint16()))}
	for list.remaining() > 0 && !list.failed {
		nameType := list.uint8()
		name := list.bytes(int(list.uint16()))
		if nameType == 0 { // 0 = host name
			return string(name)
		}
	}
	return ""
}

// readNumbers reads a list of 2-byte numbers.
func readNumbers(list *byteReader) []uint16 {
	numbers := []uint16{}
	for list.remaining() >= 2 {
		numbers = append(numbers, list.uint16())
	}
	return numbers
}

// isGREASE says whether a number is a GREASE value (RFC 8701): 0x0A0A,
// 0x1A1A, 0x2A2A and so on up to 0xFAFA. Clients such as Chrome put these
// meaningless values in their lists so that servers learn to ignore
// values they do not know.
func isGREASE(id uint16) bool {
	return id&0x0F0F == 0x0A0A && id>>8 == id&0xFF
}

// extensionName names an extension, with its number.
func extensionName(id uint16) string {
	if name, found := extensionNames[id]; found {
		return fmt.Sprintf("%s (%d)", name, id)
	}
	return fmt.Sprintf("unknown (%d)", id)
}

// unknownName is how numbers missing from registry.go are named. They have
// no primitives, so the policy reports them as not covered.
func unknownName(id uint16) string {
	return "unknown (" + tlsreport.HexID(id) + ")"
}

// describeOfferedVersion describes a TLS version a client offered.
func describeOfferedVersion(id uint16) tlsreport.VersionReport {
	report := tlsreport.VersionReport{Version: tlsreport.VersionName(id), Supported: true}
	for _, known := range tlsreport.AllVersions {
		if id == known {
			report.Primitives = tlsreport.VersionPrimitives(id)
		}
	}
	// SSL 3.0 is never probed on servers, but an old client may still
	// offer it.
	if id == tlsreport.VersionSSL30 {
		report.Version, report.Primitives = "SSL 3.0", []string{"SSL-3.0"}
	}
	return report
}

// describeOfferedSuite describes a cipher suite a client offered, TLS 1.3
// or older.
func describeOfferedSuite(id uint16) tlsreport.CipherSuiteReport {
	suite, found := tlsreport.FindTLS13CipherSuite(id)
	if !found {
		suite, found = tlsreport.FindLegacyCipherSuite(id)
	}
	if !found {
		return tlsreport.CipherSuiteReport{ID: tlsreport.HexID(id), Name: unknownName(id), KeyExchange: "unknown", Authentication: "unknown"}
	}
	return tlsreport.CipherSuiteReport{
		ID:             tlsreport.HexID(id),
		Name:           suite.Name,
		KeyExchange:    suite.KeyExchange,
		Authentication: suite.Authentication,
		Primitives:     tlsreport.CipherSuitePrimitives(suite),
	}
}

// describeOfferedGroup describes a key exchange group a client offered.
// The TLS 1.3 table is checked first, then the older curves, then the
// numbers ML-KEM had before it was standardised.
func describeOfferedGroup(id uint16) tlsreport.GroupReport {
	for _, table := range [][]tlsreport.GroupInfo{tlsreport.TLS13Groups, tlsreport.LegacyCurves, tlsreport.PreStandardGroups} {
		for _, group := range table {
			if group.ID == id {
				return tlsreport.GroupReport{ID: tlsreport.HexID(id), Name: group.Name, Type: group.Type, Primitives: group.Primitives}
			}
		}
	}
	return tlsreport.GroupReport{ID: tlsreport.HexID(id), Name: unknownName(id), Type: "unknown"}
}

// describeOfferedSchemes describes a list of signature schemes a client
// offered, leaving out GREASE values (and noting that it saw some).
func describeOfferedSchemes(ids []uint16, sawGREASE *bool) []tlsreport.SchemeReport {
	schemes := []tlsreport.SchemeReport{}
	for _, id := range ids {
		if isGREASE(id) {
			*sawGREASE = true
			continue
		}
		scheme := tlsreport.SchemeReport{ID: tlsreport.HexID(id), Name: unknownName(id)}
		for _, known := range tlsreport.SignatureSchemes {
			if known.ID == id {
				scheme.Name, scheme.Primitives = known.Name, known.Primitives
			}
		}
		schemes = append(schemes, scheme)
	}
	return schemes
}
