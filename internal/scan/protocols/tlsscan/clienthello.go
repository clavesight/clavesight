package tlsscan

// This file builds a TLS "ClientHello", the first message a client sends.
//
// Why build it by hand? Go's crypto/tls package is meant for making secure
// connections, not for testing servers. It will not let us offer just one
// signature scheme, and it cannot offer old suites such as DHE at all. To ask
// the server "do you support X?" we have to write the message ourselves and
// offer only X.
//
// The layout of a ClientHello is defined in RFC 5246 (TLS 1.2) section 7.4.1.2
// and RFC 8446 (TLS 1.3) section 4.1.2. In short:
//
//	record header      type (22 = handshake), version, length
//	handshake header   type (1 = ClientHello), length
//	client version
//	32 random bytes
//	session id
//	list of cipher suites
//	list of compression methods (always just "none")
//	list of extensions (server name, groups, signature schemes, ...)
//
// Most lists in TLS start with their length in bytes, written as 1, 2 or 3
// bytes. The helper functions at the bottom of this file add those lengths.

import (
	"crypto/rand"
	"net"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// TLS extension numbers we use (IANA "ExtensionType Values").
const (
	extensionServerName           uint16 = 0
	extensionSupportedGroups      uint16 = 10
	extensionECPointFormats       uint16 = 11
	extensionSignatureAlgorithms  uint16 = 13
	extensionStatusRequest        uint16 = 5
	extensionEncryptThenMAC       uint16 = 22
	extensionExtendedMasterSecret uint16 = 23
	extensionSessionTicket        uint16 = 35
	extensionSupportedVersions    uint16 = 43
	extensionSignatureAlgsCert    uint16 = 50
	extensionKeyShare             uint16 = 51
	extensionRenegotiationInfo    uint16 = 0xFF01
)

// keyShare is one public key offered for TLS 1.3 key exchange.
type keyShare struct {
	Group     uint16
	PublicKey []byte
}

// clientHelloOptions says what to put in a ClientHello.
type clientHelloOptions struct {
	// Version is the TLS version to ask for. For TLS 1.3 the message is
	// written the TLS 1.3 way (see buildClientHello).
	Version uint16

	// CipherSuites lists the suites we offer.
	CipherSuites []uint16

	// Groups lists the key exchange groups we offer (the
	// "supported_groups" extension).
	Groups []uint16

	// KeyShares are the public keys sent up front for TLS 1.3. It may be
	// empty: the server then answers with a HelloRetryRequest naming the
	// group it would like to use. The group scan relies on this.
	KeyShares []keyShare

	// SignatureSchemes lists the schemes the server may use to sign the
	// handshake (the "signature_algorithms" extension).
	SignatureSchemes []uint16

	// ServerName is the host name sent in the Server Name Indication
	// extension, so servers hosting many sites pick the right one. Leave
	// it empty to send none.
	ServerName string

	// ALPN names the application protocols wanted (see alpn.go). Empty
	// sends none, which is normal for a scan.
	ALPN []string

	// SessionFeatures adds what the session features probe asks about
	// (see sessionfeatures.go), for TLS 1.2 and older: session tickets,
	// encrypt-then-MAC, and DEFLATE compression as well as none.
	SessionFeatures bool
}

// buildClientHello returns a complete ClientHello record, ready to send.
func buildClientHello(options clientHelloOptions) []byte {
	isTLS13 := options.Version == tlsreport.VersionTLS13

	// --- The body of the ClientHello -----------------------------------

	body := []byte{}

	// Client version. TLS 1.3 keeps "TLS 1.2" here for compatibility with
	// old equipment and asks for 1.3 in the supported_versions extension.
	if isTLS13 {
		body = append(body, uint16Bytes(tlsreport.VersionTLS12)...)
	} else {
		body = append(body, uint16Bytes(options.Version)...)
	}

	// 32 random bytes, as every ClientHello must have.
	body = append(body, randomBytes(32)...)

	// Session id: 32 random bytes. We never resume a session, but TLS 1.3
	// servers expect one, for compatibility with older middleboxes.
	body = append(body, withLength8(randomBytes(32))...)

	// The cipher suites we offer.
	suites := []byte{}
	for _, suite := range options.CipherSuites {
		suites = append(suites, uint16Bytes(suite)...)
	}
	body = append(body, withLength16(suites)...)

	// Compression methods: only "null" (0), meaning no compression;
	// the session features probe also offers DEFLATE (1) first, to see
	// whether the server would take it.
	if options.SessionFeatures && !isTLS13 {
		body = append(body, withLength8([]byte{1, 0})...)
	} else {
		body = append(body, withLength8([]byte{0})...)
	}

	// The extensions.
	body = append(body, withLength16(buildExtensions(options))...)

	// --- Wrap the body in a handshake header and a record header ---------

	handshake := []byte{1} // handshake type 1 = ClientHello
	handshake = append(handshake, withLength24(body)...)

	record := []byte{22} // record type 22 = handshake
	// Record version: "TLS 1.0" is the most widely accepted value here,
	// whatever version we are really asking for.
	record = append(record, uint16Bytes(tlsreport.VersionTLS10)...)
	record = append(record, withLength16(handshake)...)

	return record
}

// buildExtensions writes the extensions part of a ClientHello.
func buildExtensions(options clientHelloOptions) []byte {
	isTLS13 := options.Version == tlsreport.VersionTLS13
	extensions := []byte{}

	// Server Name Indication. Only host names are allowed here, never
	// IP addresses.
	if options.ServerName != "" && net.ParseIP(options.ServerName) == nil {
		name := []byte{0} // name type 0 = host name
		name = append(name, withLength16([]byte(options.ServerName))...)
		extensions = append(extensions, extension(extensionServerName, withLength16(name))...)
	}

	// Application protocol names, only when the server insists (alpn.go).
	if len(options.ALPN) > 0 {
		names := []byte{}
		for _, name := range options.ALPN {
			names = append(names, withLength8([]byte(name))...)
		}
		extensions = append(extensions, extension(extensionALPN, withLength16(names))...)
	}

	// The key exchange groups we support.
	groups := []byte{}
	for _, group := range options.Groups {
		groups = append(groups, uint16Bytes(group)...)
	}
	extensions = append(extensions, extension(extensionSupportedGroups, withLength16(groups))...)

	// Elliptic curve point formats: "uncompressed" (0) only. TLS 1.2 and
	// older servers may refuse ECDHE without this.
	extensions = append(extensions, extension(extensionECPointFormats, withLength8([]byte{0}))...)

	// Signature schemes. TLS 1.0 and 1.1 have no such extension: their
	// signature method is fixed.
	if options.Version >= tlsreport.VersionTLS12 {
		schemes := []byte{}
		for _, scheme := range options.SignatureSchemes {
			schemes = append(schemes, uint16Bytes(scheme)...)
		}
		extensions = append(extensions, extension(extensionSignatureAlgorithms, withLength16(schemes))...)

		// Separately, say that the certificates themselves may be
		// signed with anything we know. Without this, the restriction
		// above would also apply to the certificate chain, and the
		// server might refuse us only because its CA used a different
		// algorithm. We want to test the server's own key.
		allSchemes := []byte{}
		for _, scheme := range tlsreport.SignatureSchemeIDs() {
			allSchemes = append(allSchemes, uint16Bytes(scheme)...)
		}
		extensions = append(extensions, extension(extensionSignatureAlgsCert, withLength16(allSchemes))...)
	}

	if isTLS13 {
		// Ask for TLS 1.3, and only TLS 1.3.
		versions := withLength8(uint16Bytes(tlsreport.VersionTLS13))
		extensions = append(extensions, extension(extensionSupportedVersions, versions)...)

		// Public keys for key exchange.
		shares := []byte{}
		for _, share := range options.KeyShares {
			shares = append(shares, uint16Bytes(share.Group)...)
			shares = append(shares, withLength16(share.PublicKey)...)
		}
		extensions = append(extensions, extension(extensionKeyShare, withLength16(shares))...)
	} else {
		// Extensions that make older servers happier. They are empty
		// "I support this" markers.
		extensions = append(extensions, extension(extensionExtendedMasterSecret, []byte{})...)
		extensions = append(extensions, extension(extensionRenegotiationInfo, withLength8([]byte{}))...)

		// The session features probe also asks for a session ticket and
		// for encrypt-then-MAC (both empty markers).
		if options.SessionFeatures {
			extensions = append(extensions, extension(extensionSessionTicket, []byte{})...)
			extensions = append(extensions, extension(extensionEncryptThenMAC, []byte{})...)
		}
	}

	return extensions
}

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

// extension writes one extension: its type number, then its data with a
// 2-byte length in front.
func extension(extensionType uint16, data []byte) []byte {
	result := uint16Bytes(extensionType)
	return append(result, withLength16(data)...)
}

// uint16Bytes writes a number as 2 bytes, most significant first, which is
// the order TLS uses.
func uint16Bytes(value uint16) []byte {
	return []byte{byte(value >> 8), byte(value)}
}

// withLength8 puts a 1-byte length in front of data.
func withLength8(data []byte) []byte {
	result := []byte{byte(len(data))}
	return append(result, data...)
}

// withLength16 puts a 2-byte length in front of data.
func withLength16(data []byte) []byte {
	result := uint16Bytes(uint16(len(data)))
	return append(result, data...)
}

// withLength24 puts a 3-byte length in front of data.
func withLength24(data []byte) []byte {
	length := len(data)
	result := []byte{byte(length >> 16), byte(length >> 8), byte(length)}
	return append(result, data...)
}

// randomBytes returns n random bytes.
func randomBytes(n int) []byte {
	data := make([]byte, n)
	// crypto/rand never fails on supported systems.
	_, _ = rand.Read(data)
	return data
}
