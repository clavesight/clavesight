package tlsscan

// This file finds the server's "session features": properties of a TLS
// connection that are not algorithms, but still matter to its security.
// They are kept in the JSON report and the CBOM only; the readable
// reports do not show them, and the policy does not rate them.
//
//   - Extended master secret (RFC 7627): ties the session's keys to the
//     whole handshake, which stops the "triple handshake" attack.
//   - Secure renegotiation (RFC 5746): stops an attacker splicing their
//     own data in front of a client's when a connection is renegotiated.
//   - Encrypt-then-MAC (RFC 7366): for CBC cipher suites, checks the data
//     before decrypting it, which stops padding oracle attacks such as
//     Lucky Thirteen.
//   - Compression: DEFLATE inside TLS leaks secrets (the CRIME attack);
//     it should be off.
//   - Session tickets (RFC 5077): the server hands the client its session,
//     encrypted with a ticket key, to resume later. Convenient, but a
//     stolen or never-changed ticket key undoes forward secrecy.
//   - OCSP stapling: the server sends a recent "not revoked" answer from
//     its certificate authority along with its certificate.
//
// All but OCSP stapling belong to TLS 1.2 and older: TLS 1.3 always has
// the protection of the first three, forbids compression, and sends its
// tickets encrypted. They are tested with the newest of those versions
// the server accepts. A server only sends back an extension the client
// asked for, so an extension in the ServerHello means "yes, I do that".
// Every one of our TLS 1.2-and-older offers already asks for extended
// master secret and secure renegotiation, so the server's first answer
// gives those two; one more offer asks for the rest. A server agrees to
// encrypt-then-MAC only when it picks a CBC suite, so that offer lists only
// the server's CBC suites when it has any.
//
// OCSP stapling is read from the ordinary connection Go's TLS client
// makes for the certificates: that client always asks for it, in every
// version.

import (
	"crypto/tls"
	"strconv"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// yesNo makes a *bool for SessionFeatures.
func yesNo(value bool) *bool {
	return &value
}

// compressionName names a TLS compression method.
func compressionName(method byte) string {
	switch method {
	case 0:
		return "none"
	case 1:
		return "DEFLATE"
	}
	return "method " + strconv.Itoa(int(method))
}

// scanSessionFeatures finds the server's session features.
//
//   - version is the newest TLS 1.2-or-older version the server accepts,
//     or 0 if none; firstAnswer the server's answer when that version was
//     tested (see scanVersions); listings the cipher suites found.
//   - standard is the ordinary connection Go's TLS client made, and
//     standardWorked says whether it did.
//
// It returns nil when nothing could be tested.
func (s *Scanner) scanSessionFeatures(version uint16, firstAnswer *serverResponse, listings []tlsreport.CipherSuiteListing, standard tls.ConnectionState, standardWorked bool) *tlsreport.SessionFeatures {
	features := &tlsreport.SessionFeatures{}
	tested := false

	if standardWorked {
		features.OCSPStapling = yesNo(len(standard.OCSPResponse) > 0)
		features.OCSPTestedWith = tlsreport.VersionName(standard.Version)
		tested = true
	}

	if version != 0 && firstAnswer != nil && firstAnswer.Hello != nil {
		features.TestedWith = tlsreport.VersionName(version)
		hello := firstAnswer.Hello
		features.ExtendedMasterSecret = yesNo(containsID(hello.Extensions, extensionExtendedMasterSecret))
		features.SecureRenegotiation = yesNo(containsID(hello.Extensions, extensionRenegotiationInfo))
		tested = true

		// The server's suites for this version; the CBC ones on their own.
		all, cbc := []uint16{}, []uint16{}
		for _, listing := range listings {
			if listing.Version != tlsreport.VersionName(version) {
				continue
			}
			for _, suite := range listing.Suites {
				id, err := strconv.ParseUint(strings.TrimPrefix(suite.ID, "0x"), 16, 16)
				if err != nil {
					continue
				}
				all = append(all, uint16(id))
				if strings.Contains(suite.Name, "_CBC_") {
					cbc = append(cbc, uint16(id))
				}
			}
		}
		offer := all
		if len(cbc) > 0 {
			offer = cbc
		}
		if len(offer) > 0 {
			options := s.legacyOptions(version, offer)
			options.SessionFeatures = true
			if answer, err := s.probe(options); err == nil && answer.Hello != nil {
				features.Compression = compressionName(answer.Hello.CompressionMethod)
				features.SessionTickets = yesNo(containsID(answer.Hello.Extensions, extensionSessionTicket))
				if len(cbc) > 0 {
					features.EncryptThenMAC = yesNo(containsID(answer.Hello.Extensions, extensionEncryptThenMAC))
				}
			}
			// A refusal leaves these three out: the server may simply
			// not like being offered DEFLATE.
		}
	}

	if !tested {
		return nil
	}
	return features
}

// OneHandshakeFeatures gives the session features one handshake made by
// Go's TLS client shows (QUIC and VNC make only one): OCSP stapling, which
// Go's client always asks for.
func OneHandshakeFeatures(state tls.ConnectionState) *tlsreport.SessionFeatures {
	return &tlsreport.SessionFeatures{
		OCSPStapling:   yesNo(len(state.OCSPResponse) > 0),
		OCSPTestedWith: tlsreport.VersionName(state.Version),
	}
}
