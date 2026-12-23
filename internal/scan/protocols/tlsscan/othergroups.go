package tlsscan

// This file is for a server that accepts none of the four common elliptic
// curve groups: one that accepts only post-quantum key exchange, above all.
//
// The scan's usual TLS 1.3 offer has only those four in it (see tls13Options),
// because every ordinary server can answer it straight away. A server that
// accepts only ML-KEM refuses it, and would look as if it had no TLS 1.3 at
// all: the best kind of server there is would be reported as one that accepts
// nothing.

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"slices"

	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// alertProtocolVersion is the refusal of a server that does not have the
// version offered (RFC 8446, section 6.2), whatever the groups.
const alertProtocolVersion = 70

// tryOtherGroups is asked when a server has refused the usual TLS 1.3 offer,
// with the error it gave. It offers every other group. If the server asks for
// one of them, the scan uses that group from then on (tls13Options), and the
// server's answer is returned.
//
// It sends no keys with the offer, as the group scan does, so the offer stays
// small and the server names the group it wants. A server that hangs up without
// saying why is asked too: Windows does that when it accepts none of the groups.
// Over UDP (DTLS) it does nothing: a refusal there is silence, which says
// nothing about the reason.
func (s *Scanner) tryOtherGroups(refusal error) *serverResponse {
	if s.Datagram || !errors.Is(refusal, errRefused) {
		return nil
	}
	var alert *alertError
	if errors.As(refusal, &alert) && (alert.description == alertProtocolVersion || alert.description == alertUnrecognizedName) {
		return nil
	}
	options := s.tls13Options()
	usual := options.Groups
	options.KeyShares = []keyShare{}
	options.Groups = slices.DeleteFunc(tlsreport.GroupIDs(tlsreport.TLS13Groups), func(id uint16) bool { return slices.Contains(usual, id) })
	response, err := s.probe(options)
	if err != nil || response.Hello.Version != tlsreport.VersionTLS13 || !slices.Contains(options.Groups, response.Hello.KeyShareGroup) {
		return nil
	}
	s.otherGroup = response.Hello.KeyShareGroup
	return response
}

// postQuantumKeyShare makes a fresh public key for a post-quantum group, for
// the scans that need the server to go on with the handshake. As with
// standardKeyShares, the private half is never used. It returns none for a
// group we cannot make a key for (Go has no ML-KEM-512, or Brainpool curves):
// the server then asks for one, which is still an answer to all but the
// signature scheme scan.
//
// The two halves of a hybrid are in the order of its name, except that
// X25519MLKEM768 has ML-KEM first (draft-ietf-tls-ecdhe-mlkem).
func postQuantumKeyShare(group uint16) []keyShare {
	curve := func(c ecdh.Curve) []byte {
		key, err := c.GenerateKey(rand.Reader)
		if err != nil {
			return nil
		}
		return key.PublicKey().Bytes()
	}
	kem768 := func() []byte {
		key, err := mlkem.GenerateKey768()
		if err != nil {
			return nil
		}
		return key.EncapsulationKey().Bytes()
	}
	kem1024 := func() []byte {
		key, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil
		}
		return key.EncapsulationKey().Bytes()
	}

	var public []byte
	switch group {
	case groupX25519MLKEM768:
		public = slices.Concat(kem768(), curve(ecdh.X25519()))
	case 0x11EB: // SecP256r1MLKEM768
		public = slices.Concat(curve(ecdh.P256()), kem768())
	case 0x11ED: // SecP384r1MLKEM1024
		public = slices.Concat(curve(ecdh.P384()), kem1024())
	case 0x0201: // MLKEM768
		public = kem768()
	case 0x0202: // MLKEM1024
		public = kem1024()
	default:
		return []keyShare{}
	}
	return []keyShare{{Group: group, PublicKey: public}}
}
