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
// group we cannot make a key for (see newGroupKey): the server then asks for
// one, which is still an answer to all but the signature scheme scan.
func postQuantumKeyShare(group uint16) []keyShare {
	key, err := newGroupKey(group)
	if err != nil {
		return []keyShare{}
	}
	return []keyShare{key.share}
}
