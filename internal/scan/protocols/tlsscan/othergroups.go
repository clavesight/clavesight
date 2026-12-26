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

// The refusals of a server that shares no group, or nothing else it needs, with
// the client (RFC 8446, sections 4.1.1 and 6.2).
const (
	alertHandshakeFailure     = 40
	alertInsufficientSecurity = 71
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
// Over UDP (DTLS) it does nothing about silence, which says nothing about the
// reason and would cost more waiting. Only a server that refuses with an alert
// is asked (OpenSSL's does).
func (s *Scanner) tryOtherGroups(refusal error) *serverResponse {
	if !errors.Is(refusal, errRefused) {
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
	if s.oddRefusal(err) {
		options.KeyShares = postQuantumKeyShares(options.Groups)
		options.Groups = groupsOf(options.KeyShares)
		response, err = s.probe(options)
	}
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

// oddRefusal says whether a server refused a list of groups, sent without
// keys, for a reason that has nothing to do with the groups. It is then worth
// asking again with keys.
//
// Erlang 28.3 and 28.4 need this (their ssl 11.5; RabbitMQ and CouchDB run on
// it). They accept X25519MLKEM768 from a client that sends its key at once, as
// browsers do. If it only lists the group they should ask for the key, but fail
// while doing so and send "illegal parameter". ssl 11.6.0.10 is put right.
// Found with real servers, 2026-12-24.
//
// A server that shares no group says "handshake failure" or "insufficient
// security", so an ordinary one is not asked again.
func (s *Scanner) oddRefusal(err error) bool {
	var alert *alertError
	if s.Datagram || !errors.As(err, &alert) {
		return false
	}
	ordinary := []byte{alertHandshakeFailure, alertInsufficientSecurity, alertProtocolVersion, alertUnrecognizedName}
	return !slices.Contains(ordinary, alert.description)
}

// postQuantumKeyShares makes a key for each post-quantum group of a list, in its
// order, leaving out those we cannot make one for.
func postQuantumKeyShares(groups []uint16) []keyShare {
	shares := []keyShare{}
	for _, group := range groups {
		switch group {
		case groupX25519MLKEM768, groupSecP256r1MLKEM768, groupSecP384r1MLKEM1024, groupMLKEM768, groupMLKEM1024:
			shares = append(shares, postQuantumKeyShare(group)...)
		}
	}
	return shares
}

// groupsOf gives the groups of some keys.
func groupsOf(shares []keyShare) []uint16 {
	groups := []uint16{}
	for _, share := range shares {
		groups = append(groups, share.Group)
	}
	return groups
}
