package ike

// This file finds out which key exchange a server chooses when a client offers
// a choice: whether a client that prefers post-quantum gets it.

import (
	"encoding/binary"
	"slices"

	"github.com/clavesight/clavesight/internal/data/catalogue"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
)

// preferenceTries is how many offers prefersMLKEM makes at most. Usually one
// is enough. Each offer that is accepted leaves the server with a connection
// that is never finished, and strongSwan stops answering an address that has
// left five.
const preferenceTries = 3

// prefersMLKEM offers ML-KEM first and classical key exchange second, as a
// client that prefers post-quantum does, and says whether the server chose
// ML-KEM. Whether the server follows the client's order or its own does not
// matter: either way, this is what such a client gets.
//
// The choice is between whole proposals, because their order is the client's
// order of preference (RFC 7296, section 3.3). The other way to write it, one
// proposal with "ML-KEM-768 or NONE" (RFC 9370), has no such rule. Tried on
// strongSwan 6.0.6, which goes by its own order, and FortiOS 8.0.3, which goes
// by the client's (2026-12-22).
//
// Only what the server is known to accept is offered, so that both halves fit
// in a message that networks carry in one piece. It returns nil, for "not
// known", if there is no clear answer.
func (s *Scanner) prefersMLKEM(report *ikereport.Report, supportedGroups []uint16) *bool {
	yes, no := true, false
	classical, mlkem := classicalFirst(supportedGroups)
	additional := []transform{}
	for _, algorithm := range report.PostQuantumKeyExchange {
		if catalogue.HasKEM(algorithm.Primitives) {
			additional = append(additional, transform{Type: transformAdditional1, ID: uint16(algorithm.ID)})
		}
	}

	for try := 0; try < preferenceTries; try++ {
		group, data := realKeyExchange(classical)
		if data == nil {
			return nil // no classical group left that we can make a key for
		}
		offer := []proposal{}
		if len(additional) > 0 {
			offer = append(offer, acceptedProposals(report, classical, additional)...)
		}
		if len(mlkem) > 0 {
			offer = append(offer, acceptedProposals(report, mlkem, nil)...)
		}
		offer = append(offer, acceptedProposals(report, classical, nil)...)

		response, err := s.send(offer, keyExchangeChoice{group, data})
		if err != nil {
			return nil
		}
		if response.Chosen != nil {
			if choseMLKEM(response.Chosen.Transforms) {
				return &yes
			}
			return &no
		}
		if wanted, found := response.findNotify(notifyInvalidKEPayload); found && len(wanted.Data) >= 2 {
			// The server chose a proposal, but wants our key for another
			// group. ML-KEM there is the answer; otherwise, ask again with
			// that group alone.
			asked := binary.BigEndian.Uint16(wanted.Data)
			if slices.Contains(mlkem, asked) {
				return &yes
			}
			if !slices.Contains(classical, asked) {
				return nil
			}
			classical = []uint16{asked}
			continue
		}
		if _, refused := response.findNotify(notifyNoProposalChosen); !refused {
			return nil
		}
		// The server agreed to this group before, but cannot use a real key
		// for it (see realOffer), so leave it out.
		classical = slices.DeleteFunc(slices.Clone(classical), func(id uint16) bool { return id == group })
	}
	return nil
}

// choseMLKEM says whether the proposal a server chose has ML-KEM in it, as the
// first key exchange or an additional one. NONE (0) as the additional one
// means there is none.
func choseMLKEM(chosen []transform) bool {
	return slices.ContainsFunc(chosen, func(t transform) bool {
		list := ikereport.PostQuantumKeyExchanges
		switch t.Type {
		case transformKeyExchange:
			list = ikereport.FirstExchanges()
		case transformAdditional1:
		default:
			return false
		}
		algorithm, found := ikereport.FindAlgorithm(list, t.ID, 0)
		return found && catalogue.HasKEM(algorithm.Primitives)
	})
}

// acceptedProposals is proposalsWith for only the encryption, PRF and
// integrity algorithms that the server accepted.
func acceptedProposals(report *ikereport.Report, groups []uint16, extra []transform) []proposal {
	transforms := func(kind byte, list []ikereport.AlgorithmReport) []transform {
		result := []transform{}
		for _, algorithm := range list {
			result = append(result, transform{Type: kind, ID: uint16(algorithm.ID), KeyBits: uint16(algorithm.KeyBits)})
		}
		return result
	}
	isAEAD := func(t transform) bool {
		algorithm, _ := ikereport.FindAlgorithm(ikereport.EncryptionAlgorithms, t.ID, t.KeyBits)
		return algorithm.AEAD
	}
	encryption := transforms(transformEncryption, report.Encryption)
	aead := slices.DeleteFunc(slices.Clone(encryption), func(t transform) bool { return !isAEAD(t) })
	others := slices.DeleteFunc(slices.Clone(encryption), isAEAD)

	proposals := []proposal{}
	add := func(encryption, integrity []transform) {
		if len(encryption) > 0 {
			proposals = append(proposals, proposal{Transforms: slices.Concat(encryption,
				transforms(transformPRF, report.PRF), integrity,
				transformsOf(transformKeyExchange, groupsByID(groups)), extra)})
		}
	}
	add(aead, nil)
	add(others, transforms(transformIntegrity, report.Integrity))
	return proposals
}
