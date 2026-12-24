package ike

// Fuzz tests: they feed the code that reads IKE messages with random
// changes of realistic ones, to find input that makes it crash (a "panic"),
// hang or use too much memory. A VPN server, or in listening mode a client,
// can send anything at all.
//
// "go test" runs each fuzz test only on its starting messages (and on any
// input saved in testdata/fuzz after an earlier find). To search for new
// problems, run one test at a time, for example:
//
//	go test ./internal/scan/protocols/ike -run '^$' -fuzz '^FuzzServerReply$' -fuzztime 5m

import (
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
)

// FuzzServerReply checks the reading of a server's answer to an IKEv2
// IKE_SA_INIT request and to an IKEv1 probe, and what the scan then does
// with it.
func FuzzServerReply(f *testing.F) {
	server := serverPolicy{
		encryption:      []transform{{transformEncryption, 20, 256}, {transformEncryption, 12, 256}},
		prf:             []uint16{5, 6},
		integrity:       []uint16{12},
		groups:          []uint16{19, 31, 14},
		additional:      []uint16{36},
		signatureHashes: []uint16{2, 3, 4},
		speaksIKEv1:     true,
	}
	// An accepted IKEv2 offer, a refused one (NO_PROPOSAL_CHOSEN) and a
	// refused IKEv1 probe.
	group, key := realKeyExchange([]uint16{19})
	accepted := buildIKEv2Request(ikeRequest{InitiatorSPI: newSPI(), Proposals: allProposals([]uint16{19}, nil),
		KeyExchangeGroup: group, KeyExchangeData: key})
	refused := buildIKEv2Request(ikeRequest{InitiatorSPI: newSPI(), Proposals: allProposals([]uint16{2}, nil),
		KeyExchangeGroup: group, KeyExchangeData: key})
	f.Add(server.answer(accepted))
	f.Add(server.answer(refused))
	f.Add(server.answer(buildIKEv1Probe(newSPI(), ikev1Offers[0])))

	f.Fuzz(func(t *testing.T, reply []byte) {
		if response, err := parseIKEv2Message(reply); err == nil {
			// What realOffer and acceptsAsGiven look at.
			if response.Chosen != nil {
				for _, chosen := range response.Chosen.Transforms {
					nameOf(ikereport.EncryptionAlgorithms, chosen)
					nameOf(ikereport.KeyExchangeGroups, chosen)
				}
			}
			response.findNotify(notifySignatureHashAlgorithms)
		}
		describeIKEv1Reply(reply)
	})
}

// FuzzClientRequest checks listening mode's reading of a client's first
// IKEv2 or IKEv1 message.
func FuzzClientRequest(f *testing.F) {
	group, key := realKeyExchange([]uint16{31})
	f.Add(buildIKEv2Request(ikeRequest{InitiatorSPI: newSPI(), Proposals: allProposals([]uint16{31, 19, 14}, mlkemRound),
		KeyExchangeGroup: group, KeyExchangeData: key}))
	f.Add(buildIKEv1Probe(newSPI(), ikev1Offers[0]))
	f.Fuzz(func(t *testing.T, datagram []byte) {
		InitiatorSPI(datagram)
		ScanClient(datagram)
	})
}
