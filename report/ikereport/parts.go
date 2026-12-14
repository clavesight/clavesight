package ikereport

import "strconv"

// The parts of an IKE report the policy judges (see package judgement).
// The item is the algorithm's name, unless said otherwise.
const (
	// IKEv1 itself, in a server's report and a client's; the item is
	// "IKEv1".
	PartIKEv1 = "ikev1"

	// A server's report.
	PartKeyExchange            = "key_exchange"
	PartPostQuantumKeyExchange = "post_quantum_key_exchange"
	PartEncryption             = "encryption"
	PartPRF                    = "prf"
	PartIntegrity              = "integrity"
	PartSignatureHash          = "signature_hash" // a client's too

	// A client's proposals. A key exchange is judged by whether its
	// proposal adds a post-quantum one, so the item names the proposal:
	// ProposalItem.
	PartProposalEncryption            = "proposal_encryption"
	PartProposalPRF                   = "proposal_prf"
	PartProposalIntegrity             = "proposal_integrity"
	PartProposalKeyExchange           = "proposal_key_exchange"
	PartProposalAdditionalKeyExchange = "proposal_additional_key_exchange"

	// The key exchange a client sent its share for.
	PartKeyExchangeSent = "key_exchange_sent"
)

// IKEv1Item is the item of PartIKEv1.
const IKEv1Item = "IKEv1"

// ProposalItem is an algorithm in a client's proposal, as judged
// ("proposal 2: MODP-2048").
func ProposalItem(proposal int, name string) string {
	return "proposal " + strconv.Itoa(proposal) + ": " + name
}
