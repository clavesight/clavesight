package ike

// This file makes IKE a subject for clients (see subject.Client): an IKE
// (IPsec VPN) client that connects in listening mode. Reading what the
// client sends is in client.go.

import (
	"fmt"
	"slices"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/layout"
)

// ClientSubject is an IKE client as a subject. It holds nothing.
type ClientSubject struct{}

var (
	_ subject.Client           = ClientSubject{}
	_ subject.Ranked           = ClientSubject{}
	_ subject.DatagramListener = ClientSubject{}
)

func (ClientSubject) Name() string { return Name }

// ClientsName, UDPPorts and PortReason say when listening mode expects IKE
// clients (subject.DatagramListener): it uses UDP, on ports 500 and 4500.
func (ClientSubject) ClientsName() string { return "IKE (VPN)" }
func (ClientSubject) UDPPorts() []string  { return []string{"500", "4500"} }
func (ClientSubject) PortReason() string {
	return "guessed from the port number (IKE uses UDP); use `--protocol NAME` to override"
}

// Conversation is the number the client chose for the attempt, which it
// repeats when it sends its message again.
func (ClientSubject) Conversation(datagram []byte) string { return InitiatorSPI(datagram) }

// ReadDatagram reads the client's first message (client.go).
func (ClientSubject) ReadDatagram(report *netreport.Client, datagram []byte) (reply []byte) {
	report.IKE, reply = ScanClient(datagram)
	return reply
}

func (ClientSubject) Present(report *netreport.Client) bool { return report.IKE != nil }

// BestFirst is the order the findings are listed in.
func (ClientSubject) BestFirst() []string { return ikereport.BestFirst() }

// Judge classifies everything the client offered. An IKEv1 client is
// classified as a whole, as IKEv1 servers are; its offers are only listed.
func (ClientSubject) Judge(report *netreport.Client, c subject.Classifier, f subject.Findings) {
	ike := report.IKE
	order := orderOfClient(report.Trust, ike.Proposals)
	classify := func(use, category, part, item string, a *ikereport.AlgorithmReport) {
		verdict := classifyAlgorithm(c, order, use, a)
		f.Judge(part, item, verdict)
		f.Note(category, a.Name, verdict)
	}

	if ike.Version == "IKEv1" {
		verdict := c.Classify(Name, "IKEv1", ikereport.IKEv1Primitives)
		f.Judge(ikereport.PartIKEv1, ikereport.IKEv1Item, verdict)
		f.Note("IKE version", "IKEv1 ("+ike.IKEv1Mode+")", verdict)
	}

	for i := range ike.Proposals {
		proposal := &ike.Proposals[i]
		for _, list := range []struct {
			use        string
			category   string
			part       string
			algorithms []ikereport.AlgorithmReport
		}{
			{cipherUse(c, proposal.Integrity), "Encryption", ikereport.PartProposalEncryption, proposal.Encryption},
			{"", "PRF", ikereport.PartProposalPRF, proposal.PRF},
			{"", "Integrity", ikereport.PartProposalIntegrity, proposal.Integrity},
			{keyExchangeUse(requiresPostQuantum(report.Trust, proposal)), "Key exchange", ikereport.PartProposalKeyExchange, proposal.KeyExchange},
		} {
			for j := range list.algorithms {
				a := &list.algorithms[j]
				classify(list.use, list.category, list.part, ikereport.ProposalItem(proposal.Number, a.Name), a)
			}
		}
		for j := range proposal.AdditionalKeyExchanges {
			round := &proposal.AdditionalKeyExchanges[j]
			for k := range round.Algorithms {
				a := &round.Algorithms[k]
				classify(subject.UseKeyExchange, "Additional key exchange", ikereport.PartProposalAdditionalKeyExchange, ikereport.ProposalItem(proposal.Number, a.Name), a)
			}
		}
	}
	if a := ike.KeyExchangeSent; a != nil {
		classify(subject.UseKeyExchange, "Key exchange", ikereport.PartKeyExchangeSent, a.Name, a)
	}
	for i := range ike.SignatureHashes {
		a := &ike.SignatureHashes[i]
		classify(subject.UseEndEntity, "Signature hash", ikereport.PartSignatureHash, a.Name, a)
	}
}

// requiresPostQuantum says whether a proposal cannot be used without
// ML-KEM: every first exchange it offers is ML-KEM, or it has an additional
// exchange that is not optional and can only be ML-KEM. One that is not
// trusted counts as classical, as the server may choose it.
func requiresPostQuantum(trust judgement.Trust, proposal *ikereport.ClientProposal) bool {
	only := func(list []ikereport.AlgorithmReport) bool {
		keys := count(trust, list)
		return keys.Any() && !keys.Classical
	}
	return only(proposal.KeyExchange) ||
		slices.ContainsFunc(proposal.AdditionalKeyExchanges, func(round ikereport.AdditionalKeyExchange) bool { return !round.Optional && only(round.Algorithms) })
}

// offered counts every key exchange in a client's proposals, first or
// additional.
func offered(trust judgement.Trust, proposals []ikereport.ClientProposal) *subject.Tally {
	lists := [][]ikereport.AlgorithmReport{}
	for _, proposal := range proposals {
		lists = append(lists, proposal.KeyExchange)
		for _, round := range proposal.AdditionalKeyExchanges {
			lists = append(lists, round.Algorithms)
		}
	}
	return count(trust, lists...)
}

// orderOfClient says whether a server that can do post-quantum key exchange is asked
// for it first. The client's first proposal is the one it wants most (RFC 7296,
// section 3.3). An additional exchange in it is asked for even if it is
// optional.
func orderOfClient(trust judgement.Trust, proposals []ikereport.ClientProposal) subject.Fallback {
	if len(proposals) == 0 {
		return subject.NotFallback
	}
	first := proposals[0]
	for _, round := range first.AdditionalKeyExchanges {
		if count(trust, round.Algorithms).Any() {
			return subject.IsFallback
		}
	}
	return count(trust, first.KeyExchange).InOrder()
}

// Summary works out the summary lines for an IKE client. A client's
// proposals say whether its additional (post-quantum) key exchange is
// optional: "PQ only" is when every proposal requires one. What the client
// authenticates with is not looked at.
func (ClientSubject) Summary(report *netreport.Client) subject.Summary {
	return report.Trust.Summarise(clientKeyExchangeLine(report.Trust, report.IKE), "Certificate", judgement.Line{State: judgement.ProofNotChecked})
}

// nothingRead says whether an IKEv2 client's proposals are not known: its
// message was damaged, or was not IKE at all. The summary and the readiness
// answer both ask here, so they cannot disagree.
func nothingRead(ike *ikereport.ClientReport) bool {
	return ike.Version == "" || len(ike.Proposals) == 0
}

// clientKeyExchangeLine words the first summary line.
func clientKeyExchangeLine(trust judgement.Trust, ike *ikereport.ClientReport) judgement.Line {
	if ike.Version == "IKEv1" {
		return judgement.Line{State: judgement.NoPQ, Reason: "IKEv1 has no post-quantum key exchange"}
	}
	if nothingRead(ike) {
		return judgement.Line{State: judgement.Unknown, Reason: "no proposals were read"}
	}
	keys := offered(trust, ike.Proposals)
	if !keys.Any() {
		return judgement.Line{State: judgement.NoPQ, Reason: keys.Without("no post-quantum key exchange offered")}
	}
	if !slices.ContainsFunc(ike.Proposals, func(p ikereport.ClientProposal) bool { return !requiresPostQuantum(trust, &p) }) {
		return judgement.Line{State: judgement.PQOnly, Reason: keys.List() + " required"}
	}
	// Something can be agreed without it, even if every exchange in the lists
	// is post-quantum (an additional one that is optional).
	keys.AddOlder()
	return subject.KeyExchangeLine(keys, orderOfClient(trust, ike.Proposals))
}

// Readiness looks for ML-KEM in any of the client's proposals.
func (ClientSubject) Readiness(report *netreport.Client) subject.Answer {
	keys := offered(report.Trust, report.IKE.Proposals)
	switch {
	case keys.Any():
		return subject.Answer{Answer: hostreport.ReadyYes, Why: "offers " + keys.Names[0]}
	case report.IKE.Version == "IKEv1":
		return subject.Answer{Answer: hostreport.ReadyNo, Why: "IKEv1, which has no post-quantum key exchange"}
	case nothingRead(report.IKE):
		return subject.Answer{Answer: hostreport.ReadyUnknown, Why: "its proposals could not be read"}
	}
	return subject.Answer{Answer: hostreport.ReadyNo, Why: keys.Without("offers no ML-KEM key exchange")}
}

// Draw writes every section of an IKE (VPN) client report, as close to an
// IKE server report as a list of proposals allows.
func (s ClientSubject) Draw(report *netreport.Client, v *judgement.Report, d subject.Drawing) {
	ike := report.IKE
	d.Gap()
	rows := [][]string{{"IKE version:", d.NoneIfEmpty(ike.Version)}}
	if ike.IKEv1Mode != "" {
		rows = append(rows, []string{"IKEv1 exchange:", ike.IKEv1Mode + d.VerdictSuffix(v.Of(ikereport.PartIKEv1, ikereport.IKEv1Item))})
	}
	if ike.KeyExchangeSent != nil {
		rows = append(rows, []string{"Key sent for:", fmt.Sprintf("%s (%d bytes)", ike.KeyExchangeSent.Name, ike.KeyExchangeBytes)})
	}
	d.Table(0, rows)
	d.Summary(s.Summary(report))
	d.Findings(v, ike.Problems)

	// IKEv2: one table per proposal, one row per algorithm. The rows are
	// in the order of the server report's sections: the post-quantum
	// (additional) key exchange first, then the key exchange, encryption,
	// PRF and integrity.
	if len(ike.Proposals) > 0 {
		d.Section("PROPOSALS", "")
		d.Note("These are in the client's order of preference.")
	}
	for _, proposal := range ike.Proposals {
		d.Subheading(fmt.Sprintf("Proposal %d", proposal.Number))
		rows = [][]string{}
		for _, round := range proposal.AdditionalKeyExchanges {
			label := fmt.Sprintf("Additional key exchange %d", round.Round)
			if round.Optional {
				label = fmt.Sprintf("Additional key exchange %d (optional)", round.Round)
			}
			for _, a := range round.Algorithms {
				rows = append(rows, []string{label, a.Name, d.VerdictCell(v.Of(ikereport.PartProposalAdditionalKeyExchange, ikereport.ProposalItem(proposal.Number, a.Name)))})
			}
		}
		for _, list := range []struct {
			label      string
			part       string
			algorithms []ikereport.AlgorithmReport
		}{
			{"Key exchange", ikereport.PartProposalKeyExchange, proposal.KeyExchange},
			{"Encryption", ikereport.PartProposalEncryption, proposal.Encryption},
			{"PRF", ikereport.PartProposalPRF, proposal.PRF},
			{"Integrity", ikereport.PartProposalIntegrity, proposal.Integrity},
		} {
			for _, a := range list.algorithms {
				rows = append(rows, []string{list.label, a.Name, d.VerdictCell(v.Of(list.part, ikereport.ProposalItem(proposal.Number, a.Name)))})
			}
		}
		d.NamedTable(4, []string{"PART", "ALGORITHM", d.VerdictColumn()}, rows)
	}

	// IKEv1: one line per transform.
	if len(ike.IKEv1Transforms) > 0 {
		d.Section("IKEv1 TRANSFORMS", "")
		d.Note("These are in the client's order of preference. Each gives the encryption, hash, authentication and group.")
		for _, transform := range ike.IKEv1Transforms {
			d.Line(2, transform)
		}
	}

	if ike.Version == "IKEv2" {
		d.Section("AUTHENTICATION", "")
		d.Subheading("Signature hash algorithms")
		d.NamedTable(4, layout.AlgorithmColumns(d), layout.IKEAlgorithmRows(d, ike.SignatureHashes, v, ikereport.PartSignatureHash))
	}

	d.Section("FEATURES ANNOUNCED", "")
	if len(ike.Features) == 0 {
		d.Note("(none found)")
	}
	for _, feature := range ike.Features {
		d.Bullet(feature)
	}
	d.List("VENDOR IDS", ike.VendorIDs)
	d.Notes(ike.Notes, v)
	d.Problems(ike.Problems)
}

// AddToCBOM adds a protocol component for the IKE version the client
// offered. For IKEv2 it lists every algorithm from all the proposals, by
// transform type, as for a server; for IKEv1 the component only carries
// the offers, as text.
func (ClientSubject) AddToCBOM(report *netreport.Client, b subject.CBOM) {
	ike := report.IKE
	if ike.Version == "" { // not an IKE message: there is no protocol to describe
		b.DescribeClient("IKE (IPsec VPN) client, version not known", nil)
		b.AddNotes(ike.Notes, ike.Problems)
		return
	}
	b.DescribeClient("IKE (IPsec VPN) client, "+ike.Version, nil)

	properties := []subject.Property{{Name: "clavesight:role", Value: "client"}}
	for _, feature := range ike.Features {
		properties = append(properties, subject.Property{Name: "clavesight:ike-feature", Value: feature})
	}
	for _, vendor := range ike.VendorIDs {
		properties = append(properties, subject.Property{Name: "clavesight:vendor-id", Value: vendor})
	}

	if ike.Version == "IKEv1" {
		for _, transform := range ike.IKEv1Transforms {
			properties = append(properties, subject.Property{Name: "clavesight:ikev1-transform", Value: transform})
		}
		b.AddProtocol(subject.ProtocolComponent{
			Ref:         "protocol:IKEv1",
			Name:        "IKEv1 (offered by the client)",
			Description: ike.IKEv1Mode,
			Kind:        "ike",
			Version:     "1",
			Properties:  properties,
		})
		b.AddNotes(ike.Notes, ike.Problems)
		return
	}

	// Gather the algorithms of every proposal, each only once, then
	// describe them as for a server.
	transforms := &subject.IKETransforms{}
	for _, proposal := range ike.Proposals {
		transforms.Encryption = onlyOnce(transforms.Encryption, proposal.Encryption)
		transforms.PRF = onlyOnce(transforms.PRF, proposal.PRF)
		transforms.Integrity = onlyOnce(transforms.Integrity, proposal.Integrity)
		transforms.KeyExchange = onlyOnce(transforms.KeyExchange, proposal.KeyExchange)
		for _, round := range proposal.AdditionalKeyExchanges {
			transforms.Additional = onlyOnce(transforms.Additional, round.Algorithms)
		}
	}
	if ike.KeyExchangeSent != nil {
		properties = append(properties, subject.Property{Name: "clavesight:key-exchange-sent", Value: ike.KeyExchangeSent.Name})
	}
	b.AddProtocol(subject.ProtocolComponent{
		Ref:        "protocol:IKEv2",
		Name:       "IKEv2 (offered by the client)",
		Kind:       "ike",
		Version:    "2",
		Properties: properties,
		IKEv2:      transforms,
		Assets:     Assets("signature-hash", subject.Hash, ike.SignatureHashes),
	})
	b.AddNotes(ike.Notes, ike.Problems)
}

// onlyOnce adds to list each algorithm of items that is not in it yet (the
// same name and number), so that algorithms offered in several proposals
// are listed once.
func onlyOnce(list []ikereport.AlgorithmReport, items []ikereport.AlgorithmReport) []ikereport.AlgorithmReport {
	for _, item := range items {
		found := false
		for _, existing := range list {
			found = found || (existing.Name == item.Name && existing.ID == item.ID)
		}
		if !found {
			list = append(list, item)
		}
	}
	return list
}

// Problems is what went wrong reading the client's offer.
func (ClientSubject) Problems(report *netreport.Client) []string {
	if report.IKE == nil {
		return nil
	}
	return report.IKE.Problems
}
