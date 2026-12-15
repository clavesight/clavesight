package output

// This file writes the text form of a client report, from listening mode
// (clavesight -listen). It uses the same layout helpers as the server
// reports in text.go.

import (
	"fmt"
	"io"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/ikereport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
)

// WriteClientText writes one client report as plain text.
func WriteClientText(w io.Writer, report *netreport.Client) error {
	return writeClient(w, report, &document{})
}

// WriteClientMarkdown writes one client report as Markdown.
func WriteClientMarkdown(w io.Writer, report *netreport.Client) error {
	return writeClient(w, report, &document{markdown: true})
}

// WriteClientHTML writes one client report as a web page.
func WriteClientHTML(w io.Writer, report *netreport.Client) error {
	return writeClient(w, report, &document{html: true})
}

// writeClient writes one client report into doc, which says whether it is to
// be plain text, Markdown or a web page.
func writeClient(w io.Writer, report *netreport.Client, doc *document) error {
	text := *doc
	writeClientReport(&text, report)
	return writeOut(w, &text)
}

// writeClientReport writes one client's report into a document: on its
// own (writeClient), or as one of several (combined.go).
func writeClientReport(text *document, report *netreport.Client) {
	title(text, "CLAVESIGHT CLIENT REPORT")
	table(text, 0, [][]string{
		{"Client:", fmt.Sprintf("%s port %s", report.Client.IPAddress, report.Client.Port)},
		{"Listening on:", report.ListeningOn},
		{"Protocol:", clientProtocolText(report)},
		{"Detection:", report.ProtocolDetection},
		{"Connected:", report.ConnectedAt.Format("2006-01-02 15:04:05 MST")},
		{"Policy:", policyText(clientVerdicts(report).Policy)},
	})

	v := clientVerdicts(report)
	switch {
	case report.TLS != nil:
		writeTLSClient(text, report.TLS, v.TLS, report)
	case report.SSH != nil:
		writeSSHClient(text, report.SSH, v.SSH)
	case report.IKE != nil:
		writeIKEClient(text, report.IKE, v.IKE)
	default:
		// The client could not be read at all.
		writeTranscript(text, report)
		writeList(text, "PROBLEMS", "", report.Problems)
	}
}

// clientProtocolText names the client's protocol, for example "SSH" or
// "TLS (after SMTP STARTTLS)".
func clientProtocolText(report *netreport.Client) string {
	switch {
	case report.StartTLS != "" && report.Protocol != "":
		return strings.ToUpper(report.Protocol) + " (after " + strings.ToUpper(report.StartTLS) + " STARTTLS)"
	case report.StartTLS != "":
		return strings.ToUpper(report.StartTLS) + " STARTTLS (TLS not reached)"
	}
	return noneIfEmpty(strings.ToUpper(report.Protocol))
}

// writeTranscript writes, for a STARTTLS client, what was said before TLS
// started. It is particular to the protocol, so it comes after the detail
// sections, just before NOTES.
func writeTranscript(text *document, report *netreport.Client) {
	if len(report.StartTLSTranscript) == 0 {
		return
	}
	section(text, "CONVERSATION BEFORE TLS ("+strings.ToUpper(report.StartTLS)+")")
	for _, said := range report.StartTLSTranscript {
		line(text, 2, said)
	}
}

// clientOrderNote says, under a list, that it is in the client's order.
// Clients always list best first as they see it, so the order is the
// client's preference.
func clientOrderNote(text *document) {
	note(text, "In the client's order of preference.")
}

// clientSignatureNote says in one sentence what the signature schemes a
// client accepts mean, as signatureNote does for a server.
func clientSignatureNote(schemes []tlsreport.SchemeReport) string {
	post, classical := signatureKinds(schemes)
	switch {
	case post && classical:
		return "Post-quantum certificates accepted; classical ones too."
	case post:
		return "Only post-quantum certificates accepted."
	}
	return "Only classical certificates accepted. This does not matter for harvest now, decrypt later, which only the key exchange prevents."
}

// writeTLSClient writes every section of a TLS client report, in the same
// order and under the same names as a TLS server report (writeTLS).
func writeTLSClient(text *document, report *tlsreport.ClientReport, v *judgement.Report, whole *netreport.Client) {
	fmt.Fprintln(text)
	table(text, 0, [][]string{
		{"Server name requested:", noneIfEmpty(report.ServerNameRequested)},
		{"Application protocols:", noneIfEmpty(strings.Join(report.ALPNProtocols, ", "))},
	})
	summaryLines(text, summariseTLSClient(report))
	writeVerdictFindings(text, v, report.Problems)

	section(text, "PROTOCOL VERSIONS")
	rows := [][]string{}
	for _, version := range report.ProtocolVersions {
		rows = append(rows, []string{version.Version, verdictText(v.Of(tlsreport.PartVersion, version.Version))})
	}
	namedTable(text, 2, []string{"VERSION", verdictColumn}, rows)

	section(text, "KEY EXCHANGE")
	subheading(text, "Groups")
	clientOrderNote(text)
	rows = [][]string{}
	for _, group := range report.Groups {
		rows = append(rows, []string{group.Name, group.Type, group.ID, verdictText(v.Of(tlsreport.PartGroup, group.Name))})
	}
	namedTable(text, 4, []string{"NAME", "TYPE", "ID", verdictColumn}, rows)
	subheading(text, "Key shares sent")
	note(text, "TLS 1.3 public keys sent up front, for the groups the client expects the server to choose.")
	rows = [][]string{}
	for _, share := range report.KeyShares {
		rows = append(rows, []string{share.Name, share.ID, fmt.Sprintf("%d bytes", share.KeyBytes)})
	}
	namedTable(text, 4, []string{"NAME", "ID", "KEY SIZE"}, rows)

	section(text, "CIPHER SUITES")
	clientOrderNote(text)
	rows = [][]string{}
	for _, suite := range report.CipherSuites {
		rows = append(rows, []string{suite.Name, suite.KeyExchange, suite.Authentication, suite.ID, verdictText(v.Of(tlsreport.PartCipherSuite, suite.Name))})
	}
	namedTable(text, 2, []string{"NAME", "KEY EXCHANGE", "AUTHENTICATION", "ID", verdictColumn}, rows)

	section(text, "SIGNATURE SCHEMES")
	note(text, clientSignatureNote(report.SignatureSchemes))
	subheading(text, "For the server's handshake signature")
	namedTable(text, 4, schemeColumns, schemeRows(report.SignatureSchemes, v, tlsreport.PartSignatureScheme))
	// Most clients do not send a separate list for certificates; only
	// show it if this one did.
	if len(report.CertificateSignatureSchemes) > 0 {
		subheading(text, "For certificates")
		namedTable(text, 4, schemeColumns, schemeRows(report.CertificateSignatureSchemes, v, tlsreport.PartCertificateSignatureScheme))
	}

	// One thing per line, so a list rather than a table of one column.
	writeList(text, "OTHER SIGNALS", "", report.Signals)

	section(text, "EXTENSIONS SENT")
	if len(report.Extensions) == 0 {
		note(text, "(none found)")
	} else {
		line(text, 2, strings.Join(report.Extensions, ", "))
	}

	writeTranscript(text, whole)
	writeList(text, "NOTES", "", readableNotes(notesWith(report.Notes, v)))
	writeList(text, "PROBLEMS", "", report.Problems)
}

// writeSSHClient writes every section of an SSH client report, in the same
// order and under the same names as an SSH server report (writeSSH).
func writeSSHClient(text *document, report *sshreport.ClientReport, v *judgement.Report) {
	fmt.Fprintln(text)
	table(text, 0, [][]string{{"Client banner:", noneIfEmpty(report.ClientBanner)}})
	summaryLines(text, summariseSSHClient(report))
	writeVerdictFindings(text, v, report.Problems)

	section(text, "KEY EXCHANGE")
	clientOrderNote(text)
	rows := [][]string{}
	for _, kex := range report.KeyExchange {
		rows = append(rows, []string{kex.Name, kex.Type, kex.Description, verdictText(v.Of(sshreport.PartKeyExchange, kex.Name))})
	}
	namedTable(text, 2, sshKexColumns, rows)

	writeSSHSymmetric(text, report.Encryption, report.MAC, report.Compression, v)

	section(text, "HOST KEY ALGORITHMS")
	note(text, "The kinds of host key the client accepts, in its order of preference.")
	rows = [][]string{}
	for _, algorithm := range report.HostKeyAlgorithms {
		rows = append(rows, []string{algorithm.Name, algorithm.Description, verdictText(v.Of(sshreport.PartHostKeyAlgorithm, algorithm.Name))})
	}
	namedTable(text, 2, sshHostKeyColumns, rows)

	section(text, "PROTOCOL FEATURES SIGNALLED")
	rows = [][]string{}
	for _, marker := range report.ExtensionMarkers {
		rows = append(rows, []string{marker.Name, marker.Description})
	}
	namedTable(text, 2, sshFeatureColumns, rows)

	writeList(text, "NOTES", "", readableNotes(notesWith(report.Notes, v)))
	writeList(text, "PROBLEMS", "", report.Problems)
}

// writeIKEClient writes every section of an IKE (VPN) client report, as
// close to an IKE server report (writeIKE) as a list of proposals allows.
func writeIKEClient(text *document, report *ikereport.ClientReport, v *judgement.Report) {
	fmt.Fprintln(text)
	rows := [][]string{{"IKE version:", noneIfEmpty(report.Version)}}
	if report.IKEv1Mode != "" {
		rows = append(rows, []string{"IKEv1 exchange:", report.IKEv1Mode + withVerdict(v.Of(ikereport.PartIKEv1, ikereport.IKEv1Item))})
	}
	if report.KeyExchangeSent != nil {
		rows = append(rows, []string{"Key sent for:", fmt.Sprintf("%s (%d bytes)", report.KeyExchangeSent.Name, report.KeyExchangeBytes)})
	}
	table(text, 0, rows)
	summaryLines(text, summariseIKEClient(report))
	writeVerdictFindings(text, v, report.Problems)

	// IKEv2: one table per proposal, one row per algorithm. The rows are
	// in the order of the server report's sections: the post-quantum
	// (additional) key exchange first, then the key exchange, encryption,
	// PRF and integrity.
	if len(report.Proposals) > 0 {
		section(text, "PROPOSALS")
		clientOrderNote(text)
	}
	for _, proposal := range report.Proposals {
		subheading(text, fmt.Sprintf("Proposal %d", proposal.Number))
		rows = [][]string{}
		for _, round := range proposal.AdditionalKeyExchanges {
			label := fmt.Sprintf("Additional key exchange %d", round.Round)
			if round.Optional {
				label = fmt.Sprintf("Additional key exchange %d (optional)", round.Round)
			}
			for _, a := range round.Algorithms {
				rows = append(rows, []string{label, a.Name, verdictText(v.Of(ikereport.PartProposalAdditionalKeyExchange, ikereport.ProposalItem(proposal.Number, a.Name)))})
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
				rows = append(rows, []string{list.label, a.Name, verdictText(v.Of(list.part, ikereport.ProposalItem(proposal.Number, a.Name)))})
			}
		}
		namedTable(text, 4, []string{"PART", "ALGORITHM", verdictColumn}, rows)
	}

	// IKEv1: one line per transform.
	if len(report.IKEv1Transforms) > 0 {
		section(text, "IKEv1 TRANSFORMS")
		note(text, "In the client's order of preference: encryption, hash, authentication, group.")
		for _, transform := range report.IKEv1Transforms {
			line(text, 2, transform)
		}
	}

	if report.Version == "IKEv2" {
		section(text, "AUTHENTICATION")
		subheading(text, "Signature hash algorithms")
		namedTable(text, 4, algorithmColumns, algorithmRows(report.SignatureHashes, v, ikereport.PartSignatureHash))
	}

	section(text, "FEATURES ANNOUNCED")
	if len(report.Features) == 0 {
		note(text, "(none found)")
	}
	for _, feature := range report.Features {
		bullet(text, feature)
	}
	writeList(text, "VENDOR IDS", "", report.VendorIDs)
	writeList(text, "NOTES", "", readableNotes(notesWith(report.Notes, v)))
	writeList(text, "PROBLEMS", "", report.Problems)
}
