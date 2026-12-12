package output

// This file writes the text form of a client report, from listening mode
// (clavesight -listen). It uses the same layout helpers as the server
// reports in text.go.

import (
	"fmt"
	"io"
	"strings"

	"github.com/clavesight/clavesight/listener"
	"github.com/clavesight/clavesight/protocols/ikescan"
	"github.com/clavesight/clavesight/protocols/sshscan"
	"github.com/clavesight/clavesight/protocols/tlsscan"
)

// WriteClientText writes one client report as plain text.
func WriteClientText(w io.Writer, report *listener.Report) error {
	return writeClient(w, report, &document{})
}

// WriteClientMarkdown writes one client report as Markdown.
func WriteClientMarkdown(w io.Writer, report *listener.Report) error {
	return writeClient(w, report, &document{markdown: true})
}

// WriteClientHTML writes one client report as a web page.
func WriteClientHTML(w io.Writer, report *listener.Report) error {
	return writeClient(w, report, &document{html: true})
}

// writeClient writes one client report into doc, which says whether it is to
// be plain text, Markdown or a web page.
func writeClient(w io.Writer, report *listener.Report, doc *document) error {
	text := *doc

	title(&text, "CLAVESIGHT CLIENT REPORT")
	table(&text, 0, [][]string{
		{"Client:", fmt.Sprintf("%s port %s", report.Client.IPAddress, report.Client.Port)},
		{"Listening on:", report.ListeningOn},
		{"Protocol:", clientProtocolText(report)},
		{"Detection:", report.ProtocolDetection},
		{"Connected:", report.ConnectedAt.Format("2006-01-02 15:04:05 MST")},
		{"Policy:", policyText(report.Policy)},
	})

	// For STARTTLS clients, what was said before TLS started.
	if len(report.StartTLSTranscript) > 0 {
		heading(&text, "CONVERSATION BEFORE TLS ("+strings.ToUpper(report.StartTLS)+")")
		for _, said := range report.StartTLSTranscript {
			line(&text, 2, said)
		}
	}

	switch {
	case report.TLS != nil:
		writeTLSClient(&text, report.TLS)
	case report.SSH != nil:
		writeSSHClient(&text, report.SSH)
	case report.IKE != nil:
		writeIKEClient(&text, report.IKE)
	default:
		// The client could not be read at all.
		writeList(&text, "PROBLEMS", "", report.Problems)
	}

	return writeOut(w, &text)
}

// clientProtocolText names the client's protocol, for example "SSH" or
// "TLS (after SMTP STARTTLS)".
func clientProtocolText(report *listener.Report) string {
	switch {
	case report.StartTLS != "" && report.Protocol != "":
		return strings.ToUpper(report.Protocol) + " (after " + strings.ToUpper(report.StartTLS) + " STARTTLS)"
	case report.StartTLS != "":
		return strings.ToUpper(report.StartTLS) + " STARTTLS (TLS not reached)"
	}
	return noneIfEmpty(strings.ToUpper(report.Protocol))
}

// writeTLSClient writes every section of a TLS client report.
func writeTLSClient(text *document, report *tlsscan.ClientReport) {
	fmt.Fprintln(text)
	table(text, 0, [][]string{
		{"Server name requested:", noneIfEmpty(report.ServerNameRequested)},
		{"Application protocols:", noneIfEmpty(strings.Join(report.ALPNProtocols, ", "))},
	})

	// The findings that matter most go first.
	writeFindings(text, report.NonCompliant, report.NotCoveredByPolicy, report.Problems)

	heading(text, "PROTOCOL VERSIONS OFFERED")
	rows := [][]string{}
	for _, version := range report.ProtocolVersions {
		rows = append(rows, []string{version.Version, classText(version.Classification, version.Reason)})
	}
	table(text, 2, rows)

	heading(text, "KEY EXCHANGE GROUPS (in the client's order of preference)")
	rows = [][]string{}
	for _, group := range report.Groups {
		rows = append(rows, []string{group.Name, group.Type, group.ID, classText(group.Classification, group.Reason)})
	}
	table(text, 2, rows)

	heading(text, "KEY SHARES SENT (TLS 1.3 public keys sent up front)")
	rows = [][]string{}
	for _, share := range report.KeyShares {
		rows = append(rows, []string{share.Name, share.ID, fmt.Sprintf("%d bytes", share.KeyBytes)})
	}
	table(text, 2, rows)

	heading(text, "SIGNATURE SCHEMES (accepted for the server's handshake signature)")
	table(text, 2, schemeRows(report.SignatureSchemes))

	// Most clients do not send a separate list for certificates; only
	// show the section if this one did.
	if len(report.CertificateSignatureSchemes) > 0 {
		heading(text, "SIGNATURE SCHEMES FOR CERTIFICATES")
		table(text, 2, schemeRows(report.CertificateSignatureSchemes))
	}

	heading(text, "CIPHER SUITES (in the client's order of preference)")
	rows = [][]string{}
	for _, suite := range report.CipherSuites {
		rows = append(rows, []string{suite.Name, suite.ID, suite.KeyExchange, suite.Authentication, classText(suite.Classification, suite.Reason)})
	}
	table(text, 2, rows)

	heading(text, "OTHER SIGNALS")
	rows = [][]string{}
	for _, signal := range report.Signals {
		rows = append(rows, []string{signal})
	}
	table(text, 2, rows)

	heading(text, "EXTENSIONS SENT (in order)")
	line(text, 2, noneIfEmpty(strings.Join(report.Extensions, ", ")))

	writeList(text, "NOTES", "", readableNotes(report.Notes))
	writeList(text, "PROBLEMS", "", report.Problems)
}

// writeSSHClient writes every section of an SSH client report.
func writeSSHClient(text *document, report *sshscan.ClientReport) {
	fmt.Fprintln(text)
	table(text, 0, [][]string{{"Client banner:", noneIfEmpty(report.ClientBanner)}})

	writeFindings(text, report.NonCompliant, report.NotCoveredByPolicy, report.Problems)

	heading(text, "KEY EXCHANGE (in the client's order of preference)")
	rows := [][]string{}
	for _, kex := range report.KeyExchange {
		rows = append(rows, []string{kex.Name, kex.Type, kex.Description, classText(kex.Classification, kex.Reason)})
	}
	table(text, 2, rows)

	heading(text, "HOST KEY ALGORITHMS ACCEPTED (in the client's order of preference)")
	rows = [][]string{}
	for _, algorithm := range report.HostKeyAlgorithms {
		rows = append(rows, []string{algorithm.Name, algorithm.Description, classText(algorithm.Classification, algorithm.Reason)})
	}
	table(text, 2, rows)

	heading(text, "PROTOCOL FEATURES SIGNALLED")
	rows = [][]string{}
	for _, marker := range report.ExtensionMarkers {
		rows = append(rows, []string{marker.Name, marker.Description})
	}
	table(text, 2, rows)

	writeList(text, "NOTES", "", readableNotes(report.Notes))
	writeList(text, "PROBLEMS", "", report.Problems)
}

// writeIKEClient writes every section of an IKE (VPN) client report.
func writeIKEClient(text *document, report *ikescan.ClientReport) {
	fmt.Fprintln(text)
	rows := [][]string{{"IKE version:", noneIfEmpty(report.Version)}}
	if report.IKEv1Mode != "" {
		rows = append(rows, []string{"IKEv1 exchange:", report.IKEv1Mode + withClass(report.IKEv1Class, report.IKEv1Reason)})
	}
	if report.KeyExchangeSent != nil {
		rows = append(rows, []string{"Key sent for:", fmt.Sprintf("%s (%d bytes)", report.KeyExchangeSent.Name, report.KeyExchangeBytes)})
	}
	table(text, 0, rows)

	writeFindings(text, report.NonCompliant, report.NotCoveredByPolicy, report.Problems)

	// IKEv2: one section per proposal, one row per algorithm.
	for _, proposal := range report.Proposals {
		heading(text, fmt.Sprintf("PROPOSAL %d (in the client's order of preference)", proposal.Number))
		rows = [][]string{}
		for _, list := range []struct {
			label      string
			algorithms []ikescan.AlgorithmReport
		}{
			{"Encryption", proposal.Encryption},
			{"PRF", proposal.PRF},
			{"Integrity", proposal.Integrity},
			{"Key exchange", proposal.KeyExchange},
		} {
			for _, a := range list.algorithms {
				rows = append(rows, []string{list.label + ":", a.Name, classText(a.Classification, a.Reason)})
			}
		}
		for _, round := range proposal.AdditionalKeyExchanges {
			label := fmt.Sprintf("Additional key exchange %d:", round.Round)
			if round.Optional {
				label = fmt.Sprintf("Additional key exchange %d (optional):", round.Round)
			}
			for _, a := range round.Algorithms {
				rows = append(rows, []string{label, a.Name, classText(a.Classification, a.Reason)})
			}
		}
		table(text, 2, rows)
	}

	// IKEv1: one line per transform.
	if len(report.IKEv1Transforms) > 0 {
		heading(text, "IKEv1 TRANSFORMS (encryption, hash, authentication, group)")
		for _, transform := range report.IKEv1Transforms {
			line(text, 2, transform)
		}
	}

	if report.Version == "IKEv2" {
		algorithmSection(text, "SIGNATURE HASHES", report.SignatureHashes)
	}
	writeList(text, "FEATURES ANNOUNCED", "", report.Features)
	writeList(text, "VENDOR IDS", "", report.VendorIDs)
	writeList(text, "NOTES", "", readableNotes(report.Notes))
	writeList(text, "PROBLEMS", "", report.Problems)
}
