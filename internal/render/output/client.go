package output

// This file writes the text form of a client report, from listening mode
// (clavesight listen). It uses the same layout helpers as the server
// reports in text.go.

import (
	"fmt"
	"io"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject"
)

// WriteClientText writes one client report as plain text.
func WriteClientText(subjects subject.Set, w io.Writer, report *netreport.Client) error {
	return writeClient(w, report, &document{subjects: subjects})
}

// WriteClientMarkdown writes one client report as Markdown.
func WriteClientMarkdown(subjects subject.Set, w io.Writer, report *netreport.Client) error {
	return writeClient(w, report, &document{subjects: subjects, markdown: true})
}

// WriteClientHTML writes one client report as a web page.
func WriteClientHTML(subjects subject.Set, w io.Writer, report *netreport.Client) error {
	return writeClient(w, report, &document{subjects: subjects, html: true})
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
	writeHeader(text, [][]string{
		{"Client:", fmt.Sprintf("%s port %s", report.Client.IPAddress, report.Client.Port.String())},
		{"Listening on:", report.ListeningOn},
		{"Protocol:", clientProtocolText(report)},
		{"Detection:", report.ProtocolDetection},
		{"Connected:", report.ConnectedAt.Format("2006-01-02 15:04:05 MST")},
		{"Policy:", policyText(clientVerdicts(report).Policy)},
		{notTrustedLabel, notTrustedText(report.Trust)},
	}, []headline{{"Client:", ""}, {"Protocol:", ""}, {"Connected:", "connected "}, {"Policy:", "policy: "}, notTrustedHeadline}, "Client details")

	// The protocols that are subjects draw themselves.
	v := clientVerdicts(report)
	drawn := false
	for _, s := range text.subjects.Clients {
		if s.Present(report) {
			s.Draw(report, v.Of(s.Name()), drawing{text})
			drawn = true
			break
		}
	}
	if !drawn {
		// The client could not be read at all.
		writeTranscript(text, report)
		writeList(text, "PROBLEMS", "", report.Problems)
	}
}

// clientProtocol names the client's protocol, and says more about it if there
// is more to say: "SSH", or "TLS" with "after SMTP STARTTLS".
func clientProtocol(report *netreport.Client) (name, detail string) {
	switch {
	case report.StartTLS != "" && report.Protocol != "":
		return strings.ToUpper(report.Protocol), "after " + strings.ToUpper(report.StartTLS) + " STARTTLS"
	case report.StartTLS != "":
		return strings.ToUpper(report.StartTLS) + " STARTTLS", "TLS not reached"
	}
	return noneIfEmpty(strings.ToUpper(report.Protocol)), ""
}

// clientProtocolText is clientProtocol as one text: "TLS (after SMTP
// STARTTLS)".
func clientProtocolText(report *netreport.Client) string {
	name, detail := clientProtocol(report)
	return withReason(name, detail)
}

// withReason adds a reason in brackets, if there is one.
func withReason(text, reason string) string {
	if reason == "" {
		return text
	}
	return text + " (" + reason + ")"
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
