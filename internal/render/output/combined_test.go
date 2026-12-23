package output

// Tests of the documents made of several reports: which title and column
// names they have, how many targets they count, and what each row is called.

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/tlsreport"
	"github.com/clavesight/clavesight/internal/subject/list"
)

func combinedMarkdown(t *testing.T, parts ...Part) string {
	t.Helper()
	return written(t, func(out *strings.Builder) error { return WriteCombinedMarkdown(list.All(), out, parts) })
}

func combinedHTML(t *testing.T, parts ...Part) string {
	t.Helper()
	page := written(t, func(out *strings.Builder) error { return WriteCombinedHTML(list.All(), out, parts) })
	checkHTMLIsSafe(t, page)
	return page
}

func tlsClientExample() *netreport.Client {
	client := baseClientReport()
	client.Protocol = "tls"
	client.TLS = &tlsreport.ClientReport{ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}}}
	return client
}

// wantInOrder checks that a text has each piece, after the one before it.
func wantInOrder(t *testing.T, text string, pieces ...string) {
	t.Helper()
	rest := text
	for _, piece := range pieces {
		_, after, found := strings.Cut(rest, piece)
		if !found {
			t.Errorf("no %q (in this order) in:\n%s", piece, rest[:min(len(rest), 3000)])
			return
		}
		rest = after
	}
}

func wantNone(t *testing.T, text string, pieces ...string) {
	t.Helper()
	for _, piece := range pieces {
		if strings.Contains(text, piece) {
			t.Errorf("%q should not be in:\n%s", piece, text)
		}
	}
}

func TestCombinedServers(t *testing.T) {
	failed := Part{Name: "down.example port 443", Failure: "refused"}
	text := combinedMarkdown(t, failed, Part{Server: tlsExample()}, failed)
	wantInOrder(t, text, "# Clavesight report\n", "- **Targets:** 1 scanned, 2 failed\n", "- **Policy:** Test policy, version 1 (built-in)\n",
		"## Overview\n", "| TARGET | SERVICE | KEY EXCHANGE | CERTIFICATE OR HOST KEY | OVERALL |\n|---|---|---|---|---|\n",
		"| down.example port 443 | scan failed: refused | ", "| example.test port 443 | TLS | ", "| down.example",
		"\n# example.test port 443\n", "- **Target:** example.test port 443")
	if n := strings.Count(text, "**Policy:**"); n != 2 { // over the overview, and in the report itself
		t.Errorf("the policy is named %d times, want 2:\n%s", n, text)
	}
	wantInOrder(t, combinedMarkdown(t, Part{Server: tlsExample()}), "- **Targets:** 1 scanned\n")
	wantNone(t, combinedMarkdown(t, failed), "**Policy:**")
}

func TestCombinedClients(t *testing.T) {
	text := combinedMarkdown(t, Part{Client: tlsClientExample()}, Part{Client: tlsClientExample()})
	wantInOrder(t, text, "# Clavesight client report\n", "- **Clients:** 2\n", "- **Policy:** Test policy (built-in)\n",
		"| CLIENT | PROTOCOL | KEY EXCHANGE | CERTIFICATES ACCEPTED | OVERALL |", "| 192.0.2.7 port 50000 | TLS | ",
		"\n# 192.0.2.7 port 50000\n", "- **Client:** 192.0.2.7 port 50000")
	wantNone(t, text, "**Targets:**", "**Results:**")
}

func TestCombinedServersAndClients(t *testing.T) {
	for _, parts := range [][]Part{
		{{Client: tlsClientExample()}, {Server: tlsExample()}},
		{{Server: tlsExample()}, {Client: tlsClientExample()}},
	} {
		text := combinedMarkdown(t, parts...)
		wantInOrder(t, text, "# Clavesight report\n", "- **Results:** 2\n", "| TARGET | SERVICE |", "CERTIFICATE OR HOST KEY")
		wantNone(t, text, "**Targets:**", "**Clients:**")
	}
}

// A web server's HTTP/3 service has a row of its own, named as its target.
func TestCombinedHTTP3(t *testing.T) {
	server, quic := tlsExample(), tlsExample()
	quic.Target.Host, quic.Service, quic.Protocol = "quic.example", "QUIC", netreport.ProtocolQUIC
	server.QUICScan = quic
	text := combinedMarkdown(t, Part{Server: server}, Part{Client: tlsClientExample()})
	wantInOrder(t, text, "| example.test port 443 | TLS |", "| quic.example port 443 | QUIC |", "| 192.0.2.7 port 50000 |")

	page := combinedHTML(t, Part{Server: server})
	wantInOrder(t, page, `<a href="#part-1">`)
	for _, want := range []string{`<a href="#part-1">example.test port 443</a>`, `<a href="#part-1">quic.example port 443</a>`} {
		if !strings.Contains(page, want) {
			t.Errorf("no row %q", want)
		}
	}
	wantNone(t, page, "over QUIC</a>")
}

// A row that is a redirect's target keeps the name that says so.
func TestCombinedRedirect(t *testing.T) {
	server, next := tlsExample(), tlsExample()
	next.Target.Host = "next.example"
	server.RedirectScan, server.QUICScan = next, tlsExample()
	server.QUICScan.Target.Host = "quic.example"
	page := combinedHTML(t, Part{Server: server})
	if !strings.Contains(page, `>example.test port 443</a>`) || strings.Count(page, `>example.test port 443</a>`) != 1 || !strings.Contains(page, "next.example:443") {
		t.Errorf("the rows are not named example.test and next.example:443")
	}
}

func TestCombinedClientsPage(t *testing.T) {
	second := tlsClientExample()
	second.Client.IPAddress = "192.0.2.8"
	page := combinedHTML(t, Part{Client: tlsClientExample()}, Part{Client: second})
	for _, want := range []string{`<a href="#part-1">192.0.2.7 port 50000</a>`, `<a href="#part-2">192.0.2.8 port 50000</a>`} {
		if !strings.Contains(page, want) {
			t.Errorf("no row %q", want)
		}
	}
	// Each report's sections are a group of their own, in which one is open.
	for _, want := range []string{`<details class="section" name="sections-`, ` open>`} {
		if strings.Count(page, want) < 2 {
			t.Errorf("%q should be there for each report", want)
		}
	}
}

// A certificate line with no answer says that none is used.
func TestCombinedWithoutCertificate(t *testing.T) {
	server := &netreport.Server{Target: netreport.Target{Host: "h", Port: 1}}
	row := ""
	for line := range strings.Lines(combinedMarkdown(t, Part{Server: server})) {
		if strings.HasPrefix(line, "| h port 1 |") {
			row = line
		}
	}
	_, _, sum := partSummary(list.All(), Part{Server: server})
	if (sum.Certificate.State == "") != strings.Contains(row, "| Not used |") {
		t.Errorf("the certificate is %q, and the row %q", sum.Certificate.State, row)
	}
	wantNone(t, combinedMarkdown(t, Part{Server: tlsExample()}), "Not used")
}
