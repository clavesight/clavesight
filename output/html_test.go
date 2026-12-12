package output

// These tests check the web page form of a report: that it has the same
// content as the text report, and that nothing taken from the machine
// scanned can add an element, an attribute, a script or a link. They read
// the page back with a real HTML parser (the one in golang.org/x/net), so
// they check what a browser would see, not just the text of the file.

import (
	"reflect"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/clavesight/clavesight/host/hostscan"
	"github.com/clavesight/clavesight/listener"
	"github.com/clavesight/clavesight/scanner"
)

// The only elements, attributes and classes clavesight writes. A page with
// anything else in it has had something added by the scanned text.
var (
	allowedElements = map[string]bool{
		"html": true, "head": true, "meta": true, "title": true, "style": true, "body": true,
		"h1": true, "h2": true, "h3": true, "p": true, "strong": true, "ul": true, "li": true,
		"table": true, "thead": true, "tbody": true, "tr": true, "th": true, "td": true, "span": true,
	}
	allowedAttributes = map[string][]string{
		"html": {"lang"}, "meta": {"charset", "name", "content", "http-equiv"},
		"p": {"class"}, "table": {"class"}, "span": {"class"}, "th": {"scope"}, "li": {"class"},
	}
	allowedClasses = map[string]bool{
		"label": true, "note": true, "details": true,
		"good": true, "fair": true, "bad": true, "unknown": true,
		"mark-good": true, "mark-fair": true, "mark-bad": true,
	}
)

// checkHTMLIsSafe fails the test if the page holds anything clavesight did
// not write. It returns the text of the page, as a reader would see it.
func checkHTMLIsSafe(t *testing.T, page string) string {
	t.Helper()
	document, err := html.Parse(strings.NewReader(page))
	if err != nil {
		t.Fatal(err)
	}
	var seen strings.Builder
	styles := 0
	var walk func(node *html.Node)
	walk = func(node *html.Node) {
		switch node.Type {
		case html.ElementNode:
			if !allowedElements[node.Data] {
				t.Errorf("the page has an element clavesight does not write: <%s>", node.Data)
			}
			if node.Data == "style" {
				styles++
			}
			for _, attribute := range node.Attr {
				found := false
				for _, allowed := range allowedAttributes[node.Data] {
					found = found || attribute.Key == allowed
				}
				if !found {
					t.Errorf("<%s> has an attribute clavesight does not write: %s=%q", node.Data, attribute.Key, attribute.Val)
				}
				if attribute.Key == "class" && !allowedClasses[attribute.Val] {
					t.Errorf("<%s> has a class clavesight does not write: %q", node.Data, attribute.Val)
				}
			}
		case html.TextNode:
			if node.Parent.Data != "style" {
				seen.WriteString(node.Data)
				seen.WriteString("\n")
			}
		case html.CommentNode:
			t.Errorf("the page has a comment: %q", node.Data)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(document)
	if styles != 1 {
		t.Errorf("the page has %d <style> elements, want 1", styles)
	}
	if !strings.Contains(page, "Content-Security-Policy") || strings.Contains(page, "<script") {
		t.Error("the page should forbid scripts and have none")
	}
	if strings.ContainsAny(page, "\x1b\x00") {
		t.Error("the page contains control characters")
	}
	return seen.String()
}

// TestWriteHTMLTLS: the same facts as the text report, as a page.
func TestWriteHTMLTLS(t *testing.T) {
	var out strings.Builder
	if err := WriteHTML(&out, tlsExample()); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	for _, want := range []string{
		"<!DOCTYPE html>", "<title>Clavesight report</title>", "<h1>Clavesight report</h1>",
		`<tr><th scope="row">Target:</th><td>example.test port 443 (IP address 192.0.2.1)</td></tr>`,
		"<h2>NON-COMPLIANT FINDINGS</h2>\n<p class=\"note\">Everything the policy classifies as non-compliant, with the reason.</p>\n<ul>\n<li class=\"mark-bad\">Certificate key: ECDSA P-256 (moving away from P-256)</li>\n</ul>",
		`<tr><td>TLS 1.2</td><td>yes</td><td><span class="fair">acceptable</span></td></tr>`,
		`<tr><td>X25519MLKEM768</td><td>hybrid post-quantum</td><td>0x11EC</td><td><span class="good">recommended</span></td></tr>`,
		`<thead><tr><th scope="col">NAME</th><th scope="col">KEY EXCHANGE</th>`,
		`<th scope="row">Trusted:</th><td>no: it does not lead to a certificate authority this machine trusts</td>`,
		`<h3>TLS 1.2 and older: ECDHE curves</h3>`, `<p class="note">(none found)</p>`,
		"<li>something odd</li>", "</body>\n</html>\n",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page is missing %q\n--- page ---\n%s", want, page)
		}
	}
	// Every list is opened and closed once.
	if strings.Count(page, "<ul>") != strings.Count(page, "</ul>") {
		t.Error("a bullet list is not closed")
	}
	checkHTMLIsSafe(t, page)
}

// filledHTMLReports is filledReports (markdown_test.go) for web pages.
func filledHTMLReports(text string) map[string]func(*strings.Builder) error {
	hostReport := &hostscan.Report{}
	fillText(reflect.ValueOf(hostReport).Elem(), text, 0)
	scanReport := &scanner.Report{}
	fillText(reflect.ValueOf(scanReport).Elem(), text, 0)
	clientReport := &listener.Report{}
	fillText(reflect.ValueOf(clientReport).Elem(), text, 0)
	return map[string]func(*strings.Builder) error{
		"host report":   func(out *strings.Builder) error { return WriteHostHTML(out, hostReport) },
		"scan report":   func(out *strings.Builder) error { return WriteHTML(out, scanReport) },
		"client report": func(out *strings.Builder) error { return WriteClientHTML(out, clientReport) },
	}
}

// TestHTMLOfEverythingIsSafe fills every text field of each kind of report
// with hostile text, and checks the page has no element, attribute or class
// that clavesight does not write, and that the hostile text is shown as
// text and not dropped.
func TestHTMLOfEverythingIsSafe(t *testing.T) {
	for name, write := range filledHTMLReports(hostile) {
		var out strings.Builder
		if err := write(&out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Run(name, func(t *testing.T) {
			seen := checkHTMLIsSafe(t, out.String())
			if strings.Count(seen, "<script>alert(1)</script>") < 20 {
				t.Errorf("the hostile text is shown in only %d places: is it being dropped?", strings.Count(seen, "<script>alert(1)</script>"))
			}
		})
	}
}

// TestHTMLClassificationColour: only a verdict is coloured (a word made by
// classText), never the same word in other text, and the word stays in the
// text.
func TestHTMLClassificationColour(t *testing.T) {
	for value, want := range map[string]string{
		classText("recommended", ""):                         `<span class="good">recommended</span>`,
		classText("non-compliant", "SHA-1: old"):             `<span class="bad">non-compliant</span> (SHA-1: old)`,
		classText("acceptable", ""):                          `<span class="fair">acceptable</span>`,
		classText("unclassified", ""):                        `<span class="unknown">unclassified</span>`,
		policyColumn("non-compliant", "", []string{"SHA-1"}): `<span class="bad">non-compliant</span>; also allows: SHA-1`,
		"RSA 2048" + withClass("acceptable", "fine"):         `RSA 2048 [<span class="fair">acceptable</span> (fine)]`,
		notAssessed(""):                                      "not assessed",
		"recommended":                                        "recommended",
		"non-compliant (SHA-1: old)":                         "non-compliant (SHA-1: old)",
		"<b>x</b> & \"y\"":                                   "&lt;b&gt;x&lt;/b&gt; &amp; &#34;y&#34;",
		classText("non-compliant", "<b>x</b>"):               `<span class="bad">non-compliant</span> (&lt;b&gt;x&lt;/b&gt;)`,
	} {
		if got := htmlText(value); got != want {
			t.Errorf("htmlText(%q) = %q, want %q", value, got, want)
		}
	}
}
