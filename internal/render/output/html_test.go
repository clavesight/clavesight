package output

// These tests check the web page form of a report: that it has the same
// content as the text report, and that nothing taken from the machine
// scanned can add an element, an attribute, a script or a link. They read
// the page back with a real HTML parser (the one in golang.org/x/net), so
// they check what a browser would see, not just the text of the file.

import (
	"reflect"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// The only elements, attributes and classes clavesight writes. A page with
// anything else in it has had something added by the scanned text.
var (
	allowedElements = map[string]bool{
		"html": true, "head": true, "meta": true, "title": true, "style": true, "body": true,
		"h1": true, "h2": true, "h3": true, "h4": true, "p": true, "strong": true, "ul": true, "li": true,
		"table": true, "thead": true, "tbody": true, "tr": true, "th": true, "td": true, "span": true,
		"nav": true, "a": true, // the host report's table of contents
		"wbr":  true, // where a path in a table may wrap
		"code": true, // a command, a setting or a file named in our own text (code.go)
		// Sections that fold away, and lists that open in a popover.
		"script": true, "details": true, "summary": true, "div": true, "button": true, "label": true, "input": true,
		// The readiness overview (overview.html): its boxes of totals, search
		// and menus, and the widths of its columns.
		"b": true, "select": true, "option": true, "colgroup": true, "col": true,
	}
	allowedAttributes = map[string][]string{
		"html": {"lang"}, "meta": {"charset", "name", "content", "http-equiv"},
		"p": {"class", "id", "hidden"}, "table": {"class"}, "span": {"class", "aria-hidden"}, "th": {"scope", "class"}, "td": {"class", "data-sort"}, "li": {"class"},
		"nav": {"class"}, "a": {"href"}, "h2": {"id"},
		"h1":      {"id"}, // the reports of a combined page
		"details": {"class", "name", "open"}, "div": {"class", "id", "popover", "data-part", "data-random"},
		"button": {"type", "class", "popovertarget", "popovertargetaction", "aria-label", "title"},
		"input":  {"type", "id", "placeholder", "aria-label"},
		// The readiness overview: what a row says of itself, for the
		// filters and the sorting.
		"select": {"id", "aria-label"}, "option": {"value"}, "col": {"style"},
		"tr": {"data-harvest", "data-overall", "data-site"},
	}
	allowedClasses = map[string]bool{
		"label": true, "note": true, "details": true,
		"good": true, "fair": true, "bad": true, "unknown": true,
		"mark-good": true, "mark-fair": true, "mark-bad": true,
		"contents": true, "report": true, "boxes": true, "box": true, "what": true, "says": true,
		"meta": true, "facts": true, "toolbar": true, "count": true, "warning": true, "icon": true, "words": true, // the top of every report (frame.go)
		"band":    true, // a report of a combined page
		"section": true, "section-body": true, "showall": true, "more": true, "popup": true, "close": true,
		"path": true,                                                // a cell of a column of paths
		"help": true, "popup tip": true, "prose": true, "fix": true, // a "?" button and its explanation
		// The reference at the start of each row of a list or table, coloured
		// by level in a list of findings.
		"list": true, "ref": true, "ref mark-good": true, "ref mark-fair": true, "ref mark-bad": true,
	}
	// The classes of the readiness overview, which are only ever written
	// together, as in class="answer partly".
	overviewClasses = map[string]bool{
		"overview": true, "totals": true, "total": true, "filters": true, "scroll": true, "inner": true,
		"answer": true, "date": true, "muted": true, "none": true,
		"yes": true, "no": true, "partly": true, "unknown": true, "ref": true,
		"report": true, "card": true, // a report of a page of several, whose last word is its overall answer
	}
	// The width of a column of the overview.
	columnWidth = regexp.MustCompile(`^width:[0-9]+%$`)
	// A link may only go to a section of the same page (the host report's
	// contents) or a report of the same page (a combined page), and their
	// ids are only ever a number.
	ownSection = regexp.MustCompile(`^(section|part)-[0-9]+$|^overview(-[SMICN])?$`)
	// The popover of a long list, the button that opens it, and the box
	// that opens every section.
	ownList = regexp.MustCompile(`^(list-[0-9]+|showall)$`)
	// The overview's own ids.
	overviewIDs = map[string]bool{"search": true, "harvest": true, "overall": true, "site": true, "page-search": true, "page-show": true, "no-match": true, "show": true}
)

// overviewClass says whether every word of a class is one of the overview's.
func overviewClass(value string) bool {
	for _, word := range strings.Fields(value) {
		if !overviewClasses[word] {
			return false
		}
	}
	return value != ""
}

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
				if attribute.Key == "href" && !(strings.HasPrefix(attribute.Val, "#") && ownSection.MatchString(attribute.Val[1:])) {
					t.Errorf("a link that is not to one of the page's sections: %q", attribute.Val)
				}
				if attribute.Key == "popovertarget" && !ownList.MatchString(attribute.Val) {
					t.Errorf("a button for something that is not one of the page's lists: %q", attribute.Val)
				}
				if attribute.Key == "id" && !ownSection.MatchString(attribute.Val) && !ownList.MatchString(attribute.Val) && !overviewIDs[attribute.Val] {
					t.Errorf("an id clavesight does not write: %q", attribute.Val)
				}
				if attribute.Key == "class" && !allowedClasses[attribute.Val] && !overviewClass(attribute.Val) {
					t.Errorf("<%s> has a class clavesight does not write: %q", node.Data, attribute.Val)
				}
				if attribute.Key == "style" && !columnWidth.MatchString(attribute.Val) {
					t.Errorf("a style clavesight does not write: %q", attribute.Val)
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
	// The one script is the fixed one (html_script.go), and the page's
	// policy allows that script by its hash and nothing else.
	policy := "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-" + scriptHash + "'"
	if !strings.Contains(page, `content="`+policy+`"`) || strings.Count(page, "<script") != 1 ||
		!strings.Contains(page, "<script>"+pageScript+"</script>") {
		t.Error("the page should allow its one fixed script, by hash, and have no other")
	}
	if strings.ContainsAny(page, "\x1b\x00") {
		t.Error("the page contains control characters")
	}
	return seen.String()
}

// TestWriteHTMLTLS: the same facts as the text report, as a page.
func TestWriteHTMLTLS(t *testing.T) {
	var out strings.Builder
	if err := WriteHTML(list.All(), &out, tlsExample()); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	for _, want := range []string{
		"<!DOCTYPE html>", "<title>Clavesight report</title>", "<h1>Clavesight report</h1>",
		`<p class="meta">example.test port 443 (IP address 192.0.2.1) · `,
		"<summary><h2>2. NON-COMPLIANT FINDINGS</h2></summary>\n<div class=\"section-body\" id=\"section-2\">\n<p class=\"note\">Everything the policy classifies as non-compliant, with the reason.</p>\n<table class=\"list\">\n<tbody>\n<tr><td class=\"ref mark-bad\">2.1</td><td>Certificate key: ECDSA P-256 (moving away from P-256)</td></tr>\n</tbody>\n</table>",
		`<tr><td class="ref">3.2</td><td>TLS 1.2</td><td>yes</td><td><span class="fair">acceptable</span></td></tr>`,
		`<tr><td class="ref">4.1</td><td>X25519MLKEM768</td><td>hybrid post-quantum</td><td>0x11EC</td><td><span class="good">recommended</span></td></tr>`,
		`<thead><tr><th scope="col" class="ref">Ref</th><th scope="col">NAME</th><th scope="col">KEY EXCHANGE</th>`,
		`<th scope="row">Trusted:</th><td>no: it does not lead to a certificate authority this machine trusts</td>`,
		`<h3>TLS 1.2 and older: ECDHE curves</h3>`, `<p class="note">(none found)</p>`,
		`<tr><td class="ref">8.1</td><td>something odd</td></tr>`, "</body>\n</html>\n",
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
	hostReport := &hostreport.Report{}
	fillText(reflect.ValueOf(hostReport).Elem(), text, 0)
	scanReport := &netreport.Server{}
	fillText(reflect.ValueOf(scanReport).Elem(), text, 0)
	clientReport := &netreport.Client{}
	fillText(reflect.ValueOf(clientReport).Elem(), text, 0)
	return map[string]func(*strings.Builder) error{
		"host report":   func(out *strings.Builder) error { return WriteHostHTML(list.All(), out, hostReport) },
		"scan report":   func(out *strings.Builder) error { return WriteHTML(list.All(), out, scanReport) },
		"client report": func(out *strings.Builder) error { return WriteClientHTML(list.All(), out, clientReport) },
		"combined servers": func(out *strings.Builder) error {
			return WriteCombinedHTML(list.All(), out, []Part{{Server: scanReport}, {Name: text, Failure: text}})
		},
		"combined clients": func(out *strings.Builder) error {
			return WriteCombinedHTML(list.All(), out, []Part{{Client: clientReport}, {Client: clientReport}})
		},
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
			// (A port is a number, not text, so it cannot hold the hostile text.)
			if strings.Count(seen, "<script>alert(1)</script>") < 15 {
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

// TestPagesHaveContents: a report with more sections than minContents has a
// table of contents that links to each section, placed after the toolbar
// and just before the first section; a short one has none.
func TestPagesHaveContents(t *testing.T) {
	var page strings.Builder
	if err := WriteHTML(list.All(), &page, tlsExample()); err != nil {
		t.Fatal(err)
	}
	text := page.String()
	checkHTMLIsSafe(t, text)
	toolbar := strings.Index(text, `<div class="toolbar">`)
	contents := strings.Index(text, `<nav class="contents">`)
	first := strings.Index(text, `<summary><h2>1. COMPLIANT FINDINGS</h2></summary>`)
	if toolbar < 0 || contents < toolbar || first < contents {
		t.Errorf("the toolbar, the contents and the first section should come in that order:\n%s", text)
	}
	for _, want := range []string{`<a href="#section-1">1. Compliant findings</a>`, `<a href="#section-2">`, `<div class="section-body" id="section-2">`} {
		if !strings.Contains(text, want) {
			t.Errorf("the page lacks %q:\n%s", want, text)
		}
	}

	// A host report with only a few sections needs no contents.
	page.Reset()
	report := &hostreport.Report{Mode: "host", DiskSearch: &hostreport.DiskSearch{}, Problems: []string{"something odd"}}
	if err := WriteHostHTML(list.All(), &page, report); err != nil {
		t.Fatal(err)
	}
	checkHTMLIsSafe(t, page.String())
	if sections := strings.Count(page.String(), `<details class="section"`); sections > minContents || strings.Contains(page.String(), "<nav") {
		t.Errorf("a short report (%d sections) should have no contents", sections)
	}
	if strings.Contains(page.String(), `<details class="section" name="sections-1" open>`) {
		t.Error("the sections of a host report should all start closed")
	}
}

// TestBreakable checks where a table cell may wrap: after each "/" of a
// path and inside a long hash, but never inside an ordinary word, and
// never inside an escaped character such as &amp;.
func TestBreakable(t *testing.T) {
	tests := []struct{ in, want string }{
		{"X25519MLKEM768 by default", "X25519MLKEM768 by default"},
		{"/usr/lib/libssl.so", "/<wbr>usr/<wbr>lib/<wbr>libssl.so"},
		{"b5d2dfbd1133331d3ff6f9fca1a4d8920d5cbeb9", "b5d2dfbd1133331d3ff6<wbr>f9fca1a4d8920d5cbeb9<wbr>"},
		{"a&b<c", "a&amp;b&lt;c"},
		{"mlkem768x25519-sha256", "mlkem768x25519-sha256"},
	}
	for _, test := range tests {
		if got := breakable(test.in); got != test.want {
			t.Errorf("breakable(%q) = %q, want %q", test.in, got, test.want)
		}
	}
}

// TestCombinedPage checks the page made for several targets: the readiness
// overview with a row for each server, linking to its report, a failed scan
// listed as not scanned, with no report, and the reports after it.
func TestCombinedPage(t *testing.T) {
	first := tlsExample()
	second := tlsExample()
	second.Target.Host = "second.example"
	var out strings.Builder
	err := WriteCombinedHTML(list.All(), &out, []Part{
		{Server: first},
		{Name: "down.example port 443", Failure: "connection refused"},
		{Server: second},
	})
	if err != nil {
		t.Fatal(err)
	}
	page := out.String()
	checkHTMLIsSafe(t, page)
	if strings.Count(page, "<h1>Clavesight readiness report</h1>") != 1 {
		t.Errorf("want one title, got %d", strings.Count(page, "<h1>Clavesight readiness report</h1>"))
	}
	for _, want := range []string{
		`id="search"`, // the overview's search box
		`<a href="#part-1">` + first.Target.Host + ` port 443</a>`,
		`<a href="#part-2">second.example port 443</a>`,
		`down.example port 443: connection refused`,
		`<h1 id="part-1">` + first.Target.Host + ` port 443</h1>`,
		`<h1 id="part-2">second.example port 443</h1>`,
		// Each report is in a box the overview's filters can hide.
		`data-part="1">`, `data-part="2">`, `<a href="#overview">↑ Overview</a>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not have %s", want)
		}
	}
	if strings.Contains(page, `id="part-3"`) {
		t.Error("the failed scan has a report heading")
	}
	if strings.Count(page, "<div")-strings.Count(page, "</div>") != 0 {
		t.Error("the page's divs are not balanced")
	}
}

// TestRowsHaveReferences: each row of a list or table has a reference that
// starts with its section's number, counted afresh in each section, so that
// people can refer to one row; in a combined page the report's number comes
// first, and the reference of a row does not depend on the other reports.
func TestRowsHaveReferences(t *testing.T) {
	var out strings.Builder
	if err := WriteHTML(list.All(), &out, tlsExample()); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	for _, want := range []string{`<td class="ref">3.1</td>`, `<td class="ref">3.2</td>`, `<td class="ref">4.1</td>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if strings.Contains(page, `<td class="ref">3.3</td>`) || strings.Count(page, "<ul>") != strings.Count(page, `<nav class="contents">`) {
		t.Error("a reference is repeated, or a bullet list is left")
	}

	out.Reset()
	err := WriteCombinedHTML(list.All(), &out, []Part{{Server: tlsExample()}, {Server: tlsExample()}})
	if err != nil {
		t.Fatal(err)
	}
	page = out.String()
	for _, want := range []string{`<td class="ref">1.3.1</td>`, `<td class="ref">2.3.1</td>`, `<h2>2.3. `} {
		if !strings.Contains(page, want) {
			t.Errorf("the combined page lacks %s", want)
		}
	}
}

// TestSectionsFoldAway checks the accordion: each section is a <details>
// element, the sections of a report share a name so that one opens at a
// time, the first is open (but none on a page with a table of contents),
// and a combined page gives each report a group of its own.
func TestSectionsFoldAway(t *testing.T) {
	var page strings.Builder
	if err := WriteHTML(list.All(), &page, tlsExample()); err != nil {
		t.Fatal(err)
	}
	text := page.String()
	checkHTMLIsSafe(t, text)
	opens := strings.Count(text, `<details class="section"`)
	if opens < 3 || strings.Count(text, "<details") != strings.Count(text, "</details>") {
		t.Errorf("%d sections opened, %d <details> opened, %d closed", opens, strings.Count(text, "<details"), strings.Count(text, "</details>"))
	}
	if strings.Count(text, `name="sections-1"`) != opens {
		t.Error("the sections of one report should share a name")
	}
	if strings.Count(text, "<details class=\"section\" name=\"sections-1\" open>") != 1 {
		t.Error("only the first section should start open")
	}
	if strings.Count(text, `id="showall"`) != 1 {
		t.Error("there should be one Expand all box")
	}

	page.Reset()
	if err := WriteHostHTML(list.All(), &page, &hostreport.Report{Mode: "host", DiskSearch: &hostreport.DiskSearch{}}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page.String(), " open>") {
		t.Error("a page with a table of contents should start with every section closed")
	}
}

// TestLongListsOpenInAPopover checks that a list over popupMin items is a
// button and a popover in a web page, shorter ones and other formats are
// plain, and that the numbers are given out in order.
func TestLongListsOpenInAPopover(t *testing.T) {
	web, plain := &document{html: true}, &document{}
	items := []string{"a", "b", "c", "d", "e", "f", "<script>"}
	if got := popupList(plain, "7 programs", items, false, "a, b, ..."); got != "a, b, ..." {
		t.Errorf("plain text: %q", got)
	}
	if got := popupList(web, "5 programs", items[:5], false, "a, b, c, d, e"); got != "a, b, c, d, e" {
		t.Errorf("a short list in a web page: %q", got)
	}
	if got := popupList(web, "1 more copy", items[:1], true, ""); got == "" {
		t.Error("a list that is always a popup was written plain")
	}
	cell := htmlCell("see " + popupList(web, "7 programs", items, false, "") + " and " + popupList(web, "1 more copy", items[:1], true, ""))
	for _, want := range []string{`popovertarget="list-` + popupHere, `<li>&lt;script&gt;</li>`, `7 programs</button>`} {
		if !strings.Contains(cell, want) {
			t.Errorf("the popup lacks %q:\n%s", want, cell)
		}
	}
	numbered := numberPopups(cell)
	if strings.ContainsAny(numbered, popupHere+popupSame) || !strings.Contains(numbered, `id="list-1"`) || !strings.Contains(numbered, `id="list-2"`) {
		t.Errorf("the popups were not numbered:\n%s", numbered)
	}
}

// TestPageScriptIsFixed checks that the script holds nothing that could
// write scanned text into the page as markup, and that its hash is the one
// of the Content-Security-Policy standard: SHA-256, in base64.
func TestPageScriptIsFixed(t *testing.T) {
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "fetch(", "XMLHttpRequest", "src="} {
		if strings.Contains(pageScript, bad) {
			t.Errorf("the script uses %s", bad)
		}
	}
	if len(scriptHash) != 44 || !strings.HasSuffix(scriptHash, "=") {
		t.Errorf("odd hash %q", scriptHash)
	}
}

// TestRunningByIsListedInFull checks that a web page names every program
// using a library behind a button, where the saved text stops at five
// ("and 21 more"), and keeps the ports; other formats keep the short form.
func TestRunningByIsListedInFull(t *testing.T) {
	programs := []string{"d", "a", "b", "c", "e", "f", "g"}
	report := &hostreport.Report{ReadinessFacts: &hostreport.ReadinessFacts{Files: []hostreport.FileUse{{Path: "/lib/libssl.so", Programs: programs}}}}
	part := hostreport.PQPart{Path: "/lib/libssl.so", UsedBy: "a, b, c, d, e and 2 more; listening on 25, 443"}

	web := runningByText(&document{html: true}, report, part)
	for _, want := range []string{"7 programs", "<li>g</li>", "; listening on 25, 443"} {
		if !strings.Contains(htmlCell(web), want) {
			t.Errorf("the cell lacks %q: %s", want, htmlCell(web))
		}
	}
	if strings.Contains(htmlCell(web), "and 2 more") {
		t.Error("the web page still says \"and 2 more\"")
	}
	if got := runningByText(&document{}, report, part); got != part.UsedBy {
		t.Errorf("plain text changed: %q", got)
	}
}

// TestManyPortsAreListedInFull checks that the ports the saved text cuts
// off with "..." are all in the web page, behind a button.
func TestManyPortsAreListedInFull(t *testing.T) {
	ports := []int{25, 80, 110, 143, 443, 465, 587, 993, 995, 8080}
	report := &hostreport.Report{ReadinessFacts: &hostreport.ReadinessFacts{Files: []hostreport.FileUse{{Path: "/lib/libssl.so", Programs: []string{"a"}, Ports: ports, UDPPorts: []int{500}}}}}
	part := hostreport.PQPart{Path: "/lib/libssl.so", UsedBy: "a; listening on 25, 80, 110, 143, 443, 465, 587, 993, ..."}
	cell := htmlCell(runningByText(&document{html: true}, report, part))
	for _, want := range []string{"11 ports", "<li>8080</li>", "<li>UDP 500</li>"} {
		if !strings.Contains(cell, want) {
			t.Errorf("the cell lacks %q: %s", want, cell)
		}
	}
	if strings.Contains(cell, "...") {
		t.Error("the web page still has \"...\"")
	}
}

// TestProgramsAndPortsShareAPopup checks that when both lists are long they
// are one button with two lists in it, and that the page stays safe.
func TestProgramsAndPortsShareAPopup(t *testing.T) {
	programs := []string{"a", "b", "c", "d", "e", "f"}
	ports := []int{25, 80, 110, 143, 443, 465, 587, 993, 995}
	report := &hostreport.Report{ReadinessFacts: &hostreport.ReadinessFacts{Files: []hostreport.FileUse{{Path: "/lib/libssl.so", Programs: programs, Ports: ports}}}}
	part := hostreport.PQPart{Path: "/lib/libssl.so", UsedBy: "a, b, c, d, e and 1 more; listening on 25, 80, 110, 143, 443, 465, 587, 993, ..."}
	cell := htmlCell(runningByText(&document{html: true}, report, part))
	if strings.Count(cell, `class="more"`) != 1 {
		t.Errorf("want one button: %s", cell)
	}
	for _, want := range []string{"6 programs, 9 ports", "<h4>Programs:</h4><ul><li>a</li>", "<h4>Listening on:</h4><ul><li>25</li>", "<li>995</li>"} {
		if !strings.Contains(cell, want) {
			t.Errorf("the popup lacks %q: %s", want, cell)
		}
	}
}

// TestHelpButton checks that a message with an explanation gets a "?"
// button and popover in a web page, that results saved with an older
// wording get the short one, and that the explanation is escaped.
func TestHelpButton(t *testing.T) {
	entry := helpEntries[0]
	for _, said := range append([]string{entry.shown}, entry.older...) {
		cell := htmlCell("it says: " + said + " (end)")
		for _, want := range []string{"it says: " + entry.shown + `<button type="button" class="help"`, `class="popup tip"`, "NSS library", " (end)"} {
			if !strings.Contains(cell, want) {
				t.Errorf("for %q the cell lacks %q: %s", said, want, cell)
			}
		}
		if strings.Count(cell, "As such, Java programs") != 2 {
			t.Errorf("the explanation is written %d times, want 2 (tooltip and popup): %s", strings.Count(cell, "As such, Java programs"), cell)
		}
		if strings.Contains(cell, "SunPKCS11): no") {
			t.Errorf("the older wording is still shown: %s", cell)
		}
	}
	if strings.Contains(htmlCell("nothing to explain"), "help") {
		t.Error("a button on a message with no explanation")
	}
	if got := helpHTML("a", `<b>"x"</b>`); strings.Contains(got, "<b>") {
		t.Errorf("the explanation is not escaped: %s", got)
	}
	// Other formats show the short message, unmarked.
	if strings.ContainsAny(plainVerdicts(entry.shown), helpStart+helpEnd) {
		t.Error("marks in plain text")
	}
}

// TestPortsBesideTheirPrograms checks that, where the scan recorded which
// program listens on which port, the web page gives each program its own
// ports, and the short lists are written out without a button.
func TestPortsBesideTheirPrograms(t *testing.T) {
	listening := []hostreport.ProgramPorts{{Program: "nginx", Ports: []int{80, 443}}, {Program: "charon", UDPPorts: []int{500, 4500}}}
	report := func(programs []string) *hostreport.Report {
		return &hostreport.Report{ReadinessFacts: &hostreport.ReadinessFacts{Files: []hostreport.FileUse{{
			Path: "/lib/libssl.so", Programs: programs, Ports: []int{80, 443}, UDPPorts: []int{500, 4500}, ProgramPorts: listening}}}}
	}
	part := hostreport.PQPart{Path: "/lib/libssl.so", UsedBy: "charon, nginx, sshd; listening on 80, 443, UDP 500, 4500"}

	short := runningByText(&document{html: true}, report([]string{"sshd", "nginx", "charon"}), part)
	if want := "charon (UDP 500, UDP 4500), nginx (80, 443), sshd"; short != want {
		t.Errorf("short list: got %q, want %q", short, want)
	}

	many := []string{"a", "b", "c", "d", "sshd", "nginx", "charon"}
	cell := htmlCell(runningByText(&document{html: true}, report(many), part))
	for _, want := range []string{"7 programs", "<li>nginx (80, 443)</li>", "<li>sshd</li>"} {
		if !strings.Contains(cell, want) {
			t.Errorf("the popup lacks %q: %s", want, cell)
		}
	}
	if strings.Contains(cell, "listening on") {
		t.Error("the separate ports text is still there")
	}
}

// TestCryptoPolicySentenceHelp checks that the TLS sentence at the top of the
// CRYPTO POLICY section has a help button, the SSH one (which names its
// libraries) has none, and the popover shows a setting as code while the
// tooltip does not.
func TestCryptoPolicySentenceHelp(t *testing.T) {
	tls := htmlText("The system-wide setting that decides which TLS algorithms the system's own libraries allow.")
	for _, want := range []string{`class="help"`, "the system&#39;s own libraries<button", "<code>ssl_protocols</code>", "nginx&#39;s ssl_protocols,"} {
		if !strings.Contains(tls, want) {
			t.Errorf("the TLS sentence lacks %q: %s", want, tls)
		}
	}
	ssh := htmlText("The system-wide setting that decides which SSH algorithms OpenSSH and libssh allow.")
	if strings.Contains(ssh, "help") {
		t.Errorf("the SSH sentence has a help button: %s", ssh)
	}
}

// TestPathColumnMessagesAreNotMonospace checks that in a column of paths,
// which is drawn in a fixed font, the "(not from a package)" message and its
// help button are marked as ordinary text, and the path is not.
func TestPathColumnMessagesAreNotMonospace(t *testing.T) {
	text := &document{html: true}
	namedTable(text, 2, []string{"NAME", "PATH"}, [][]string{{"OpenSSL 3.5.9" + notFromPackageMark, "/opt/vendor/lib/libcrypto.so.4" + notFromPackageMark}})
	page := text.String()
	if !strings.Contains(page, `<td class="path">/<wbr>opt/`) || !strings.Contains(page, `<span class="prose"> (not from a package)</span><button`) {
		t.Errorf("the message in the path column should be prose:\n%s", page)
	}
	// The same message in another column is not wrapped.
	if strings.Count(page, `class="prose"`) != 1 {
		t.Errorf("only the path column's message is prose:\n%s", page)
	}
}

// TestHelpInASentenceDoesNotBreakIt checks that a sentence with a help button
// in the middle stays one paragraph: the popover is a <div>, which a browser
// does not allow inside a <p> and would end the paragraph at.
func TestHelpInASentenceDoesNotBreakIt(t *testing.T) {
	text := &document{html: true}
	explain(text, "The system-wide setting that decides which TLS algorithms the system's own libraries allow.")
	document, err := html.Parse(strings.NewReader(text.String()))
	if err != nil {
		t.Fatal(err)
	}
	var paragraphs []string
	var walk func(node *html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "p" && len(node.Attr) > 0 && node.Attr[0].Val == "note" {
			var words strings.Builder
			var collect func(*html.Node)
			collect = func(n *html.Node) {
				if n.Type == html.TextNode && n.Parent.Data != "button" {
					words.WriteString(n.Data)
				}
				for child := n.FirstChild; child != nil; child = child.NextSibling {
					collect(child)
				}
			}
			collect(node)
			paragraphs = append(paragraphs, words.String())
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(document)
	want := "The system-wide setting that decides which TLS algorithms the system's own libraries allow."
	if len(paragraphs) != 1 || paragraphs[0] != want {
		t.Errorf("the sentence should be one paragraph, got %q", paragraphs)
	}
	if !strings.Contains(text.String(), `class="popup tip"`) {
		t.Error("the popover is missing")
	}
}

// TestReportPageHasASearchBox: the page of one report has a box that
// searches it, with the message for when nothing matches. A page of
// several reports searches them through its overview instead, so it has no
// second box, and the script that does the work is the one the page's policy
// names.
func TestReportPageHasASearchBox(t *testing.T) {
	var one, many strings.Builder
	if err := WriteHTML(list.All(), &one, tlsExample()); err != nil {
		t.Fatal(err)
	}
	if err := WriteCombinedHTML(list.All(), &many, []Part{{Server: tlsExample()}, {Server: tlsExample()}}); err != nil {
		t.Fatal(err)
	}
	checkHTMLIsSafe(t, one.String())
	for _, want := range []string{`id="page-search"`, `id="no-match" hidden`} {
		if !strings.Contains(one.String(), want) {
			t.Errorf("the report page lacks %s", want)
		}
		if strings.Contains(many.String(), want) {
			t.Errorf("the page of several reports has %s", want)
		}
	}
	if !strings.Contains(pageScript, searchScript) {
		t.Error("the page script does not include the search")
	}
}

// TestReportsHaveTheSameTop: every report page starts with its title, one
// line that says what it is of, the other facts folded away, the answers in
// boxes, and then a toolbar; the facts a report writes after its first
// table are folded away with it, and nothing is left open.
func TestReportsHaveTheSameTop(t *testing.T) {
	var page strings.Builder
	if err := WriteHTML(list.All(), &page, tlsExample()); err != nil {
		t.Fatal(err)
	}
	text := page.String()
	order := []string{"<h1>Clavesight report</h1>", `<p class="meta">`, `<div class="warning" data-random="yes">`, `<details class="facts">`, `</details>`, "How to read this report", `<div class="boxes">`, `<div class="toolbar">`, `<nav class="contents">`, `<details class="section"`}
	at := 0
	for _, want := range order {
		found := strings.Index(text[at:], want)
		if found < 0 {
			t.Fatalf("%q is missing or out of order:\n%s", want, text)
		}
		at += found + len(want)
	}
	for _, want := range []string{`<select id="page-show"`, `value="attention">Show: needs attention`, `value="ready">Show: ready`, `id="showall"`} {
		if !strings.Contains(text, want) {
			t.Errorf("the toolbar lacks %s", want)
		}
	}
	// A page of several reports has the warning and the explanation once, not in each card.
	var many strings.Builder
	if err := WriteCombinedHTML(list.All(), &many, []Part{{Server: tlsExample()}, {Server: tlsExample()}}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(many.String(), `<div class="warning" data-random="yes">`) != 1 || strings.Count(many.String(), "How to read this report") != 1 {
		t.Error("a page of several reports should have one warning and one explanation")
	}
	// Text and Markdown keep the table of facts, with nothing folded.
	var plain strings.Builder
	if err := WriteText(list.All(), &plain, tlsExample()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plain.String(), "Detection:") || strings.Contains(plain.String(), "<details") {
		t.Error("the text report should keep every fact in its table")
	}
}

// TestWarningPhrasesAreText: the script writes each phrase into the page with
// textContent, but a phrase is also written into the markup, so each must be
// plain words with bold marked by ** ** in pairs, and the first is the usual one.
func TestWarningPhrasesAreText(t *testing.T) {
	if !strings.HasPrefix(warningPhrases[0], "**Share with care.**") {
		t.Error("the first phrase should be the usual warning")
	}
	seen := map[string]bool{}
	for _, phrase := range warningPhrases {
		if strings.ContainsAny(phrase, "<>&\"'`\\") || strings.Count(phrase, "**")%2 != 0 || !strings.Contains(phrase, "**") {
			t.Errorf("phrase %q should be plain text with a bold part", phrase)
		}
		if seen[phrase] {
			t.Errorf("phrase %q is repeated", phrase)
		}
		seen[phrase] = true
	}
	if len(warningPhrases) < 5 {
		t.Error("too few phrases to be worth swapping")
	}
	if !strings.Contains(pageScript, `"**Share with care.** This report is a map`) {
		t.Error("the page script lacks the phrases")
	}
}

// TestWarningChoice: a page can have the random warning, always the usual one,
// or none, and the usual words are in the markup whichever phrase the script
// picks.
func TestWarningChoice(t *testing.T) {
	defer SetWarning(WarningRandom)
	for _, test := range []struct {
		choice      Warning
		box, random bool
	}{{WarningRandom, true, true}, {WarningFixed, true, false}, {WarningNone, false, false}} {
		SetWarning(test.choice)
		var page strings.Builder
		if err := WriteHTML(list.All(), &page, tlsExample()); err != nil {
			t.Fatal(err)
		}
		text := page.String()
		if got := strings.Contains(text, `<div class="warning"`); got != test.box {
			t.Errorf("choice %d: warning box is %v, want %v", test.choice, got, test.box)
		}
		if got := strings.Contains(text, `data-random="yes"`); got != test.random {
			t.Errorf("choice %d: data-random is %v, want %v", test.choice, got, test.random)
		}
		if test.box && !strings.Contains(text, "<strong>Share with care.</strong> This report describes weaknesses") {
			t.Errorf("choice %d: the usual words are missing", test.choice)
		}
	}
}

// TestCustomWarning: an organisation's own words are shown as they are, as
// plain text (a "<" cannot start markup), centred, and are never swapped.
func TestCustomWarning(t *testing.T) {
	defer SetWarning(WarningRandom)
	SetCustomWarning(`Internal use only <script>alert(1)</script> & "do not forward"`)
	var page strings.Builder
	if err := WriteHTML(list.All(), &page, tlsExample()); err != nil {
		t.Fatal(err)
	}
	text := page.String()
	if !strings.Contains(text, `<span class="words">Internal use only &lt;script&gt;alert(1)&lt;/script&gt; &amp; &#34;do not forward&#34;</span>`) {
		t.Errorf("the custom words are not in the page as escaped text:\n%s", text)
	}
	if strings.Contains(text, `data-random="yes"`) || strings.Contains(text, "<script>alert") {
		t.Error("custom words should not be swapped or read as markup")
	}
	if strings.Contains(text, "This report describes weaknesses in the systems") && strings.Contains(text, `<strong>Share with care.</strong>`) {
		t.Error("the usual words are still in the page")
	}
	if !strings.Contains(text, "div.warning { text-align: center;") {
		t.Error("the warning should be centred")
	}
}

// TestPlainReportsHaveTheWarning: a text or Markdown report has the warning
// once, under its facts, the random choice means the usual words there, and
// "none" and custom words work as they do on a web page.
func TestPlainReportsHaveTheWarning(t *testing.T) {
	defer SetWarning(WarningRandom)
	usual := "Share with care. This report describes weaknesses"
	var text, markdown strings.Builder
	if err := WriteText(list.All(), &text, tlsExample()); err != nil {
		t.Fatal(err)
	}
	if err := WriteMarkdown(list.All(), &markdown, tlsExample()); err != nil {
		t.Fatal(err)
	}
	if strings.Count(text.String(), usual) != 1 || strings.Contains(text.String(), "**") {
		t.Errorf("the text report should have the usual words once, as plain text:\n%s", text.String())
	}
	if strings.Count(markdown.String(), "> **Share with care.** This report describes weaknesses") != 1 {
		t.Errorf("the Markdown report should have the usual words once, as a quotation:\n%s", markdown.String())
	}
	// Several reports in one Markdown document: one warning, not one each.
	var many strings.Builder
	if err := WriteCombinedMarkdown(list.All(), &many, []Part{{Server: tlsExample()}, {Server: tlsExample()}}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(many.String(), "Share with care.") != 1 {
		t.Errorf("a combined Markdown document should have one warning:\n%s", many.String())
	}

	SetWarning(WarningNone)
	text.Reset()
	if err := WriteText(list.All(), &text, tlsExample()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text.String(), "Share with care") || WarningLine() != "" {
		t.Error("with no warning, the report has none")
	}

	SetCustomWarning("Acme internal. Do *not* forward <now>.")
	markdown.Reset()
	if err := WriteMarkdown(list.All(), &markdown, tlsExample()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(markdown.String(), `> Acme internal. Do \*not\* forward`) || strings.Contains(markdown.String(), "Share with care") {
		t.Errorf("the custom words should be escaped Markdown, alone:\n%s", markdown.String())
	}
}
