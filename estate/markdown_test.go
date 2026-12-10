package estate

import (
	"regexp"
	"strings"
	"testing"
)

// TestMarkdownLayout checks the parts of the report are there, worst first.
func TestMarkdownLayout(t *testing.T) {
	var out strings.Builder
	if err := WriteMarkdown(&out, testReport()); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"# Post-quantum readiness", "| | not ready | partly | unknown | ready | total |",
		"## Servers", "## Machines", "## Not scanned", "- **NOT READY** ", "- **READY** ready.example",
		"  - runs on box", "gone.example port 443: refused",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the Markdown lacks %q:\n%s", want, text)
		}
	}
	if strings.Index(text, "**NOT READY**") > strings.Index(text, "**READY** ready.example") {
		t.Error("the servers that are not ready should come first")
	}
}

// TestMarkdownEscapesHostileNames: names and banners come from the machines
// scanned. None of them may start a heading, a link, an image, raw HTML, a
// code span or a new table cell, or pass a control code on.
func TestMarkdownEscapesHostileNames(t *testing.T) {
	hostile := "evil\n# Heading\n[click](javascript:alert(1)) ![pic](http://e.example/x.png) <script>alert(1)</script> `code` | cell \x1b[2J *bold* _it_ ~~gone~~ &amp; \\"
	report := &Report{
		Source:     hostile,
		Servers:    []Item{{Name: hostile, Service: hostile, Answer: No, Reasons: []string{hostile}, RunsOn: hostile, Serves: []string{hostile}}},
		NotScanned: []string{hostile},
	}
	var out strings.Builder
	if err := WriteMarkdown(&out, report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, bad := range []string{"\x1b", "\n# Heading", "](javascript", "![pic]", "<script>", "`code`", "*bold*", "_it_", "~~gone~~", "&amp;"} {
		// An escaped character has a backslash before it, so only a match
		// with no backslash in front is a problem.
		if regexp.MustCompile(`(^|[^\\])` + regexp.QuoteMeta(bad)).MatchString(text) {
			t.Errorf("the Markdown contains %q unescaped:\n%s", bad, text)
		}
	}
	// The hostile text must not have started any line of its own: every
	// line is one of our own (a heading, a table row, a bullet or blank).
	for _, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "|") || strings.HasPrefix(line, "- ") ||
			strings.HasPrefix(line, "  - ") || strings.HasPrefix(line, "Ready means") || strings.HasPrefix(line, "From ") || strings.HasPrefix(line, "None in the results") {
			continue
		}
		t.Errorf("an unexpected line in the Markdown: %q", line)
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "# Post-quantum") && !strings.HasPrefix(line, "## ") {
			t.Errorf("a heading that is not ours: %q", line)
		}
	}
}

// TestMarkdownLeavesAddressesReadable: the raw file should stay easy to read.
func TestMarkdownLeavesAddressesReadable(t *testing.T) {
	if got := mdEscape("10.0.0.1:443 (www.example.org) a-b"); got != "10.0.0.1:443 (www.example.org) a-b" {
		t.Errorf("escaped too much: %q", got)
	}
}
