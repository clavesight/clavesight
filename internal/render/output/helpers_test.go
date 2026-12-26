package output

// Tests of the layout helpers one at a time: what each writes, exactly, as
// text, Markdown and a web page.

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/policyinfo"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/subject"
)

// drawn is what a helper writes into an empty document.
func drawn(kind document, write func(text *document)) string {
	text := kind
	write(&text)
	return text.String()
}

func wantText(t *testing.T, what, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s:\ngot:\n%s\nwant:\n%s", what, got, want)
	}
}

func TestHTMLTables(t *testing.T) {
	page := document{html: true}
	wantText(t, "labels", drawn(page, func(d *document) { table(d, 0, [][]string{{"Path:", "/a"}, {"Name:", "b"}}) }),
		"<table class=\"details\">\n<tr><th scope=\"row\">Path:</th><td class=\"path\">/a</td></tr>\n<tr><th scope=\"row\">Name:</th><td>b</td></tr>\n</table>\n")
	wantText(t, "a table with no names", drawn(page, func(d *document) { table(d, 0, [][]string{{"a", "b"}}) }),
		"<table>\n<tbody>\n<tr><td class=\"ref\">1</td><td>a</td><td>b</td></tr>\n</tbody>\n</table>\n")
	wantText(t, "a named table that looks like labels, with a long row", drawn(page, func(d *document) { headedTable(d, 0, [][]string{{"PATH:", "PATH"}, {"a:", "/b", "extra"}}) }),
		"<table>\n<thead><tr><th scope=\"col\" class=\"ref\">Ref</th><th scope=\"col\">Path:</th><th scope=\"col\">Path</th></tr></thead>\n<tbody>\n"+
			"<tr><td class=\"ref\">1</td><td>a:</td><td class=\"path\">/<wbr>b</td><td>extra</td></tr>\n</tbody>\n</table>\n")
	wantText(t, "an empty table", drawn(page, func(d *document) { table(d, 0, nil) }), "<p class=\"note\">(none found)</p>\n")
}

// Whatever follows a list ends it, and consecutive bullets are one list.
func TestHTMLListsEnd(t *testing.T) {
	list := "<table class=\"list\">\n<tbody>\n<tr><td class=\"ref\">1</td><td>a</td></tr>\n<tr><td class=\"ref\">2</td><td>b</td></tr>\n</tbody>\n</table>\n"
	for name, c := range map[string]struct {
		next func(d *document)
		want string
	}{
		"a line":    {func(d *document) { line(d, 2, "x") }, "<p>x</p>\n"},
		"a note":    {func(d *document) { note(d, "x") }, "<p class=\"note\">x</p>\n"},
		"a label":   {func(d *document) { label(d, 2, "<x>") }, "<p class=\"label\"><strong>&lt;x&gt;</strong></p>\n"},
		"a table":   {func(d *document) { table(d, 2, nil) }, "<p class=\"note\">"},
		"a heading": {func(d *document) { htmlHeading(d, 3, "x") }, "<h3>x</h3>\n"},
		"a banner":  {func(d *document) { banner(d, "X", "x") }, "<h1>x</h1>\n"},
		"boxes":     {func(d *document) { summaryBoxes(d, [][]string{{"PQ readiness:", "x"}}) }, "<details class=\"facts guide\">"},
		"a header": {func(d *document) { writeHeader(d, [][]string{{"A:", "x"}}, []headline{{"A:", "a "}}, "") },
			"<p class=\"meta\">a x</p>\n"},
		"how to read": {func(d *document) { writeHowToRead(d, guideFor{servers: true}) }, "<details class=\"facts guide\">"},
	} {
		got := drawn(document{html: true}, func(d *document) { bullet(d, "a"); bullet(d, "b"); c.next(d) })
		if !strings.HasPrefix(got, list+c.want) {
			t.Errorf("%s after a list:\n%s", name, got)
		}
	}
	got := drawn(document{html: true}, func(d *document) { bullet(d, "a"); note(d, "x"); note(d, "y") })
	if strings.Count(got, "</tbody>") != 1 {
		t.Errorf("the list is ended more than once:\n%s", got)
	}
}

func TestSummaryBoxes(t *testing.T) {
	got := drawn(document{html: true, combined: true}, func(d *document) {
		summaryBoxes(d, [][]string{{"Key exchange:", markVerdict(levelGood, "PQ only") + " (<x>)"}})
	})
	wantText(t, "the boxes", got, "<div class=\"boxes\">\n<div class=\"box\"><div class=\"what\">Key exchange</div><div class=\"says\"><span class=\"good\">PQ only</span> (&lt;x&gt;)</div></div>\n</div>\n")
}

// The facts not in the line at the top of a page are folded away, once, and
// one with no value is in neither place of the line.
func TestHeaderFacts(t *testing.T) {
	got := drawn(document{html: true}, func(d *document) {
		writeHeader(d, [][]string{{"Target:", "x"}, {"Service:", ""}, {"Detection:", "auto"}}, []headline{{"Target:", ""}, {"Service:", "service "}}, "More")
		closeSection(d)
		closeSection(d)
	})
	wantText(t, "the header", got, "<p class=\"meta\">x</p>\n<details class=\"facts\"><summary>More</summary>\n<table class=\"details\">\n"+
		"<tr><th scope=\"row\">Service:</th><td></td></tr>\n<tr><th scope=\"row\">Detection:</th><td>auto</td></tr>\n</table>\n</details>\n")
	// A list among the folded facts ends inside them.
	got = drawn(document{html: true}, func(d *document) {
		writeHeader(d, [][]string{{"A:", "x"}}, nil, "More")
		bullet(d, "b")
		closeFacts(d)
	})
	if !strings.HasSuffix(got, "</tbody>\n</table>\n</details>\n") {
		t.Errorf("the list is not ended:\n%s", got)
	}
}

// The sections of each report are a group of their own, whose first is open,
// and are numbered for references.
func TestHTMLSections(t *testing.T) {
	d := &document{html: true}
	heading(d, "ONE")
	bullet(d, "a")
	heading(d, "TWO")
	banner(d, "", "Next")
	heading(d, "THREE")
	bullet(d, "b")
	closeSection(d)
	got := d.String()
	wantInOrder(t, got, `<div class="toolbar">`,
		"<details class=\"section\" name=\"sections-1\" open>\n<summary><h2>1. One</h2></summary>\n<div class=\"section-body\" id=\"section-1\">\n", `<td class="ref">1.1</td>`, "</table>\n</div>\n</details>\n",
		"<details class=\"section\" name=\"sections-1\">\n<summary><h2>2. Two</h2>", "</div>\n</details>\n</section>\n<h1>Next</h1>\n",
		"<details class=\"section\" name=\"sections-2\" open>\n<summary><h2>3. Three</h2>", `<td class="ref">3.1</td>`)
	if len(d.blocks) != 2 || len(d.blocks[0].entries) != 2 || len(d.blocks[1].entries) != 1 {
		t.Errorf("each report should have a contents of its own: %+v", d.blocks)
	}
	if strings.Count(got, "</details>") != 3 {
		t.Errorf("the sections are not balanced:\n%s", got)
	}

	// A report of several has its number before the section's.
	d = &document{html: true}
	partHeading(d, 2, "web")
	bullet(d, "before any section")
	heading(d, "ONE")
	bullet(d, "a")
	partHeading(d, 3, "db")
	wantInOrder(t, d.String(), `<h1 id="part-2">web</h1>`, `<td class="ref">1</td>`, "2.1. One", `<td class="ref">2.1.1</td>`, "</div>\n</details>\n</section>\n<h1 id=\"part-3\">db</h1>")
	if d.refSection != 0 || d.refPart != 3 {
		t.Error("the numbers do not start again")
	}
	openSection(d, "X", 0)
	if !strings.HasSuffix(d.String(), "<div class=\"section-body\">\n") {
		t.Error("a section with no number has an id")
	}
}

func TestPageTitle(t *testing.T) {
	page := func(write func(d *document)) string {
		d := &document{html: true}
		write(d)
		return written(t, func(out *strings.Builder) error { return writeOut(out, d) })
	}
	if got := page(func(d *document) {}); !strings.Contains(got, "<title>Clavesight report</title>") {
		t.Error("a page with no title of its own is not called Clavesight report")
	}
	got := page(func(d *document) { title(d, "FIRST <X>"); title(d, "SECOND") })
	wantInOrder(t, got, "<title>First &lt;x&gt;</title>", "<h1>First &lt;x&gt;</h1>", "<h1>Second</h1>")
}

func TestMarkdownTables(t *testing.T) {
	md := document{markdown: true}
	wantText(t, "labels", drawn(md, func(d *document) { table(d, 0, [][]string{{"A:", "x"}, {"B:", "y"}}) }), "\n- **A:** x\n- **B:** y\n\n")
	wantText(t, "three columns", drawn(md, func(d *document) { table(d, 0, [][]string{{"A:", "x", "y"}, {"B:"}}) }),
		"\n|  |  |  |\n|---|---|---|\n| A: | x | y |\n| B: |  |  |\n\n")
	wantText(t, "a second cell but no colon", drawn(md, func(d *document) { table(d, 0, [][]string{{"A", "x"}}) }), "\n|  |  |\n|---|---|\n| A | x |\n\n")
	wantText(t, "a named table that looks like labels", drawn(md, func(d *document) { headedTable(d, 0, [][]string{{"N:", "V"}, {"A:", "x"}}) }),
		"\n| N: | V |\n|---|---|\n| A: | x |\n\n")
	wantText(t, "a label", drawn(md, func(d *document) { label(d, 2, "Why:") }), "\n**Why:**\n")
	wantText(t, "a line", drawn(md, func(d *document) { line(d, 2, "x "+markVerdict(levelBad, "no")) }), "\nx ❌ **no**\n")
	wantText(t, "a banner", drawn(md, func(d *document) { banner(d, "NO", "Yes") }), "\n# Yes\n\n")
	wantText(t, "no rows", drawn(md, func(d *document) { briefTable(d, 2, []string{"N"}, nil, nil) }), "\n(none found)\n")
	wantText(t, "no rows in text", drawn(document{}, func(d *document) { briefTable(d, 2, []string{"N"}, nil, nil) }), "  (none found)\n")
}

func TestMarkdownContents(t *testing.T) {
	d := &document{markdown: true, contents: true, contentsAt: -1}
	title(d, "NOTES")
	mdHeading(d, 1, "Part")
	heading(d, "NOTES")
	mdHeading(d, 3, "Not a section")
	heading(d, "A-B_C 2")
	text := written(t, func(out *strings.Builder) error { return writeOut(out, d) })
	wantInOrder(t, text, "# Notes\n", "# Part\n\n**Contents**\n\n- [Notes](#notes-1)\n- [A-b_c 2](#a-b_c-2)\n\n## Notes\n", "### Not a section\n", "## A-b_c 2\n")
	wantNone(t, text, "[Not a section]", "\n\n\n")

	// One section needs no contents, nor does a document that asks for none.
	one := &document{markdown: true, contents: true, contentsAt: -1}
	heading(one, "ONE")
	none := &document{markdown: true}
	heading(none, "ONE")
	heading(none, "TWO")
	for _, d := range []*document{one, none, {markdown: true, contents: true, contentsAt: -1}} {
		wantNone(t, written(t, func(out *strings.Builder) error { return writeOut(out, d) }), "Contents")
	}
	if len(none.sections) != 0 {
		t.Error("the sections are remembered for a contents that is not wanted")
	}
}

// Blank lines are taken out of Markdown only: plain text keeps its own.
func TestBlankLinesInText(t *testing.T) {
	d := &document{}
	d.WriteString("a\n\n\nb\n")
	wantText(t, "text", written(t, func(out *strings.Builder) error { return writeOut(out, d) }), "a\n\n\nb\n")
	d.markdown = true
	wantText(t, "Markdown", written(t, func(out *strings.Builder) error { return writeOut(out, d) }), "a\n\nb\n")
	atRealWidth(t)
	long := strings.Repeat("word ", 40) + "end"
	d = &document{markdown: true}
	d.WriteString(long)
	wantText(t, "a long line of Markdown", written(t, func(out *strings.Builder) error { return writeOut(out, d) }), long)
}

func TestVerdictMarks(t *testing.T) {
	good := markVerdict(levelGood, "yes")
	for name, c := range map[string]struct{ in, text, markdown, html string }{
		"alone":            {good, "yes", "✅ yes", `<span class="good">yes</span>`},
		"between":          {"a " + good + " b", "a yes b", "a ✅ yes b", `a <span class="good">yes</span> b`},
		"unknown level":    {markVerdict("<odd>", "word"), "word", "word", "word"},
		"no split":         {verdictStart + "word" + verdictEnd + " b", "word", "word", "word"},
		"no end":           {"a" + verdictStart + "good" + verdictSplit + "b", "agoodb", "agoodb", "agoodb"},
		"start alone":      {"a" + verdictStart + "b", "ab", "ab", "ab"},
		"escaped verdicts": {markVerdict(levelBad, "<*x*>"), "<*x*>", `❌ **\<\*x\*\>**`, `<span class="bad">&lt;*x*&gt;</span>`},
		"nothing":          {"", "", "", ""},
	} {
		if got := printable(plainVerdicts(c.in)); got != c.text {
			t.Errorf("%s: text %q, want %q", name, got, c.text)
		}
		if got := printable(markdownVerdicts(c.in)); got != c.markdown {
			t.Errorf("%s: Markdown %q, want %q", name, got, c.markdown)
		}
		if got := printable(htmlText(c.in)); got != c.html {
			t.Errorf("%s: HTML %q, want %q", name, got, c.html)
		}
	}
	for _, level := range []string{levelGood, levelFair, levelBad, levelUnknown} {
		if got := htmlText(markVerdict(level, "w")); got != `<span class="`+level+`">w</span>` {
			t.Errorf("%s is drawn %q", level, got)
		}
	}
}

func TestClassWords(t *testing.T) {
	plain := func(got string) string { return plainVerdicts(got) }
	for want, got := range map[string]string{
		"not assessed":              notAssessed(""),
		"not assessed (why)":        notAssessed("why"),
		"compliant (not preferred)": plain(classText(policy.NotPreferred, "")),
		"compliant (old)":           plain(classText(policy.NotPreferred, "old")),
		"compliant":                 plain(classText(policy.Compliant, "")),
		"not covered":               plain(classText(policy.NotCovered, policy.NotCoveredReason)),
		"not covered (X)":           plain(classText(policy.NotCovered, policy.NotCoveredReason+": X")),
		"non-compliant (" + policy.NotCoveredReason + ")": plain(classText(policy.NonCompliant, policy.NotCoveredReason)),
		"none": marked("", "none"),
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if classWord("odd") != "odd" {
		t.Error("a word that is no classification is marked")
	}
	long := judgement.Verdict{Classification: policy.Compliant, Reasons: []judgement.Reason{{Text: "a long reason"}}}
	if got := plain(rootVerdict(long)); got != "compliant" {
		t.Errorf("a sound root says %q", got)
	}
	long.Classification = policy.NonCompliant
	if got := plain(rootVerdict(long)); got != "non-compliant (a long reason)" {
		t.Errorf("a weak root says %q", got)
	}
	if got := policyColumn(judgement.Verdict{}, []string{"x"}); got != "" {
		t.Errorf("something not classified has a verdict: %q", got)
	}
	if got := plain(policyColumn(long, []string{"x", "y"})); got != "non-compliant (a long reason); also allows: x, y" {
		t.Errorf("got %q", got)
	}
}

func TestFindingWords(t *testing.T) {
	for _, c := range []struct{ level, line, readable, marked string }{
		{levelFair, "A (compliant-not-preferred)", "A (compliant; not preferred)", "A (" + markVerdict(levelFair, "compliant") + "; not preferred)"},
		{levelFair, "A (compliant-not-preferred; old)", "A (compliant; old)", "A (" + markVerdict(levelFair, "compliant") + "; old)"},
		{levelFair, "A (other)", "A (other)", "A (other)"},
		{levelGood, "A (P-256) (compliant)", "A (P-256) (compliant)", "A (P-256) (" + markVerdict(levelGood, "compliant") + ")"},
		{levelBad, "A (compliant-not-preferred; x) (compliant)", "A (compliant-not-preferred; x) (compliant)", "A (compliant-not-preferred; x) (compliant)"},
	} {
		readable := readableFinding(c.level, c.line)
		if readable != c.readable {
			t.Errorf("%q reads %q, want %q", c.line, readable, c.readable)
		}
		if got := markFindingVerdict(c.level, readable); got != c.marked {
			t.Errorf("%q is marked %q, want %q", readable, got, c.marked)
		}
	}
}

func TestNotesWith(t *testing.T) {
	own := []string{"a"}
	if got := notesWith(own, nil); strings.Join(got, "") != "a" {
		t.Errorf("got %q", got)
	}
	if got := notesWith(own, &judgement.Report{}); strings.Join(got, "") != "a" {
		t.Errorf("got %q", got)
	}
	if got := notesWith(own, &judgement.Report{Notes: []string{"b"}}); strings.Join(got, "") != "ab" {
		t.Errorf("got %q", got)
	}
}

func TestPolicyText(t *testing.T) {
	for want, info := range map[string]*policyinfo.Info{
		"(none)": nil, "Mine (file)": {Name: "Mine", Source: "file"}, "Mine, version 2 (file)": {Name: "Mine", Version: "2", Source: "file"},
	} {
		if got := policyText(info); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	trust := judgement.NewTrust([]policyinfo.Untrusted{{Name: "ML-KEM-768", Reason: "a"}, {Name: "lattice", Reason: "b"}})
	if got := notTrustedText(trust); !strings.Contains(got, "ML-KEM-768, by the policy file: a") || !strings.Contains(got, "lattice (") || !strings.Contains(got, "), by the policy file: b") {
		t.Errorf("got %q", got)
	}
}

// Findings with nothing in them, and those the policy could not judge.
func TestFindingsSections(t *testing.T) {
	got := drawn(document{}, func(d *document) { writeVerdictFindings(d, nil, nil) })
	wantInOrder(t, got, "COMPLIANT FINDINGS\n", "  (none)\n", "NON-COMPLIANT FINDINGS\n", "  (none)\n")
	wantNone(t, got, "COULD NOT BE JUDGED", "NOT COVERED")
	got = drawn(document{}, func(d *document) {
		writeFindings(d, &judgement.Report{NotJudged: []string{"a"}, NotCovered: []string{"b"}}, []string{"p"})
	})
	wantInOrder(t, got, "  (none found, but the scan had problems", "COULD NOT BE JUDGED\n", "  * a\n", "NOT COVERED BY POLICY\n", "  * b\n")
}

func TestPrintableRemovesOnlyMarks(t *testing.T) {
	in := "a" + string(rune(0xE000)) + string(rune(0xE00A)) + "b" + string(rune(0xE00B)) + string(rune(0xD7FF)) + "é"
	if got, want := printable(in), "ab"+string(rune(0xE00B))+string(rune(0xD7FF))+"é"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestIndents(t *testing.T) {
	for name, c := range map[string]struct {
		state topicState
		want  int
	}{
		"no topic":           {topicState{shift: 2, floor: 9}, 2},
		"nothing written":    {topicState{drawing: true, floor: 9}, 2},
		"in a topic":         {topicState{drawing: true, shift: 2}, 4},
		"under a part of it": {topicState{drawing: true, shift: 2, floor: 4}, 6},
	} {
		if got := c.state.indented(2); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
	got := drawn(document{topic: topicState{section: subject.SectionTLS, drawing: true}}, func(d *document) { drawing{d}.List("Empty", nil) })
	wantText(t, "an empty list in a topic", got, "")
}

func TestHeadingWithoutASentence(t *testing.T) {
	wantText(t, "a section with no sentence", drawn(document{markdown: true}, func(d *document) { section(d, "ODD") }), "\n## Odd\n\n")
	wantText(t, "a list with no sentence", drawn(document{markdown: true}, func(d *document) { writeList(d, "ODD", "", []string{"x"}) }), "\n## Odd\n\n- x\n")
}

func TestWarningOnceAndNotForNone(t *testing.T) {
	defer SetWarning(warning)
	SetWarning(WarningNone)
	for _, kind := range []document{{}, {markdown: true}} {
		if got := drawn(kind, writePlainWarning); got != "" {
			t.Errorf("no warning writes %q", got)
		}
	}
}

func TestTerminalFails(t *testing.T) {
	if n, err := Terminal(fullDisk{}).Write([]byte("x")); err == nil || n != 0 {
		t.Errorf("got %d, %v", n, err)
	}
}

func TestBriefHeading(t *testing.T) {
	b := Brief{Protocol: "TLS", Detail: "after SMTP STARTTLS"}
	if got := b.Heading(); got != "TLS (after SMTP STARTTLS)" {
		t.Errorf("got %q", got)
	}
	b.Client = true
	if got := b.Heading(); got != "TLS client (after SMTP STARTTLS)" {
		t.Errorf("got %q", got)
	}
}
