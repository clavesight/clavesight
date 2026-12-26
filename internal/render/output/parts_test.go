package output

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/softwarereport"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// A web report has its outcome apart from the details behind it: the
// findings are one part, the details another, and the notes and problems a
// third. A report that starts again has parts of its own.
func TestWebReportHasParts(t *testing.T) {
	d := &document{html: true}
	for _, title := range []string{"COMPLIANT FINDINGS", "NON-COMPLIANT FINDINGS", "NOT COVERED BY POLICY", "KEY EXCHANGE", "CERTIFICATES", "NOTES", "PROBLEMS"} {
		heading(d, title)
	}
	banner(d, "", "Another")
	heading(d, "KEY EXCHANGE")
	closePart(d)
	got := d.String()
	wantInOrder(t, got,
		"<section class=\"part outcome\">\n<p class=\"part\">Findings</p>\n<details", "1. Compliant findings", "2. Non-compliant findings", "3. Not covered by policy", "</section>",
		"<section class=\"part\">\n<p class=\"part\">Details</p>\n<details", "4. Key exchange", "5. Certificates", "</section>",
		"<section class=\"part outcome\">\n<p class=\"part\">Notes and problems</p>\n<details", "6. Notes", "7. Problems", "</section>",
		"<h1>Another</h1>", "<p class=\"part\">Details</p>", "8. Key exchange", "</section>")
	if opened, closed := strings.Count(got, "<section"), strings.Count(got, "</section>"); opened != 4 || closed != 4 {
		t.Errorf("%d parts opened and %d closed, want 4 of each", opened, closed)
	}

	// The other formats have no parts.
	for name, plain := range map[string]*document{"text": {}, "Markdown": {markdown: true}} {
		heading(plain, "COMPLIANT FINDINGS")
		if strings.Contains(plain.String(), "section") {
			t.Errorf("%s has a part: %s", name, plain)
		}
	}
}

// A machine's leftover findings come after its details, so they are with the
// notes, and there is no part called Findings.
func TestMachineReportParts(t *testing.T) {
	report := &hostreport.Report{Mode: "host", DiskSearch: &hostreport.DiskSearch{}, Verdicts: &judgement.Report{NotCovered: []string{"Something new: x"}}}
	page := written(t, func(out *strings.Builder) error { return WriteHostHTML(list.All(), out, report) })
	checkHTMLIsSafe(t, page)
	wantInOrder(t, page, `<p class="part">Details</p>`, "What was searched", `<p class="part">Notes and problems</p>`, "Not covered by policy", "Problems")
	wantNone(t, page, `<p class="part">Findings</p>`)
}

// A classical certificate's reason reads on from its verdict, without naming
// the algorithm that the value beside it already names.
func TestClassicalReasonReadsOn(t *testing.T) {
	classical := judgement.Reason{Primitives: []string{"RSA"}, Text: judgement.ClassicalCertificateReason}
	padding := judgement.Reason{Primitives: []string{"PKCS1-v1.5"}, Text: "older"}
	verdict := judgement.Verdict{Classification: judgement.NotPreferred, Reasons: []judgement.Reason{classical, padding}}
	if got, want := plainVerdicts(withVerdict(verdict)), " [compliant (as PQ certs and keys are not yet widely available; PKCS1-v1.5: older)]"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	line := "Host key: Ed25519 (compliant-not-preferred; " + classical.String() + ")"
	text := drawn(document{}, func(d *document) { findingBullet(d, compliantLevel(line), line) })
	wantInOrder(t, text, "* Host key: Ed25519 (compliant, as PQ certs and keys are not yet widely available)")
	page := drawn(document{html: true}, func(d *document) { findingBullet(d, compliantLevel(line), line) })
	wantInOrder(t, page, `(<span class="fair">compliant</span>, as PQ certs`)
}

// Clavesight's own sentences name a heading as it is written in each format.
func TestSentencesNameHeadingsAsWritten(t *testing.T) {
	const sentence = "The IN USE BY column says so; the PATH column too (see PROBLEMS). NOTES and PATH stay."
	const want = "The In use by column says so; the Path column too (see Problems). NOTES and PATH stay."
	if got := namesInSentenceCase(sentence); got != want {
		t.Errorf("got %q", got)
	}
	wantInOrder(t, drawn(document{}, func(d *document) { note(d, sentence) }), sentence)
	wantInOrder(t, drawn(document{html: true}, func(d *document) { note(d, sentence) }), want)
	wantInOrder(t, drawn(document{markdown: true}, func(d *document) { note(d, sentence) }), want)
}

// What is said of an unused library depends on whether the scan could see
// every running program: only then is the library left out of the answer.
func TestUnusedLibraryHelp(t *testing.T) {
	complete, partly := &hostreport.RunningPrograms{Complete: true}, &hostreport.RunningPrograms{}
	sure := htmlCell(capitalise(complete.NoUser() + hostreport.NoLinkedPhrase))
	wantInOrder(t, sure, "This report assumes that the library is unused, and does not count it")
	unsure := htmlCell(capitalise(partly.NoUser() + hostreport.NoLinkedPhrase))
	wantInOrder(t, unsure, "To be safe, the library counts towards")
	wantNone(t, unsure, "does not count it")
	if n := strings.Count(unsure, "popover id="); n != 1 {
		t.Errorf("%d explanations, want 1", n)
	}
}

// The sections of the overview fold away, with the first open, and the answers
// are beside the reasons. An image has no columns for what it is not judged on.
func TestOverviewSections(t *testing.T) {
	page := written(t, func(out *strings.Builder) error { return WriteReadinessHTML(out, fullEstate()) })
	checkHTMLIsSafe(t, page)
	wantInOrder(t, page, `<details class="section" name="overview" open>`, "<h2>Servers (", ">Server<", ">Key exchange<", ">Certificate or host key<", ">PQ readiness<", ">Why<", ">Runs on<",
		`<details class="section" name="overview">`, "<h2>Machines (")
	_, images, found := strings.Cut(page, `<h2>Container images (`)
	images, _, closed := strings.Cut(images, "</details>\n<details class=\"section\"")
	if !found || !closed {
		t.Fatalf("no section of images:\n%s", page)
	}
	wantInOrder(t, images, ">Image<", ">Key exchange<", ">Why<", ">Checked<")
	wantNone(t, images, "Certificate or host key", ">PQ readiness<", ">Runs on<")
	head, body, _ := strings.Cut(images, "</thead>")
	row, _, _ := strings.Cut(body, "\n</tr>")
	if columns, cells := strings.Count(head, "<th>"), strings.Count(row, "\n  <td"); columns != 7 || cells != columns {
		t.Errorf("%d columns and %d cells, want 7 of each:\n%s", columns, cells, row)
	}
}

// The web request is one of the details, so it comes before the notes and
// problems, and once, with one part for the details.
func TestWebRequestIsADetail(t *testing.T) {
	report := tlsExample()
	report.HTTPSNote = "not a web port"
	page := written(t, func(out *strings.Builder) error { return WriteHTML(list.All(), out, report) })
	checkHTMLIsSafe(t, page)
	wantInOrder(t, page, `<p class="part">Details</p>`, "Certificates</h2>", "HTTPS request</h2>", `<p class="part">Notes and problems</p>`, "Problems</h2>")
	if n := strings.Count(page, `<p class="part">Details</p>`); n != 1 {
		t.Errorf("%d parts called Details, want 1", n)
	}
	if n := strings.Count(page, "HTTPS request</h2>"); n != 1 {
		t.Errorf("%d sections on the web request, want 1", n)
	}
}

// A machine's leftover findings follow every one of its details, so each part
// is there once.
func TestMachinePartsAreNotRepeated(t *testing.T) {
	report := &hostreport.Report{Mode: "host", DiskSearch: &hostreport.DiskSearch{},
		// Not used for TLS or SSH, so it is among the other libraries, the last of the details.
		Libraries: []softwarereport.Library{{Name: "Libgcrypt", UpstreamVersion: "1.11.0", Path: "/usr/lib/libgcrypt.so.20"}},
		Verdicts:  &judgement.Report{NonCompliant: []string{"Something new: x"}}}
	page := written(t, func(out *strings.Builder) error { return WriteHostHTML(list.All(), out, report) })
	checkHTMLIsSafe(t, page)
	wantInOrder(t, page, `<p class="part">Details</p>`, "Other cryptography libraries</h2>", `<p class="part">Notes and problems</p>`, "Other non-compliant findings</h2>", "Problems</h2>")
	if n := strings.Count(page, `<p class="part">`); n != 2 {
		t.Errorf("%d parts, want 2", n)
	}
}
