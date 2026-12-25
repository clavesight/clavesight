package output

// Tests of the parts of the host report that depend on what the scan could
// see: who uses a file, how complete that is, copies, and what was searched.

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/httpreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

func hostText(t *testing.T, report *hostreport.Report) string {
	t.Helper()
	return written(t, func(out *strings.Builder) error { return WriteHostText(list.All(), out, report) })
}

func TestTableTitles(t *testing.T) {
	const libraries = 0
	for _, c := range []struct {
		group, ready, answered, listed, shared, only int
		want                                         string
	}{
		{libraries, 1, 2, 0, 0, 0, "T (1 of 2 ready)"},
		{libraries, 0, 0, 3, 0, 0, "T (3 with no post-quantum effect seen)"},
		{libraries, 1, 2, 3, 0, 0, "T (1 of 2 ready, 3 more with no post-quantum effect seen)"},
		{libraries, 0, 0, 0, 4, 0, "T (4, answered by the Java they run on)"},
		{libraries, 1, 2, 0, 4, 0, "T (1 of 2 ready, 4 more, answered by the Java they run on)"},
		{libraries, 0, 0, 3, 4, 0, "T (3 with no post-quantum effect seen, 4 more, answered by the Java they run on)"},
		{settingGroup, 0, 2, 0, 0, 0, "T (2 holding back post-quantum key exchange)"},
		{settingGroup, 0, 0, 3, 0, 0, "T (3 with no effect seen)"},
		{settingGroup, 0, 2, 3, 0, 0, "T (2 holding back post-quantum key exchange, 3 with no effect seen)"},
		{settingGroup, 0, 2, 3, 0, 1, "T (2 holding back post-quantum key exchange, 3 with no effect seen, 1 allowing post-quantum key exchange only)"},
		{settingGroup, 0, 0, 0, 0, 1, "T (0 holding back post-quantum key exchange, 1 allowing post-quantum key exchange only)"},
	} {
		if got := tableTitle(c.group, "T", c.ready, c.answered, c.listed, c.shared, c.only); got != c.want {
			t.Errorf("got  %q\nwant %q", got, c.want)
		}
	}
}

func TestAddBeforeFix(t *testing.T) {
	for _, c := range []struct{ reason, want string }{
		{"", "New."}, {"Old", "Old. New."}, {"Old.", "Old. New."}, {"Old. To fix: do it", "Old. New. To fix: do it"},
	} {
		if got := addBeforeFix(c.reason, "New."); got != c.want {
			t.Errorf("%q: got %q, want %q", c.reason, got, c.want)
		}
	}
}

func TestUsedByUnusedLibrary(t *testing.T) {
	whole := &hostreport.DiskSearch{WholeDisk: true, LinkFiles: 5}
	for name, c := range map[string]struct {
		path, use string
		search    *hostreport.DiskSearch
		want      string
	}{
		"linked":               {"/lib/a.so", hostreport.UseLinked, whole, "No running program uses it, but installed software links to it: curl"},
		"not linked":           {"/lib/a.so", hostreport.UseNotSeen, whole, "No running program uses it, and no installed software was found that links to it"},
		"part of the disk":     {"/lib/a.so", hostreport.UseNotSeen, &hostreport.DiskSearch{LinkFiles: 5}, "No running program uses it, and the disk was not fully searched, so installed software may link to it"},
		"no programs searched": {"/lib/a.so", hostreport.UseNotSeen, &hostreport.DiskSearch{WholeDisk: true}, "No running program uses it, and the disk was not fully searched, so installed software may link to it"},
		"no search":            {"/lib/a.so", hostreport.UseNotSeen, nil, "No running program uses it, and the disk was not fully searched, so installed software may link to it"},
		"a program":            {"/bin/a", hostreport.UseNotSeen, whole, "Not running"},
	} {
		part := hostreport.PQPart{Path: c.path, Use: c.use, Programs: []string{"curl"}}
		if got := usedByText(&document{}, &hostreport.Report{DiskSearch: c.search}, part); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func numbers(n int) []int {
	all := []int{}
	for i := range n {
		all = append(all, n-i) // the highest first, to be sorted
	}
	return all
}

func names(n int) []string {
	all := []string{}
	for i := range n {
		all = append(all, "p"+string(rune('a'+i)))
	}
	return all
}

func TestRunningBy(t *testing.T) {
	page, text := &document{html: true}, &document{}
	cell := func(d *document, part hostreport.PQPart) string { return runningByText(d, part) }
	short := hostreport.PQPart{Programs: names(5), Ports: []int{443, 25}}
	if got := cell(page, short); got != "pa, pb, pc, pd, pe; listening on 443, 25" {
		t.Errorf("a short list is changed: %q", got)
	}
	if got := cell(page, hostreport.PQPart{Programs: names(2)}); got != "pa, pb" {
		t.Errorf("no ports: %q", got)
	}
	if got := cell(page, hostreport.PQPart{Ports: []int{443}}); strings.Contains(got, popupStart) || got != (hostreport.PQPart{Ports: []int{443}}).UsedBy() {
		t.Errorf("no programs: %q", got)
	}
	// Few programs with many ports: only the ports are behind a button.
	got := cell(page, hostreport.PQPart{Programs: names(2), Ports: numbers(hostreport.MaxPorts + 1)})
	if want := "pa, pb; listening on " + popupStart + "9 ports" + popupSplit + "1" + popupSplit + "2" + popupSplit; !strings.HasPrefix(got, want) {
		t.Errorf("many ports: %q", got)
	}
	// Eight ports are written out.
	if got := cell(page, hostreport.PQPart{Programs: names(2), Ports: numbers(hostreport.MaxPorts)}); strings.Contains(got, popupStart) {
		t.Errorf("eight ports have a button: %q", got)
	}
	// Many of both share a button; text cuts both short.
	both := hostreport.PQPart{Programs: names(6), Ports: numbers(9)}
	if got := cell(page, both); !strings.HasPrefix(got, popupStart+"6 programs, 9 ports"+popupSplit+popupHead+"Programs:") {
		t.Errorf("many of both: %q", got)
	}
	if got := cell(text, both); got != both.UsedBy() {
		t.Errorf("text: %q", got)
	}
	// With each program's own ports, many ports make a button of few programs.
	own := func(ports int) hostreport.PQPart {
		return hostreport.PQPart{Programs: names(2), ProgramPorts: []hostreport.ProgramPorts{{Program: "pa", Ports: numbers(ports), UDPPorts: []int{53, 53}}}}
	}
	if got := cell(page, own(2)); got != "pa (1, 2, UDP 53), pb" {
		t.Errorf("got %q", got)
	}
	if got := cell(page, own(8)); !strings.HasPrefix(got, popupStart+"2 programs"+popupSplit+"pa (1, 2, 3") {
		t.Errorf("got %q", got)
	}
}

func TestSortedLists(t *testing.T) {
	if got := sortedInts([]int{3, 1, 3, 2}); len(got) != 3 || got[0] != 1 || got[2] != 3 {
		t.Errorf("got %v", got)
	}
	if got := uniqueSorted([]string{"b", "a", "b"}); strings.Join(got, "") != "ab" {
		t.Errorf("got %v", got)
	}
}

func TestInUseNotes(t *testing.T) {
	note := func(running hostreport.RunningPrograms) string {
		return drawn(document{}, func(d *document) { writeInUseNote(d, &hostreport.Report{Running: &running}) })
	}
	wantInOrder(t, note(hostreport.RunningPrograms{Complete: true, Seen: 1}), "covers all 1 process that")
	got := note(hostreport.RunningPrograms{Seen: 3, Hidden: 2, Protected: 4, DebugPrivilegeOff: true})
	wantInOrder(t, got, "covers only 3 of the 9 processes", "refused Clavesight the other 6", "Scan again with --debug-privilege")
	wantNone(t, got, "Scan as root", "in containers")
	got = note(hostreport.RunningPrograms{Seen: 3, Hidden: 2, Containers: 1})
	wantInOrder(t, got, "covers only 3 of the 5 processes", "look into the other 2", "Scan as root or administrator", "Note: 1 process in containers or sandboxes was not looked into.")
}

func TestCopiesOfAFile(t *testing.T) {
	page, text := &document{html: true}, &document{}
	group := hostreport.PartGroup{PQPart: hostreport.PQPart{Path: "/a", In: "image x"}}
	for _, d := range []*document{page, text} {
		if got := placeText(d, group); got != "[image x] /a" {
			t.Errorf("a file on its own: %q", got)
		}
	}
	group.Others = []string{"/b"}
	button := "/a " + popupStart + "1 more copy" + popupSplit + "/b" + popupEnd
	if got := placeText(page, group); got != "[image x] "+button {
		t.Errorf("one copy: %q", got)
	}
	if got := placeText(text, group); got != "[image x] /a (and 1 more copy)" {
		t.Errorf("one copy in text: %q", got)
	}
	group.OtherNames, group.In = 1, ""
	if got := placeText(page, group); got != button+" (and 1 more name)" {
		t.Errorf("one name: %q", got)
	}
	group.OtherNames, group.Others = 2, []string{"/b", "/c"}
	if got := placeText(page, group); !strings.Contains(got, "2 more copies") || !strings.HasSuffix(got, " (and 2 more names)") {
		t.Errorf("two of each: %q", got)
	}
}

func TestWhatWasSearched(t *testing.T) {
	d := &hostreport.DiskSearch{Started: []string{"/", "/srv"}, Folders: 10, Files: 20, Seconds: 1.5, FoldersNotRead: 3, NotReadExamples: []string{"/x", "/y"},
		Skipped: []string{"/a", "/c1 (a cache" + cacheSuffix}}
	got := drawn(document{}, func(doc *document) { writeDiskSearch(doc, d) })
	wantInOrder(t, got, "  Searched:      /, /srv (10 folders, 20 files, in 1.5 seconds)\n", "  Ignored:       /a; /c1 (a cache: --include-caches searches it)\n",
		"  Not readable:  3 folders, 0 archives (the JSON report names the first 2 folders)\n")
	d.Skipped, d.NotReadExamples = append(d.Skipped, "/c2 (a cache"+cacheSuffix), nil
	got = drawn(document{}, func(doc *document) { writeDiskSearch(doc, d) })
	wantInOrder(t, got, "/a; 2 caches (`--include-caches` searches them)\n", "3 folders, 0 archives\n")
	if got := drawn(document{}, func(doc *document) { writeDiskSearch(doc, nil) }); got != "" {
		t.Errorf("a report with no search says %q", got)
	}
}

func TestMachineFacts(t *testing.T) {
	machine := hostreport.Machine{HostName: "web01", MachineID: "abc", MachineIDSource: "/etc/machine-id", Addresses: []string{"10.0.0.5", "172.17.0.1"}, InternalAddresses: []string{"172.17.0.1"}}
	wantInOrder(t, hostText(t, &hostreport.Report{Machine: machine}), "Machine ID:     abc (from /etc/machine-id)\n", "10.0.0.5, 172.17.0.1 (inside this machine)\n")
	machine.MachineIDSource = ""
	wantInOrder(t, hostText(t, &hostreport.Report{Machine: machine}), "Machine ID:     abc\n")
	machine.MachineID, machine.MachineIDSource = "", "/etc/machine-id"
	wantNone(t, hostText(t, &hostreport.Report{Machine: machine}), "Machine ID", "(from ")
}

// Findings that no section shows, and libraries not counted, at the end.
func TestOtherFindings(t *testing.T) {
	report := &hostreport.Report{Verdicts: &judgement.Report{NonCompliant: []string{"Oddity: a", "Shown: b", "Shown: b2 (why)", "Shown: b: more"}, NotJudged: []string{"Oddity: c"}, NotCovered: []string{"Oddity: d"}}}
	got := drawn(document{subjects: list.All()}, func(d *document) { writeOtherFindings(d, report, []string{"Shown: b", "Shown: b2"}) })
	wantInOrder(t, got, "OTHER NON-COMPLIANT FINDINGS\n", "  * Oddity: a\n", "COULD NOT BE JUDGED\n", "  * Oddity: c\n", "NOT COVERED BY POLICY\n", "  * Oddity: d\n")
	wantNone(t, got, "Shown:")

	// A finding a subject shows itself is left out, whichever kind it is.
	shown := 0
	set := list.All()
	check := func(s any) {
		if shows, ok := s.(subject.Showing); ok {
			for _, start := range shows.Shown().Starts {
				shown++
				if !shownInItsSection(set, start+" x") {
					t.Errorf("%q is not found to be shown", start)
				}
			}
			for _, part := range shows.Shown().Contains {
				shown++
				if !shownInItsSection(set, "x"+part+"x") {
					t.Errorf("%q is not found to be shown", part)
				}
			}
		}
	}
	for _, s := range set.Hosts {
		check(s)
	}
	for _, f := range set.Finders {
		check(f)
	}
	if shown == 0 || shownInItsSection(set, "Oddity: a") {
		t.Error("no subject shows a finding, or all of them are shown")
	}
}

func TestOtherLibrariesBestFirst(t *testing.T) {
	row := func(name, level, path string) []string { return []string{name, "", markVerdict(level, "v"), path} }
	others := [][]string{row("bad", levelBad, "/b"), row("good", levelGood, "/g"+notFromPackageMark), row("fair", levelFair, "/f")}
	got := drawn(document{}, func(d *document) { writeOtherLibraries(d, others) })
	wantInOrder(t, got, "OTHER CRYPTOGRAPHY LIBRARIES", "\n  good", "\n  fair", "\n  bad", notFromPackageLine)
	if got := drawn(document{html: true}, func(d *document) { notFromPackageNote(d) }); got != "" {
		t.Errorf("a web page has the note: %q", got)
	}
}

// The tables of a section have a blank line between them, in plain text only,
// and a report with no readiness answers draws none.
func TestSoftwareTablesApart(t *testing.T) {
	sw := &software{rows: []softwareRow{
		{hostreport.ReadyYes, 0, []string{"lib", "TLS", "ready", "", "", "", "/l"}, ""},
		{hostreport.ReadyYes, 1, []string{"prog", "TLS", "ready", "", "", "", "/p"}, ""},
	}}
	draw := func(kind document) string {
		return drawn(kind, func(d *document) { sw.write(d, &hostreport.Report{}, subject.SectionTLS) })
	}
	wantInOrder(t, draw(document{}), "/l\n\n  Programs (1 of 1 ready)\n")
	if got := draw(document{}); strings.Contains(got, "\n\n  Libraries") {
		t.Errorf("a blank line before the first table:\n%s", got)
	}
	for _, kind := range []document{{html: true}, {markdown: true}} {
		if got := draw(kind); strings.Contains(got, "\n\n\n\n### Programs") || strings.Contains(got, "</table>\n\n") {
			t.Errorf("a blank line meant for plain text:\n%s", got)
		}
	}
	if got := drawn(document{}, func(d *document) {
		(&software{}).write(d, &hostreport.Report{Running: &hostreport.RunningPrograms{}}, subject.SectionTLS)
	}); got != "" {
		t.Errorf("no software writes %q", got)
	}
	if hasRow(&hostreport.Report{}, "/l") {
		t.Error("a report with no readiness answers has a row")
	}
}

func TestPopups(t *testing.T) {
	page := &document{html: true}
	for name, got := range map[string]string{
		"nothing": popupList(page, "l", nil, true, "plain"), "a short list": popupList(page, "l", names(popupMin), false, "plain"),
		"text": popupList(&document{}, "l", names(9), true, "plain"),
	} {
		if got != "plain" {
			t.Errorf("%s has a button: %q", name, got)
		}
	}
	marked := "x " + popupList(page, "a<b", []string{popupHead + "One:", "p<q", popupHead + "Two:", "r"}, true, "") + " y " + popupList(page, "z", []string{"s"}, true, "")
	want := `x <button type="button" class="more" popovertarget="list-1" aria-label="Show: a&lt;b" title="Show: a&lt;b">&#8801; a&lt;b</button>` +
		`<div popover id="list-1" class="popup"><h3>a&lt;b</h3><h4>One:</h4><ul><li>p&lt;q</li></ul><h4>Two:</h4><ul><li>r</li></ul>` +
		`<button type="button" class="close" popovertarget="list-1" popovertargetaction="hide">Close</button></div> y `
	got := numberPopups(htmlText(marked))
	if !strings.HasPrefix(got, want) || !strings.Contains(got, `<div popover id="list-2" class="popup"><h3>z</h3><ul><li>s</li></ul><button`) {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := printable(htmlText("a" + popupStart + "<b>")); got != "a&lt;b&gt;" {
		t.Errorf("a mark with no end: %q", got)
	}
	if got := printable(htmlText("a" + helpStart + "<b>")); got != "a&lt;b&gt;" {
		t.Errorf("a help mark with no end: %q", got)
	}
}

func TestHelpNamesItsMessage(t *testing.T) {
	if got := htmlText("x" + notFromPackageMark); !strings.Contains(got, `aria-label="Explain:  (not from a package)"`) {
		t.Errorf("the button does not name its message: %s", got)
	}
	got := htmlCellIn("Supports ML-KEM", true)
	if !strings.Contains(got, `aria-label="Explain: this message"`) || strings.Contains(got, `<span class="prose">`) {
		t.Errorf("a whole cell explained: %s", got)
	}
}

func TestHTTPSRequestRows(t *testing.T) {
	text := func(server *netreport.Server) string {
		return drawn(document{subjects: list.All()}, func(d *document) { writeReport(d, server) })
	}
	got := text(&netreport.Server{HTTPS: &httpreport.Report{Requested: "https://a/", RedirectNote: "not followed", HTTP3: "h3=:443", Problem: "cut off"}})
	wantInOrder(t, got, "HTTPS REQUEST\n", "Requested:  https://a/\n", "Answer:     (none)\n", "Redirect:   not followed\n", "HTTP/3:     advertised (h3=:443)\n", "Problem:    cut off\n")
	wantNone(t, got, "Redirects to:")
	got = text(&netreport.Server{HTTPS: &httpreport.Report{Status: "200 OK"}})
	wantInOrder(t, got, "Answer:     200 OK\n")
	wantNone(t, got, "HTTP/3:", "Problem:", "Redirect:")
	wantInOrder(t, text(&netreport.Server{HTTPSNote: "an unusual port"}), "HTTPS REQUEST\n", "Not made:  an unusual port\n")
	wantNone(t, text(&netreport.Server{}), "HTTPS REQUEST")

	// Only the first of the two reports points to the other.
	server := tlsExample()
	server.QUICScan = tlsExample()
	if n := strings.Count(text(server), "(a service of its own: see the QUIC report below)"); n != 1 {
		t.Errorf("the HTTP/3 line is there %d times, want 1", n)
	}
}

// A client that was not read past STARTTLS: what was said, then the problems.
func TestClientConversation(t *testing.T) {
	client := baseClientReport()
	client.StartTLS, client.StartTLSTranscript, client.Problems = "smtp", []string{"client: EHLO x", "server: 250 ok"}, []string{"it hung up"}
	client.Verdicts = nil
	got := written(t, func(out *strings.Builder) error { return WriteClientText(list.All(), out, client) })
	wantInOrder(t, got, "Policy:        (none)\n", "CONVERSATION BEFORE TLS (SMTP)\n", "  client: EHLO x\n  server: 250 ok\n", "PROBLEMS\n", "  * it hung up\n")
	client.StartTLSTranscript = nil
	wantNone(t, written(t, func(out *strings.Builder) error { return WriteClientText(list.All(), out, client) }), "CONVERSATION")
}
