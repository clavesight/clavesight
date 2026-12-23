package output

// Tests of what the layout helpers do with several reports in one document,
// and with names that come from the machines scanned.

import (
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/httpreport"
	"github.com/clavesight/clavesight/internal/data/report/judgement"
	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/subject"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// written is what a Write function writes.
func written(t *testing.T, write func(out *strings.Builder) error) string {
	t.Helper()
	var out strings.Builder
	if err := write(&out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// webServer is a server with a scan of its HTTP/3 service and of the server
// its redirect points to, so its report has three parts.
func webServer() *netreport.Server {
	server, quic, next := tlsExample(), tlsExample(), tlsExample()
	quic.Target.Host, next.Target.Host = "WEB-01.example", "bücher.example"
	server.QUICScan, server.RedirectScan = quic, next
	server.HTTPS = &httpreport.Report{Requested: "https://web/", RedirectNote: "followed", Problem: "cut off"}
	return server
}

// TestOnePageHasOneToolbar: the parts of a report (HTTP/3, a redirect's
// target) are on one page, which has one search box, found by its id. The
// warning is said once in every format.
func TestOnePageHasOneToolbar(t *testing.T) {
	page := written(t, func(out *strings.Builder) error { return WriteHTML(list.All(), out, webServer()) })
	for _, once := range []string{`id="page-search"`, `id="showall"`, `class="warning"`} {
		if n := strings.Count(page, once); n != 1 {
			t.Errorf("the page has %s %d times, want once", once, n)
		}
	}
	for name, text := range map[string]string{
		"text":     written(t, func(out *strings.Builder) error { return WriteText(list.All(), out, webServer()) }),
		"Markdown": written(t, func(out *strings.Builder) error { return WriteMarkdown(list.All(), out, webServer()) }),
	} {
		if n := strings.Count(text, "Share with care."); n != 1 {
			t.Errorf("%s: the warning is there %d times, want once", name, n)
		}
	}
}

// TestNamesKeepTheirCapitals: a Markdown heading that is a name, such as a
// Windows machine's, is written as the name is.
func TestNamesKeepTheirCapitals(t *testing.T) {
	report := readinessReport()
	report.Machines[0].Name = "WIN-T2OBFC8G3P8"
	text := written(t, func(out *strings.Builder) error { return WriteReadinessMarkdown(list.All(), out, report) })
	if !strings.Contains(text, "### WIN-T2OBFC8G3P8 (Debian 13)") {
		t.Errorf("the machine's name was changed:\n%s", text)
	}

	doc := &document{markdown: true}
	partHeading(doc, 1, "ÉCOLE")
	doc.topic = topicState{section: subject.SectionTLS, drawing: true}
	heading(doc, "SOFTWARE")
	subheading(doc, "DTLS 1.3")
	for _, want := range []string{"# ÉCOLE\n", "### Software\n", "#### DTLS 1.3\n"} {
		if !strings.Contains(doc.String(), want) {
			t.Errorf("no heading %q in:\n%s", want, doc.String())
		}
	}
}

// TestBannerFrame: the frame of a banner is as wide as its title, whatever
// letters the title has.
func TestBannerFrame(t *testing.T) {
	doc := &document{}
	banner(doc, "BÜCHER.EXAMPLE", "")
	lines := strings.Split(strings.Trim(doc.String(), "\n"), "\n")
	if len(lines) != 3 || width(lines[0]) != width(lines[1]) || width(lines[2]) != width(lines[1]) {
		t.Errorf("the frame does not fit:\n%s", doc.String())
	}
}

// TestNamesStayOnTheirLine: a Linux file name can hold a line break, which
// must not let it write a line of the text report.
func TestNamesStayOnTheirLine(t *testing.T) {
	const name = "/etc/a\nKey exchange: PQ only"
	doc := &document{}
	heading(doc, name)
	subheading(doc, name)
	banner(doc, name, name)
	note(doc, name)
	label(doc, 2, name)
	line(doc, 2, name)
	doc.topic = topicState{section: subject.SectionTLS, drawing: true}
	heading(doc, name)
	subheading(doc, name)
	if strings.Contains(doc.String(), "\nKey exchange") {
		t.Errorf("a name wrote a line of its own:\n%s", doc.String())
	}
}

// TestNotReadyBoxIsAsBadAsItsWorst: a server that takes connections with no
// encryption is red in its row, and makes the total red too.
func TestNotReadyBoxIsAsBadAsItsWorst(t *testing.T) {
	for state, want := range map[string]string{
		judgement.EncryptionOptional: "no", judgement.NoPQ: "no", judgement.ClassicalPreferred: "partly",
	} {
		items := []estate.Item{
			{Summary: judgement.Summary{KeyExchange: judgement.Line{State: judgement.ClassicalPreferred}, Status: judgement.Line{State: judgement.KeyExchangeNotReady}}},
			{Summary: judgement.Summary{KeyExchange: judgement.Line{State: state}, Status: judgement.Line{State: judgement.KeyExchangeNotReady}}},
		}
		for _, box := range pageSection("Servers", "", "", "", "S", items).Overall {
			if box.Word == judgement.KeyExchangeNotReady && (box.Class != want || box.Count != 2) {
				t.Errorf("%s: the box is %q (%d), want %q (2)", state, box.Class, box.Count, want)
			}
		}
	}
}

// TestLibraryPart: what a file is goes by its name, on whichever system the
// report is read, not by the folder it is in.
func TestLibraryPart(t *testing.T) {
	for path, want := range map[string]bool{
		"/usr/lib/libssl.so": true, "/usr/lib/libssl.so.3": true, `C:\Windows\System32\ncrypt.DLL`: true, "/opt/lib/libssl.3.dylib": true,
		`C:\my.software\nginx.exe`: false, "/opt/app.source/run": false, "/usr/bin/app.sorted": false, "/usr/sbin/sshd": false,
	} {
		if got := isLibraryPart(hostPart(path)); got != want {
			t.Errorf("isLibraryPart(%q) = %v, want %v", path, got, want)
		}
	}
}

// TestShortenedListsNameTheLast: "... and 1 more" takes the place of the one
// line it leaves out, so the line itself is shown.
func TestShortenedListsNameTheLast(t *testing.T) {
	lines := []string{"1", "2", "3", "4", "5", "6"}
	if got := firstFewCertificates(lines); len(got) != 6 || got[5] != "6" {
		t.Errorf("six certificates: %q", got)
	}
	got := firstFewCertificates(append(lines, "7"))
	if len(got) != 6 || !strings.HasPrefix(got[5], "... and 2 more certificates") {
		t.Errorf("seven certificates: %q", got)
	}
}

// TestWindowsPathsWrapAtFolders: a long Windows path wraps after a folder,
// as a Linux one does.
func TestWindowsPathsWrapAtFolders(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Program Files\Git`:         `C:\<wbr>Program Files\<wbr>Git`,
		`C:\Data\`:                     `C:\<wbr>Data\`,
		`O=VeriSign\, Inc.,CN=a\+b\=c`: `O=VeriSign\, Inc.,CN=a\+b\=c`, // escapes, not folders
	} {
		if got := breakable(in); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func hostPart(path string) hostreport.PQPart { return hostreport.PQPart{Path: path} }
