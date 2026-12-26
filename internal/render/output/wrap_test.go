package output

import (
	"math"
	"os"
	"slices"
	"strings"
	"testing"
)

// The other tests of this package are about what a report says, so they see
// it unwrapped. The tests here set the real width back.
func TestMain(m *testing.M) {
	lineWidth = math.MaxInt32
	os.Exit(m.Run())
}

func atRealWidth(t testing.TB) {
	lineWidth = 105
	t.Cleanup(func() { lineWidth = math.MaxInt32 })
}

// plain gives a table as the text report shows it.
func plain(rows [][]string, headed bool, brief func([]string) bool) string {
	text := &document{}
	plainTable(text, 2, rows, headed, brief)
	return text.String()
}

func TestNarrowTableIsUnchanged(t *testing.T) {
	atRealWidth(t)
	got := plain([][]string{{"VERSION", "OFFERED"}, {"TLS 1.3", "yes"}}, true, nil)
	want := "  VERSION  OFFERED\n  TLS 1.3  yes\n"
	if got != want {
		t.Errorf("got:\n%s", got)
	}
}

// A table too wide for columns: the names and short columns on a line, the
// rest underneath, and only the main line for a row that needs no more.
func TestWideTable(t *testing.T) {
	atRealWidth(t)
	long := strings.Repeat("program, ", 12) + "last"
	path := "/a/" + strings.Repeat("long", 30) + "/file"
	got := plain([][]string{
		{"NAME", "POST-QUANTUM", verdictColumn, "IN USE BY", "PATH"},
		{"Library one", "not ready", "non-compliant; also allows: " + strings.Repeat("a weakness, ", 8) + "more", long, "/usr/lib/x86_64/libone.so"},
		{"Library two", "ready", "compliant", long, "/usr/lib/x86_64/libtwo.so"},
		{path, "not ready", "non-compliant (end of life)", "", ""},
	}, true, func(row []string) bool { return row[1] == "ready" })
	want := `  NAME                                                POST-QUANTUM  POLICY COMPLIANCE
  Library one                                         not ready     non-compliant
      Policy compliance:  also allows: a weakness, a weakness, a weakness, a weakness, a weakness, a
                          weakness, a weakness, a weakness, more
      In use by:          program, program, program, program, program, program, program, program,
                          program, program, program, program, last
      Path:               /usr/lib/x86_64/libone.so
  Library two                                         ready         compliant
  ` + path + `
                                                      not ready     non-compliant (end of life)
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestShortDetailsShareALine(t *testing.T) {
	atRealWidth(t)
	got := plain([][]string{
		{"PATH", "SUBJECT", "ISSUER"},
		{"/etc/pki/" + strings.Repeat("x", 80) + ".pem", "A root certificate authority", "Another one, further up"},
	}, true, nil)
	if want := "      Subject: A root certificate authority   Issuer: Another one, further up\n"; !strings.Contains(got, want) {
		t.Errorf("got:\n%s", got)
	}
}

func TestWrapLines(t *testing.T) {
	atRealWidth(t)
	words := strings.Repeat("word ", 30)
	for line, hang := range map[string]string{
		"  " + words:             "  ",
		"  * " + words:           "    ",
		"  Ignored:    " + words: "              ",
	} {
		got := strings.Split(wrapLines(line), "\n")
		if len(got) < 2 || !strings.HasPrefix(got[1], hang+"word") {
			t.Errorf("%q wrapped to %q", line, got)
		}
		if !slices.Equal(strings.Fields(line), strings.Fields(strings.Join(got, " "))) {
			t.Errorf("%q lost or changed words: %q", line, got)
		}
		for _, l := range got {
			if width(l) > lineWidth {
				t.Errorf("too wide: %q", l)
			}
		}
	}
}

// Wrapping must end, and keep every word, whatever a scanned machine sends.
func FuzzWrapLines(f *testing.F) {
	f.Add("  * a finding with several words in it, and then some more of them")
	f.Add("Label:      " + strings.Repeat("y", 200) + " z")
	f.Add("      " + strings.Repeat("é ", 100))
	f.Fuzz(func(t *testing.T, text string) {
		atRealWidth(t)
		text = oneLine(text)
		got := wrapLines(text)
		if !slices.Equal(strings.Fields(text), strings.Fields(got)) {
			t.Errorf("%q became %q", text, got)
		}
	})
}

// Every word of every cell is in a wide table, however it is laid out.
func FuzzWideTable(f *testing.F) {
	f.Add("a name", "not ready", "a much longer reason "+strings.Repeat("why ", 30), "compliant; also allows: x")
	f.Add(strings.Repeat("n", 300), "", "b  c", "non-compliant (old)")
	f.Fuzz(func(t *testing.T, a, b, c, d string) {
		atRealWidth(t)
		row := []string{oneLine(a), oneLine(b), oneLine(c), oneLine(d)}
		for _, headed := range []bool{true, false} {
			rows := [][]string{row}
			if headed {
				rows = [][]string{{"NAME", "ANSWER", "REASON", verdictColumn}, row}
			}
			got := plain(rows, headed, nil)
			for _, cell := range row {
				for _, word := range strings.Fields(cell) {
					// The verdict's punctuation is dropped where it is split.
					if !strings.Contains(got, strings.Trim(word, ";")) {
						t.Errorf("headed %v: %q is missing from %q (row %q)", headed, word, got, row)
					}
				}
			}
		}
	})
}
