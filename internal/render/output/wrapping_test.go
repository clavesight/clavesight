package output

// More tests of the plain text layout (wrap.go): the edges, where a line or a
// table just fits or just does not.

import (
	"strings"
	"testing"
)

func atWidth(t *testing.T, columns int) {
	old := lineWidth
	lineWidth = columns
	t.Cleanup(func() { lineWidth = old })
}

func TestWrapEdges(t *testing.T) {
	atWidth(t, 20)
	for in, want := range map[string]string{
		"exactly twenty chars":            "exactly twenty chars",
		"exactly twenty-1 chars":          "exactly twenty-1\nchars",
		"  indented words that go on":     "  indented words\n  that go on",
		"  * a bullet that goes on":       "  * a bullet that\n    goes on",
		"A label: a value that goes on":   "A label: a value\n         that goes\n         on",
		"not a label:value that goes on":  "not a label:value\nthat goes on",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaa b": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nb",
		"b aaaaaaaaaaaaaaaaaaaaaaaaaaaaa": "b\naaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"  aaaaaaaaaaaaaaaaaaaaaaaaaaaaa": "  aaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"trailing spaces are kept     ":   "trailing spaces are\nkept     ",
		"aaaaaaaaaaaaaaaaaaaa      ":      "aaaaaaaaaaaaaaaaaaaa      ",
		"éééééééééé éééé éééé":            "éééééééééé éééé éééé",
	} {
		if got := wrapLines(in); got != want {
			t.Errorf("%q wraps to\n%q, want\n%q", in, got, want)
		}
	}
	// A hanging indent is never a place to break.
	if got := strings.Join(wrap("one two three four five six", "        "), "\n"); got != "one two three four\n        five six" {
		t.Errorf("got %q", got)
	}
	if got := strings.Join(wrap("one aaaaaaaaaaaaaaaaaaaa b", "      "), "\n"); got != "one\n      aaaaaaaaaaaaaaaaaaaa\n      b" {
		t.Errorf("got %q", got)
	}
}

// Where only the last column is too wide, the columns stay lined up.
func TestLastColumnWraps(t *testing.T) {
	atWidth(t, 45)
	got := plain([][]string{{"NAME", "WHY"}, {"one", "a reason that is a good deal too long for a line"}, {"seven77", "x"}, {"none"}}, true, nil)
	want := "  NAME     WHY\n  one      a reason that is a good deal too\n           long for a line\n  seven77  x\n  none\n"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	// One column has nothing before it to line up with.
	if got := plain([][]string{{"one cell that is a good deal too long for a line"}}, false, nil); wrapLines(got) != "  one cell that is a good deal too long for a\n  line\n" {
		t.Errorf("got:\n%s", got)
	}
}

// A table of records with no names, and with a row shorter than the others.
func TestRecordsWithoutNames(t *testing.T) {
	atWidth(t, 45)
	long := "a value that is too long for the main line of it"
	got := plain([][]string{{"one", long, "yes", long}, {"two"}, {}}, false, nil)
	want := "  one  yes\n      a value that is too long for the main\n      line of it\n      a value that is too long for the main\n      line of it\n  two\n\n"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// The names take the room the other columns leave, but no more, and a name
// too long for that has a line of its own.
func TestNamesTakeTheRoomLeft(t *testing.T) {
	atWidth(t, 105)
	long := strings.Repeat("why ", 30) + "end"
	name := func(n int) string { return strings.Repeat("n", n) }
	got := plain([][]string{{"NAME", "OK", "REASON"}, {name(70), "yes", long}, {name(90), "yes", long}, {name(110), "", ""}, {"short", "no", ""}}, true, nil)
	lines := strings.Split(got, "\n")
	if lines[0] != "  "+pad("NAME", 90)+"  OK" {
		t.Errorf("the names' column is not 90 wide: %q", lines[0])
	}
	wantInOrder(t, got, "\n  "+pad(name(70), 90)+"  yes\n", "\n  "+name(90)+"  yes\n", "\n  "+name(110)+"\n  short")

	// Two columns that would each fit alone: the second goes underneath.
	atWidth(t, 45)
	got = plain([][]string{{"N", "A", "B"}, {strings.Repeat("name ", 5) + "x", strings.Repeat("a", 18), strings.Repeat("b", 18)}}, true, nil)
	wantInOrder(t, got, "\n      A", "\n      B")
	for line := range strings.Lines(got) {
		if width(strings.TrimRight(line, "\n")) > 45 {
			t.Errorf("too wide: %q", line)
		}
	}
}

func TestSplitVerdict(t *testing.T) {
	for in, want := range map[string][2]string{
		"compliant": {"compliant", ""}, "compliant (old); also allows: x": {"compliant", "(old); also allows: x"},
		"non-compliant; also allows: x (y)": {"non-compliant", "also allows: x (y)"}, "": {"", ""},
	} {
		if verdict, more := splitVerdict(in); verdict != want[0] || more != want[1] {
			t.Errorf("%q: %q and %q", in, verdict, more)
		}
	}
}
