package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/render/output"
)

// write sends one report through a reportWriter and gives what reached
// standard output.
func write(t *testing.T, format, name, report string) string {
	t.Helper()
	return printedBy(t, func() {
		w := newReportWriter(format, name)
		if _, err := io.WriteString(w, report); err != nil {
			t.Error(err)
		}
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	})
}

// atScreen makes the reports think that standard output is the screen (or is
// not) for the rest of the test.
func atScreen(t *testing.T, screen bool) {
	old := onScreen
	onScreen = func() bool { return screen }
	t.Cleanup(func() { onScreen = old })
}

func TestReportToFile(t *testing.T) {
	t.Chdir(t.TempDir())
	atScreen(t, true)

	for _, report := range []string{"first", "second"} {
		if printed := write(t, formatHTML, "example.com 443", report); printed != "" {
			t.Errorf("printed %q as well", printed)
		}
	}
	write(t, formatMarkdown, "web01", "third")
	// Nothing is written over.
	for file, want := range map[string]string{"example.com-443.html": "first", "example.com-443-2.html": "second", "web01.md": "third"} {
		if got, err := os.ReadFile(file); err != nil || string(got) != want {
			t.Errorf("%s: %q, %v", file, got, err)
		}
	}

	// Other formats are read on the screen.
	for _, format := range []string{formatText, formatJSON, formatCSV, formatCBOM} {
		if printed := write(t, format, "web01", "report"); printed != "report" {
			t.Errorf("%s: printed %q", format, printed)
		}
	}

	// A redirected report goes where it was sent.
	atScreen(t, false)
	if printed := write(t, formatHTML, "web02", "page"); printed != "page" {
		t.Errorf("redirected: printed %q", printed)
	}
	if _, err := os.Stat("web02.html"); !os.IsNotExist(err) {
		t.Error("redirected: a file was made as well")
	}
}

// A report that writes nothing leaves no file.
func TestEmptyReport(t *testing.T) {
	t.Chdir(t.TempDir())
	atScreen(t, true)
	if err := newReportWriter(formatHTML, "nothing").Close(); err != nil {
		t.Fatal(err)
	}
	if files, _ := os.ReadDir("."); len(files) != 0 {
		t.Errorf("made %v", files)
	}
}

func TestFileName(t *testing.T) {
	for name, want := range map[string]string{
		"web01":              "web01",
		"client 2001:db8::1": "client-2001-db8-1",
		"../../etc/passwd":   "etc-passwd",
		`C:\Windows\x`:       "C-Windows-x",
		"-rf":                "rf",
		".hidden":            "hidden",
		"\x1b[31m":           "31m",
		"":                   "report",
		"...":                "report",
	} {
		if got := fileName(name); got != want {
			t.Errorf("fileName(%q) = %q, not %q", name, got, want)
		}
	}
	if got := fileName(strings.Repeat("a", 500)); len(got) != 100 {
		t.Errorf("a long name gives %d characters", len(got))
	}
}

func TestHints(t *testing.T) {
	old := os.Args
	defer func() { os.Args = old }()
	os.Args = []string{"./clavesight-linux-amd64"}
	var out strings.Builder
	destination{path: "my results.jsonl"}.afterScan(&out, 1, "web01", "", false)
	wantAll(t, "hint", out.String(),
		`  ./clavesight-linux-amd64 report "my results.jsonl" --name web01`+"\n",
		`  ./clavesight-linux-amd64 report "my results.jsonl" --name web01 --format html`)

	// The default file need not be named, and a list is compared.
	out.Reset()
	destination{path: defaultSaveFile}.afterScan(&out, 3, "", "london", false)
	wantAll(t, "hint for a list", out.String(), "To compare them:\n  ./clavesight-linux-amd64 report --site london\n",
		"  ./clavesight-linux-amd64 report --site london --format html")
	// With nothing saved there is only the scan to run again, and no need
	// if the full report has been printed.
	out.Reset()
	destination{}.afterScan(&out, 1, "web01", "", true)
	if out.Len() != 0 {
		t.Errorf("after a full report that was not saved: %q", out.String())
	}
	// Characters that mean something to a shell are quoted.
	for word, want := range map[string]string{
		"web01": "web01", "10.0.0.1:443": "10.0.0.1:443", `C:\x\a.jsonl`: `C:\x\a.jsonl`, "~/x": "~/x",
		"R&D": `"R&D"`, "[::1]:443": `"[::1]:443"`, "a b": `"a b"`, "": `""`, "it's": `"it's"`,
		"a$b": `'a$b'`, `say "x"`: `'say "x"'`, "`id`": "'`id`'",
	} {
		if got := quoted(word); got != want {
			t.Errorf("quoted(%q) = %s, want %s", word, got, want)
		}
	}
	for system, want := range map[string]string{"linux": "as root.", "freebsd": "as root.", "darwin": "as root.", "windows": "as administrator."} {
		if got := notAdministrator(system); !strings.HasSuffix(got, want) || strings.Contains(got, "sudo") {
			t.Errorf("advice on %s: %q", system, got)
		}
	}
}

// TestSummaryHasTheWarning: the short summary has the warning once, after it;
// a full report, which has its own, does not get a second.
func TestSummaryHasTheWarning(t *testing.T) {
	defer output.SetWarning(output.WarningRandom)
	var out strings.Builder
	destination{path: defaultSaveFile}.afterScan(&out, 3, "", "", false)
	if strings.Count(out.String(), "Share with care.") != 1 {
		t.Errorf("the summary should have the warning once:\n%s", out.String())
	}
	out.Reset()
	destination{path: defaultSaveFile}.afterScan(&out, 3, "", "", true)
	if strings.Contains(out.String(), "Share with care") {
		t.Errorf("a full report has its own warning:\n%s", out.String())
	}
	output.SetWarning(output.WarningNone)
	out.Reset()
	destination{path: defaultSaveFile}.afterScan(&out, 3, "", "", false)
	if strings.Contains(out.String(), "Share with care") {
		t.Errorf("with --warning off there is none:\n%s", out.String())
	}
}
