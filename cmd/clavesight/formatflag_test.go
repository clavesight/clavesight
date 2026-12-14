package main

import (
	"flag"
	"strings"
	"testing"
)

// parseFormat parses a command line with only the format options on it.
func parseFormat(t *testing.T, args ...string) *formatFlags {
	t.Helper()
	flags := flag.NewFlagSet("test", flag.ContinueOnError)
	formats := addFormatFlags(flags, "", netOldFlags)
	if err := flags.Parse(args); err != nil {
		t.Fatal(err)
	}
	return formats
}

func TestChooseFormat(t *testing.T) {
	tests := []struct {
		args    []string
		allowed []string
		want    string // the format, or "" for a mistake
		message string // part of the mistake's message
	}{
		{nil, scanFormats, formatText, ""},
		{[]string{"-format", "json"}, scanFormats, formatJSON, ""},
		{[]string{"-format", "JSON"}, scanFormats, formatJSON, ""},
		{[]string{"-format", "csv"}, readinessFormats, formatCSV, ""},
		{[]string{"-json"}, scanFormats, formatJSON, ""},                    // the older spelling
		{[]string{"-format", "html", "-html"}, scanFormats, formatHTML, ""}, // both, agreeing
		{[]string{"-format", "xml"}, scanFormats, "", "-format xml cannot be used for the test: choose -format text, json, markdown, html or cbom"},
		{[]string{"-format", "csv"}, scanFormats, "", "(csv is for the readiness report, -from)"},
		{[]string{"-csv"}, scanFormats, "", "-csv cannot be used for the test"},
		{[]string{"-json", "-cbom"}, scanFormats, "", "choose one format, not several (-json and -cbom)"},
		{[]string{"-format", "json", "-html"}, scanFormats, "", "-format json and -html ask for different formats"},
	}
	for _, test := range tests {
		got, err := parseFormat(t, test.args...).choose("the test", test.allowed)
		switch {
		case test.want != "" && (err != nil || got != test.want):
			t.Errorf("%v: got %q, %v; want %q", test.args, got, err, test.want)
		case test.want == "" && (err == nil || !strings.Contains(err.Error(), test.message)):
			t.Errorf("%v: got %q, %v; want a mistake saying %q", test.args, got, err, test.message)
		}
	}
}

// Each older option typed gets a warning naming -format; -format itself
// gets none.
func TestFormatWarnings(t *testing.T) {
	if warnings := parseFormat(t, "-format", "json").warnings(); len(warnings) != 0 {
		t.Errorf("-format json: %v", warnings)
	}
	warnings := parseFormat(t, "-markdown").warnings()
	if len(warnings) != 1 || !strings.Contains(warnings[0], "-markdown is now -format markdown") {
		t.Errorf("-markdown: %v", warnings)
	}
}

func TestSavePath(t *testing.T) {
	tests := []struct {
		args    []string
		want    string
		warning bool
		bad     bool
	}{
		{nil, "", false, false},
		{[]string{"-save", "r.jsonl"}, "r.jsonl", false, false},
		{[]string{"-output", "r.jsonl"}, "r.jsonl", true, false},
		{[]string{"-save", "r.jsonl", "-output", "r.jsonl"}, "r.jsonl", true, false},
		{[]string{"-save", "a.jsonl", "-output", "b.jsonl"}, "", false, true},
	}
	for _, test := range tests {
		flags := flag.NewFlagSet("test", flag.ContinueOnError)
		saves := addSaveFlags(flags, "")
		if err := flags.Parse(test.args); err != nil {
			t.Fatal(err)
		}
		path, warning, err := saves.path()
		if path != test.want || (warning != "") != test.warning || (err != nil) != test.bad {
			t.Errorf("%v: got %q, warning %q, error %v", test.args, path, warning, err)
		}
	}
}
