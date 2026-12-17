package main

import (
	"strings"
	"testing"
)

func TestChooseFormat(t *testing.T) {
	tests := []struct {
		typed   string
		allowed []string
		want    string // the format, or "" for a mistake
		message string // part of the mistake's message
	}{
		{"", scanFormats, formatText, ""},
		{"json", scanFormats, formatJSON, ""},
		{"JSON", scanFormats, formatJSON, ""},
		{"csv", readinessFormats, formatCSV, ""},
		{"xml", scanFormats, "", "-report xml cannot be used for the test: choose -report text, json, markdown, html or cbom"},
		{"csv", scanFormats, "", "(csv is for the readiness report, -from)"},
	}
	for _, test := range tests {
		got, err := chooseFormat(test.typed, "the test", test.allowed)
		switch {
		case test.want != "" && (err != nil || got != test.want):
			t.Errorf("%q: got %q, %v; want %q", test.typed, got, err, test.want)
		case test.want == "" && (err == nil || !strings.Contains(err.Error(), test.message)):
			t.Errorf("%q: got %q, %v; want a mistake saying %q", test.typed, got, err, test.message)
		}
	}
}
