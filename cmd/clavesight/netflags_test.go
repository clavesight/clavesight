package main

import (
	"flag"
	"io"
	"slices"
	"testing"
)

// Flags may go before, between or after the host and port, and "--" ends them.
func TestParseAnywhere(t *testing.T) {
	for _, c := range []struct {
		args, words []string
		report      string
		compact     bool
	}{
		{[]string{"-report", "html", "example.com", "443"}, []string{"example.com", "443"}, "html", false},
		{[]string{"example.com", "443", "-report", "html"}, []string{"example.com", "443"}, "html", false},
		{[]string{"example.com", "-compact", "443", "-report=json"}, []string{"example.com", "443"}, "json", true},
		{[]string{"-compact", "--", "example.com", "-report"}, []string{"example.com", "-report"}, "", true},
		{[]string{"example.com", "--", "-compact"}, []string{"example.com", "-compact"}, "", false},
		{[]string{"-", "-compact"}, []string{"-"}, "", true},
		{nil, nil, "", false},
	} {
		flags := flag.NewFlagSet("test", flag.ContinueOnError)
		report := flags.String("report", "", "")
		compact := flags.Bool("compact", false, "")
		words, err := parseAnywhere(flags, c.args)
		if err != nil || !slices.Equal(words, c.words) || *report != c.report || *compact != c.compact {
			t.Errorf("%q: got %q, -report %q, -compact %v, error %v", c.args, words, *report, *compact, err)
		}
	}

	// A flag that is wrong after the host is still an error.
	flags := flag.NewFlagSet("test", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	if _, err := parseAnywhere(flags, []string{"example.com", "-nonsense"}); err == nil {
		t.Error("an unknown flag after the host was accepted")
	}
}
