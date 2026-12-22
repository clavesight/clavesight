package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/judge/estate"
	"github.com/clavesight/clavesight/internal/subject/list"
)

// Every character that can reorder the text around it is named; everything
// else stays, names in right-to-left scripts included.
func TestShowDirection(t *testing.T) {
	for given, want := range map[string]string{
		"bank.example\u202emoc.live": "bank.example{U+202E}moc.live",
		"\u202a\u202b\u202c\u202d":   "{U+202A}{U+202B}{U+202C}{U+202D}",
		"\u2066\u2067\u2068\u2069":   "{U+2066}{U+2067}{U+2068}{U+2069}",
		"\u200e\u200f\u061c":         "{U+200E}{U+200F}{U+061C}",
		"plain, caf\u00e9":           "plain, caf\u00e9",
		"\u05d1\u05e0\u05e7":         "\u05d1\u05e0\u05e7", // Hebrew
		"\u0628\u0646\u0643":         "\u0628\u0646\u0643", // Arabic
		"":                           "",
	} {
		if got := printable(given); got != want {
			t.Errorf("%q: got %q, want %q", given, got, want)
		}
	}
}

// A scanned name cannot reorder the text of any report for people, and the
// reader can see that it tried.
func TestReportsShowDirection(t *testing.T) {
	const name = "bank.example\u202emoc.live"
	report := tlsExample()
	report.Target.Host = name
	overview := &estate.Report{Source: "results.jsonl", Servers: []estate.Item{{Name: name, Service: name, Reasons: []string{name}}}}
	for format, write := range map[string]func(*bytes.Buffer) error{
		"text":              func(b *bytes.Buffer) error { return WriteText(list.All(), b, report) },
		"Markdown":          func(b *bytes.Buffer) error { return WriteMarkdown(list.All(), b, report) },
		"HTML":              func(b *bytes.Buffer) error { return WriteHTML(list.All(), b, report) },
		"overview text":     func(b *bytes.Buffer) error { return WriteReadinessText(list.All(), b, overview) },
		"overview Markdown": func(b *bytes.Buffer) error { return WriteReadinessMarkdown(list.All(), b, overview) },
		"overview HTML":     func(b *bytes.Buffer) error { return WriteReadinessHTML(b, overview) },
		"overview CSV":      func(b *bytes.Buffer) error { return WriteReadinessCSV(b, overview) },
		"messages":          func(b *bytes.Buffer) error { _, err := Terminal(b).Write([]byte(name)); return err },
	} {
		var b bytes.Buffer
		if err := write(&b); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(b.String(), "\u202e") {
			t.Errorf("%s: the character is still there", format)
		}
		if !strings.Contains(b.String(), "{U+202E}") {
			t.Errorf("%s: does not show that the character was there", format)
		}
	}
}
