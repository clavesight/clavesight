package results

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestAppendAfterAnUnfinishedLine: a write cut short (a full disk, a USB stick
// pulled out) leaves a last line with no end. The next record must start a line
// of its own, or it would be lost together with the damaged one.
func TestAppendAfterAnUnfinishedLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.jsonl")
	if err := os.WriteFile(path, []byte(`{"record":"server","server_rep`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.example", "b.example"} {
		if err := Append(path, NewServerRecord(server(name, "443", ""), laptop, "")); err != nil {
			t.Fatal(err)
		}
	}
	records, warnings, err := Read(path)
	if err != nil || len(records) != 2 || len(warnings) != 1 || !strings.Contains(warnings[0], "line 1 ") {
		t.Errorf("%d records, warnings %q, error %v", len(records), warnings, err)
	}
	// Only the unfinished line needed an end: there are no empty lines.
	if data, _ := os.ReadFile(path); strings.Count(string(data), "\n") != 3 {
		t.Errorf("the file has %d lines, want 3", strings.Count(string(data), "\n"))
	}
}

// TestOneServerSpeltDifferently: a full DNS name may end in a dot, and an IPv6
// address can be written several ways. Each is still one server.
func TestOneServerSpeltDifferently(t *testing.T) {
	for _, c := range []struct{ first, second string }{
		{"www.example.com", "WWW.example.com."},
		{"2001:db8::1", "2001:0DB8:0:0::1"},
	} {
		dotted := server(c.second, "443", "")
		dotted.TLS.ServerNameSent = strings.TrimSuffix(strings.ToLower(c.second), ".")
		if strings.Contains(c.second, ":") {
			dotted.TLS.ServerNameSent = "" // no name is sent for an address
		}
		dotted.NoteName()
		one, two := NewServerRecord(server(c.first, "443", ""), laptop, ""), NewServerRecord(dotted, laptop, "")
		if ServerKey(one) != ServerKey(two) {
			t.Errorf("%q and %q are two servers: %s, %s", c.first, c.second, ServerKey(one), ServerKey(two))
		}
		failure := NewErrorRecord(c.first, "443", errors.New("refused"), laptop, "")
		failure.SavedAt = two.SavedAt.Add(-time.Minute)
		if _, _, _, failed := Latest([]Record{failure, two}); len(failed) != 0 {
			t.Errorf("%q: an older failure is still listed: %q", c.first, failed)
		}
	}
}

// TestFailuresAndSuccesses: only a failure that came after the last success is
// listed. Times are whole seconds, so within one second the order in the file
// decides.
func TestFailuresAndSuccesses(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	scan := func(seconds int) Record {
		r := NewServerRecord(server("a.example", "443", ""), laptop, "")
		r.SavedAt = now.Add(time.Duration(seconds) * time.Second)
		return r
	}
	failure := func(seconds int, text string) Record {
		r := NewErrorRecord("a.example", "443", errors.New(text), laptop, "")
		r.SavedAt = now.Add(time.Duration(seconds) * time.Second)
		return r
	}
	for _, c := range []struct {
		name    string
		records []Record
		want    string // the error listed, "" for none
	}{
		{"failed, then worked", []Record{failure(0, "refused"), scan(1)}, ""},
		{"worked, then failed", []Record{scan(0), failure(1, "refused")}, "refused"},
		{"failed, then worked, in one second", []Record{failure(0, "refused"), scan(0)}, ""},
		{"worked, then failed, in one second", []Record{scan(0), failure(0, "refused")}, "refused"},
		{"files joined, the newer first", []Record{scan(5), failure(1, "refused")}, ""},
		{"files joined, the failure newest", []Record{failure(9, "refused"), scan(5), failure(7, "no answer")}, "refused"},
		{"an old scan does not hide a failure", []Record{scan(5), failure(7, "refused"), scan(1)}, "refused"},
	} {
		servers, _, _, failed := Latest(c.records)
		switch {
		case len(servers) != 1:
			t.Errorf("%s: %d servers", c.name, len(servers))
		case c.want == "" && len(failed) != 0, c.want != "" && (len(failed) != 1 || !strings.Contains(failed[0], c.want)):
			t.Errorf("%s: failures %q, want %q", c.name, failed, c.want)
		}
	}
}
