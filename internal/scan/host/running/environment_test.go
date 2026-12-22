package running

import (
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/processreport"
)

// testSettings are two settings for the tests: one that the test program
// itself uses, and one of programs with libcrypto loaded.
var testSettings = []StartSetting{
	{Name: "MODE", Variables: []string{"MODE"}, UsedBy: func(p processreport.Program) bool {
		return !strings.HasSuffix(p.File, "exe") || !strings.Contains(p.File, "none")
	},
		Value: func(s processreport.Start) string { return s.Variables["MODE"] }},
	{Name: "conf", Variables: []string{"TOOL_CONF"}, UsedBy: func(p processreport.Program) bool { return p.Uses("libcrypto") },
		Value: func(s processreport.Start) string { return s.FullName(s.Variables["TOOL_CONF"]) }},
}

func TestEnvironmentValues(t *testing.T) {
	for name, test := range map[string]struct{ environment, want string }{
		"alone":                           {"MODE=a=1\x00", "a=1"},
		"among others":                    {"PATH=/usr/bin\x00DB_PASSWORD=hunter2\x00MODE=b\x00HOME=/root\x00", "b"},
		"no final zero":                   {"A=b\x00MODE=c", "c"},
		"none":                            {"PATH=/usr/bin\x00HOME=/root\x00", ""},
		"empty":                           {"", ""},
		"the first":                       {"MODE=a\x00MODE=b\x00", "a"},
		"not a prefix":                    {"MYMODE=a\x00", ""},
		"after an entry too long to read": {"A=" + strings.Repeat("x", maxEntry+10) + "\x00MODE=a\x00", ""},
	} {
		got := environmentValues(strings.NewReader(test.environment), false, []string{"MODE"})
		if got["MODE"] != test.want || len(got) > 1 {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
	// Windows takes the name in any case, and so must the scan there.
	if got := environmentValues(strings.NewReader("Mode=a\x00"), true, []string{"MODE"}); got["MODE"] != "a" {
		t.Errorf("any case: %q", got)
	}
	if got := environmentValues(strings.NewReader("Mode=a\x00"), false, []string{"MODE"}); len(got) != 0 {
		t.Errorf("exact case: %q", got)
	}
}

// Whatever a check's own rule returns, a value that is very long or has
// control characters is not kept.
func TestCleanSetting(t *testing.T) {
	for value, want := range map[string]string{"x25519": "x25519", "a\nb": "", strings.Repeat("x", maxSetting+1): ""} {
		if got := cleanSetting(value); got != want {
			t.Errorf("%.20q: got %.20q", value, got)
		}
	}
}

func FuzzEnvironmentValues(f *testing.F) {
	f.Add("A=b\x00MODE=a\x00")
	f.Add("MODE=\x00\x00=,")
	f.Fuzz(func(t *testing.T, environment string) {
		for name := range environmentValues(strings.NewReader(environment), false, []string{"MODE", "OTHER"}) {
			if !slices.Contains([]string{"MODE", "OTHER"}, name) {
				t.Errorf("kept %q", name)
			}
		}
	})
}
