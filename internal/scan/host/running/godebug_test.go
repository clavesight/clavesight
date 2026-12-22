package running

import (
	"strings"
	"testing"
)

func TestGODEBUGOfAnEnvironment(t *testing.T) {
	for name, test := range map[string]struct{ environment, want string }{
		"alone":         {"GODEBUG=tlsmlkem=1\x00", "tlsmlkem=1"},
		"among others":  {"PATH=/usr/bin\x00DB_PASSWORD=hunter2\x00GODEBUG=tlsmlkem=0,tls10server=1\x00HOME=/root\x00", "tlsmlkem=0,tls10server=1"},
		"no final zero": {"A=b\x00GODEBUG=x509sha1=1", "x509sha1=1"},
		"none":          {"PATH=/usr/bin\x00HOME=/root\x00", ""},
		"empty":         {"", ""},
		"the first":     {"GODEBUG=tlsmlkem=1\x00GODEBUG=tlsmlkem=0\x00", "tlsmlkem=1"},
		"not a prefix":  {"MYGODEBUG=tlsmlkem=1\x00", ""},
		// Whatever else is written there is not kept: nothing but settings
		// can reach a report.
		"junk dropped": {"GODEBUG=tlsmlkem=1,token=abc def,<b>x</b>,=,a=b c,x509sha1=1\x00", "tlsmlkem=1,x509sha1=1"},
		"secret":       {"GODEBUG=hunter2\x00", ""},
	} {
		if got := godebugOf(strings.NewReader(test.environment), false); got != test.want {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
}

// Windows takes the name in any case, and so must the scan there.
func TestGODEBUGNameInAnyCase(t *testing.T) {
	environment := "GoDebug=tlsmlkem=1\x00"
	if got := godebugOf(strings.NewReader(environment), true); got != "tlsmlkem=1" {
		t.Errorf("any case: %q", got)
	}
	if got := godebugOf(strings.NewReader(environment), false); got != "" {
		t.Errorf("exact case: %q", got)
	}
}

// A very long entry, or a long GODEBUG, is not taken or is cut.
func TestGODEBUGLimits(t *testing.T) {
	long := "A=" + strings.Repeat("x", maxEntry+10) + "\x00GODEBUG=tlsmlkem=1\x00"
	if got := godebugOf(strings.NewReader(long), false); got != "" {
		t.Errorf("after an entry too long to read: %q", got)
	}
	many := "GODEBUG=" + strings.Repeat("a=1,", 500) + "\x00"
	if got := godebugOf(strings.NewReader(many), false); len(got) > maxGODEBUG {
		t.Errorf("a long setting is %d bytes", len(got))
	}
}

func FuzzGODEBUGOfAnEnvironment(f *testing.F) {
	f.Add("A=b\x00GODEBUG=tlsmlkem=1\x00")
	f.Add("GODEBUG=\x00\x00=,")
	f.Fuzz(func(t *testing.T, environment string) {
		got := godebugOf(strings.NewReader(environment), false)
		if len(got) > maxGODEBUG {
			t.Errorf("%d bytes kept", len(got))
		}
		for _, item := range strings.Split(got, ",") {
			if got != "" && !godebugSetting.MatchString(item) {
				t.Errorf("kept %q", item)
			}
		}
	})
}
