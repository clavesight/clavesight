package gnutlsrules

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// Every list gives the suites that GnuTLS itself lists. It lists those of TLS 1.2 for TLS
// 1.0 too, where they cannot be used, so the versions are compared only as far as that.
func TestCiphersAsGnuTLS(t *testing.T) {
	text, err := os.ReadFile("testdata/gnutls-3.8.14.txt")
	if err != nil {
		t.Fatal(err)
	}
	lists := 0
	for _, line := range strings.Split(strings.TrimSpace(string(text)), "\n") {
		list, answer, isAnswer := strings.Cut(line, "\t")
		// Without signatures GnuTLS has no TLS 1.2. Lists that do that name others after it.
		// 3.8.14 refuses SRP, which 3.6.16 does not.
		if !isAnswer || strings.Contains(list, "-SIGN-ALL") || strings.Contains(list, "SRP") {
			continue
		}
		lists++
		s, known := selected(list)
		got, want := []string{}, strings.FieldsFunc(answer, func(r rune) bool { return r == ':' })
		if answer == "refused" {
			want = nil
		}
		old := slices.ContainsFunc(oldVersions, func(version string) bool { return s.versions[version] })
		for _, c := range suites() {
			if known && old && s.allows(c) {
				got = append(got, c.name)
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %v\nwant %v", list, got, want)
		}
	}
	if lists < 90 {
		t.Errorf("only %d lists", lists)
	}
}

// has says which of these suites are among those found: one with no forward secrecy and
// SHA-1, one of each, and one with neither.
func has(found []Suite) string {
	marks := ""
	for _, one := range []struct{ name, mark string }{{"TLS_RSA_AES_128_CBC_SHA1", "a"}, {"TLS_RSA_AES_128_GCM_SHA256", "b"},
		{"TLS_ECDHE_RSA_AES_128_CBC_SHA1", "c"}, {"TLS_ECDHE_RSA_AES_128_GCM_SHA256", "d"}} {
		if slices.ContainsFunc(found, func(c Suite) bool { return c.name == one.name }) {
			marks += one.mark
		}
	}
	return marks
}

// A string that says nothing about the suites leaves GnuTLS its own choice, and a version
// that is off takes its suites with it.
func TestCiphersAllowed(t *testing.T) {
	for value, want := range map[string]string{
		"":                                  "",
		"@SYSTEM":                           "",
		"NORMAL":                            "",
		"NORMAL:-VERS-SSL3.0":               "", // Samba's
		"NORMAL:+GROUP-X25519-MLKEM768":     "",
		"NORMAL:-RSA":                       "cd",
		"NORMAL:-SHA1":                      "bd",
		"normal:-rsa:-sha1":                 "d",
		"SECURE128":                         "abcd",
		"SECURE256":                         "",
		"PFS":                               "cd",
		"SECURE128:-VERS-TLS1.2":            "ac",
		"SECURE128:-VERS-ALL:+VERS-TLS1.3":  "",
		"SECURE128:-VERS-ALL:+VERS-DTLS1.2": "",
		"NORMAL:-RSA:+NOSUCH":               "",
		"NORMAL:-RSA:":                      "",
	} {
		if got := has(CiphersAllowed(value)); got != want {
			t.Errorf("%q: got %q, want %q", value, got, want)
		}
	}
	if !IsPriority("SECURE256:-VERS-TLS1.1") || !IsPriority("@SYSTEM") || IsPriority("HIGH:!aNULL") || IsPriority("") {
		t.Error("IsPriority")
	}
}

// As gnutls-serv of 3.8.14 answered, on Arch, but for those marked so.
func TestFileCiphers(t *testing.T) {
	const priority = "default-priority-string = "
	allow := []string{"override-mode = allowlist", "enabled-version = tls1.2", "tls-enabled-kx = rsa", "tls-enabled-cipher = aes-128-cbc", "tls-enabled-mac = sha1"}
	for name, test := range map[string]struct {
		settings []string
		system   bool
		setting  string
		want     string
	}{
		"nothing":             {nil, false, "", ""},
		"only off":            {[]string{"tls-disabled-kx = rsa"}, false, "", ""},
		"no word on them":     {[]string{priority + "NORMAL"}, false, "", ""},
		"a string":            {[]string{priority + "NORMAL:-RSA:-SHA1"}, false, "default-priority-string", "d"},
		"off for all":         {[]string{priority + "SECURE128", "tls-disabled-kx = rsa", "tls-disabled-mac = sha1"}, false, "default-priority-string", "d"},
		"a cipher off":        {[]string{priority + "SECURE128", "tls-disabled-cipher = AES-128-CBC"}, false, "default-priority-string", "bd"},
		"a version off":       {[]string{priority + "SECURE128", "disabled-version = TLS1.2"}, false, "default-priority-string", "ac"}, // not tried
		"a list by name":      {[]string{"@SYSTEM = NORMAL:-RSA", priority + "@SYSTEM"}, false, "default-priority-string", "cd"},
		"more after a name":   {[]string{"@SYSTEM = NORMAL:-RSA", priority + "@SYSTEM:-SHA1"}, false, "default-priority-string", "d"}, // not tried
		"no such list":        {[]string{priority + "@OWN"}, false, "", ""},
		"the system's list":   {[]string{"@SYSTEM = NORMAL:-RSA"}, true, "SYSTEM", "cd"}, // not tried
		"not this build's":    {[]string{"@SYSTEM = NORMAL:-RSA"}, false, "", ""},
		"what the file lists": {allow, false, "tls-enabled-cipher", "a"},
	} {
		if setting, found := FileCiphers(test.settings, test.system); setting != test.setting || has(found) != test.want {
			t.Errorf("%s: %q allows %q", name, setting, has(found))
		}
	}
}

// Whatever a file says, reading it does not fail.
func FuzzCiphers(f *testing.F) {
	f.Add("NORMAL:-RSA:+SECURE256:%COMPAT")
	f.Add("@SYSTEM:-ALL:")
	f.Fuzz(func(_ *testing.T, text string) {
		CiphersAllowed(text)
		FileCiphers([]string{"@SYSTEM = " + text, "default-priority-string = " + text, "tls-disabled-mac = " + text, text}, true)
	})
}
