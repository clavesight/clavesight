package serviceconf

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// eximLines gives the settings of an Exim, whose file has the text given.
func eximLines(t testing.TB, text string, others map[string]string) []string {
	t.Helper()
	root := t.TempDir()
	write(t, root, "/etc/exim/exim.conf", text)
	for name, text := range others {
		write(t, root, name, text)
	}
	got := []string{}
	for _, config := range Exim.Open(root) {
		for _, line := range config.InOrder() {
			got = append(got, strings.Join(append([]string{line.Word}, line.Values...), " "))
		}
	}
	return got
}

// What Exim 4.99.1 made of these (tried 2026-12-25 with "-bP tls_require_ciphers").
func TestEximText(t *testing.T) {
	const kept = "x = on\n"
	on, off := []string{"x on"}, []string{}
	for name, test := range map[string]struct {
		text string
		want []string
	}{
		"not defined":           {".ifdef AA\n" + kept + ".endif\n", off},
		"defined":               {"AA = 1\n.ifdef AA\n" + kept + ".endif\n", on},
		"defined as nothing":    {"AA =\n.ifdef AA\n" + kept + ".endif\n", on},
		"defined after":         {".ifdef AA\n" + kept + ".endif\nAA = 1\n", off},
		"ifndef":                {".ifndef AA\n" + kept + ".endif\n", on},
		"ifndef, defined":       {"AA=1\n.ifndef AA\n" + kept + ".endif\n", off},
		"else":                  {".ifdef AA\n.else\n" + kept + ".endif\n", on},
		"elifdef":               {"BB=1\n.ifdef AA\n.elifdef BB\n" + kept + ".endif\n", on},
		"elifdef, not needed":   {"AA=1\nBB=1\n.ifdef AA\n.elifdef BB\n" + kept + ".endif\n", off},
		"else, not needed":      {"BB=1\n.ifdef AA\n.elifdef BB\n.else\n" + kept + ".endif\n", off},
		"elifndef":              {".ifdef AA\n.elifndef BB\n" + kept + ".endif\n", on},
		"start of a name":       {"AA=1\n.ifdef AABB\n" + kept + ".endif\n", on},
		"end of a name":         {"AA=1\n.ifdef BBAA\n" + kept + ".endif\n", on},
		"a longer one":          {"AABB=1\n.ifdef AA\n" + kept + ".endif\n", off},
		"one of two":            {"BB=1\n.ifdef AA BB\n" + kept + ".endif\n", on},
		"other capitals":        {"AA=1\n.ifdef Aa\n" + kept + ".endif\n", off},
		"defined where off":     {".ifdef AA\nBB=1\n.endif\n.ifdef BB\n" + kept + ".endif\n", off},
		"in a part that is off": {".ifdef AA\n.ifdef BB\n.else\n" + kept + ".endif\n.endif\n", off},
		"after an inner part":   {"AA=1\n.ifdef AA\n.ifdef BB\n.endif\n" + kept + ".endif\n", on},
		"spaces":                {"  AA = 1\n  .ifdef   AA  \n" + kept + "  .endif\n", on},
		"Windows lines":         {"AA = 1\r\n.ifdef AA\r\nx = on\r\n.endif\r\n", on},

		"carries on":                 {"x = a:\\\n   b\n", []string{"x a:b"}},
		"a comment inside":           {"x = a:\\\n  # c\n   b\n", []string{"x a:b"}},
		"a part inside":              {"x = a:\\\n.ifdef QQ\nc:\\\n.endif\nb\n", []string{"x a:b"}},
		"a macro that carries on":    {"AA=X:\\\n  Y\nx = AA\n", []string{"x X:Y"}},
		"a macro in a macro":         {"AA=1\nBB=AA2\nx = BB\n", []string{"x 12"}},
		"one defined later":          {"BB=AA2\nAA=1\nx = BB\n", []string{"x 12"}},
		"another text":               {"AA=1\nBB=AA\nAA==2\nx = AABB\n", []string{"x 21"}},
		"small letters in a name":    {"Aa=1\nx = xAay\n", []string{"x x1y"}},
		"in a setting's name":        {"AA=require\ntls_AA_ciphers = on\n", []string{"tls_require_ciphers on"}},
		"a whole line":               {"AA=x = on\nAA\n", on},
		"hidden":                     {"hide x = on\n", on},
		"an ML-KEM name is no macro": {"x = X25519MLKEM768\n", []string{"x X25519MLKEM768"}},

		// Files.
		"defined in a file":  {".include /etc/more\n.ifdef MORE\n" + kept + ".endif\n", on},
		"beside the main":    {".include more\n.ifdef MORE\n" + kept + ".endif\n", on},
		"named by a macro":   {"DIR=/etc\n.include_if_exists DIR/more\n.ifdef MORE\n" + kept + ".endif\n", on},
		"a file where off":   {".ifdef AA\n.include /etc/more\n.endif\n.ifdef MORE\n" + kept + ".endif\n", off},
		"no such file":       {".include_if_exists /etc/none\n" + kept, on},
		"used in a file":     {"AA=1\n.include /etc/uses\n", on},
		"defined after file": {".include /etc/uses\nAA=1\n", off},

		// By reasoning: which names Exim itself defines depends on the build.
		"Exim's own":            {".ifdef _HAVE_TLS\n" + kept + ".else\n" + kept + ".endif\n.ifndef _HAVE_TLS\n" + kept + ".endif\n", []string{"x on", "x on", "x on"}},
		"defined where unsure":  {".ifdef _HAVE_TLS\nAA=1\n.endif\n.ifdef AA\n" + kept + ".else\n" + kept + ".endif\n", []string{"x on", "x on"}},
		"then for sure":         {".ifdef _HAVE_TLS\nAA=1\n.endif\nAA==2\n.ifdef AA\nx = AA\n.else\n" + kept + ".endif\n", []string{"x 2"}},
		"ends without a start":  {".endif\n.else\n.elifdef AA\n" + kept, on},
		"never ends":            {".ifndef AA\n" + kept, on},
		"carries on to nowhere": {"x = on\\", on},
		"a macro at the end":    {"x = on\nAA = 1", on},
	} {
		got := eximLines(t, test.text, map[string]string{"/etc/more": "MORE=1\n", "/etc/exim/more": "MORE=1\n", "/etc/uses": ".ifdef AA\n" + kept + ".endif\n"})
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}

// The line of a setting is the one it starts on, and a file name that holds a macro which
// nobody defined is no file.
func TestEximLinesAndFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/exim/exim.conf", "# one\nAA = 1\n\nx = a:\\\n b\ny = 1\n")
	config := Exim.Open(root)[0]
	numbers := []int{}
	for _, line := range config.InOrder() {
		numbers = append(numbers, line.Number)
	}
	if !slices.Equal(numbers, []int{4, 6}) {
		t.Errorf("lines %v", numbers)
	}
	for name, want := range map[string]string{"MAIN_TLS_CERTIFICATE": "", "CONFDIR/exim.crt": "", "/etc/CERTS/a": "/etc/CERTS/a", "a.crt": "/etc/exim/a.crt"} {
		if got := config.Absolute(name); filepath.ToSlash(got) != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// Macros made of macros double at each step, and there can be any number of them. Neither may
// take all the memory or time.
func TestEximGrowth(t *testing.T) {
	var text strings.Builder
	text.WriteString("AA = xxxxxxxxxx\n")
	for c := 'B'; c <= 'Z'; c++ {
		text.WriteString("A" + string(c) + " = " + strings.Repeat("A"+string(c-1), 9) + "\n")
	}
	text.WriteString("x = AZ\n")
	for range 100_000 {
		text.WriteString("QABCDEF=\n")
	}
	start := time.Now()
	for _, line := range eximLines(t, text.String(), nil) {
		if len(line) > 2*maxMacroLine {
			t.Errorf("a line of %d bytes", len(line))
		}
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %v", took)
	}
}

// Whatever a file holds, reading it ends, and a line before all conditions counts.
func FuzzExim(f *testing.F) {
	f.Add(".ifdef X\n.else\n.elifndef _X\n.endif\nA = B\\\n")
	f.Add("AA=1\nAB=AAAA\nAC==ABAB\nAC AC\\\n.include AA\n")
	f.Add(".include /etc/exim/exim.conf\n.ifndef\n.endif\n")
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 4000 || strings.HasPrefix(strings.TrimSpace(text), "\\") {
			return
		}
		if got := eximLines(t, "first = 1\n"+text, nil); len(got) == 0 || got[0] != "first 1" {
			t.Errorf("the first line is lost: %q", got)
		}
	})
}
