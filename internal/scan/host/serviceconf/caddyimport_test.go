package serviceconf

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// caddyText gives the lines of a Caddyfile after its imports, with the place of each that is
// not where it stands: "tls { / curves x25519 @9 / }".
func caddyText(t *testing.T, files map[string]string) (text string, unsure bool) {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		file := filepath.Join(root, "etc/caddy", name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := ReadCaddy(Caddy.File(root, "/etc/caddy/Caddyfile"))
	lines := []string{}
	for _, line := range read.Lines {
		one := strings.TrimSpace(line.Word + " " + strings.Join(line.Values, " "))
		if line.Word != "}" {
			one += fmt.Sprintf(" @%d", line.Number)
			if line.Own.Number != line.Number {
				one += fmt.Sprintf("(%d)", line.Own.Number)
			}
		}
		lines = append(lines, one)
	}
	return strings.Join(lines, " / "), read.Unsure
}

// What each stands for was seen with "caddy adapt" 2.11.9, but for those marked so.
func TestReadCaddy(t *testing.T) {
	t.Parallel()
	const word = "(p) {\ncurves {args[0]}\n}\n"
	site := func(lines string) string { return "a {\n" + lines + "\n}\n" }
	for name, test := range map[string]struct{ text, want string }{
		"a word":               {word + site("import p x"), "a { @4 / curves x @5 / }"},
		"the older way":        {"(p) {\ncurves {args.0}\n}\n" + site("import p x"), "a { @4 / curves x @5 / }"},
		"all words":            {"(p) {\ncurves {args[:]}\n}\n" + site("import p x y"), "a { @4 / curves x y @5 / }"},
		"from the second":      {"(p) {\ncurves {args[1:]}\n}\n" + site("import p x y z"), "a { @4 / curves y z @5 / }"},
		"up to the second":     {"(p) {\ncurves {args[:1]}\n}\n" + site("import p x y z"), "a { @4 / curves x @5 / }"},
		"the second":           {"(p) {\ncurves {args[1:2]}\n}\n" + site("import p x y z"), "a { @4 / curves y @5 / }"},
		"none of all":          {"(p) {\ncurves x {args[:]}\n}\n" + site("import p"), "a { @4 / curves x @2(5) / }"},
		"inside a word":        {"(p) {\ncurves x{args[0]}\n}\n" + site("import p 1"), "a { @4 / curves x1 @5 / }"},
		"the first word":       {"(p) {\n{args[0]} x\n}\n" + site("import p Curves"), "a { @4 / curves x @5 / }"},
		"two sites":            {word + site("import p x") + site("import p y"), "a { @4 / curves x @5 / } / a { @7 / curves y @8 / }"},
		"handed on":            {word + "(q) {\nimport p {args[1]}\n}\n" + site("import q x y"), "a { @7 / curves y @8 / }"},
		"a piece's name":       {word + "(q) {\nimport {args[0]} z\n}\n" + site("import q p"), "a { @7 / curves z @5(8) / }"},
		"a site's address":     {"(p) {\n{args[0]} {\nbind {args[1]}\n}\n}\nimport p a b\n", "a { @6 / bind b @6 / }"},
		"a block":              {"(p) {\ntls {\n{block}\n}\n}\n" + site("import p {\ncurves x\n}"), "a { @6 / tls { @2(7) / curves x @8(3) / } / }"},
		"a block, and more":    {"(p) {\n{block}\nlast\n}\n" + site("import p {\ncurves x\n}\nafter"), "a { @5 / curves x @7(6) / last @3(6) / after @9 / }"},
		"no block for it":      {"(p) {\nfirst\n{block}\n}\n" + site("import p"), "a { @5 / first @2(6) / }"},
		"a block not wanted":   {"(p) {\nfirst\n}\n" + site("import p {\nbogus\n}\nafter"), "a { @4 / first @2(5) / after @8 / }"},
		"a part of a block":    {"(p) {\n{blocks.T}\n}\n" + site("import p {\nt {\ncurves x\n}\nu {\nno\n}\n}"), "a { @4 / curves x @7(5) / }"},
		"a part on one line":   {"(p) {\n{blocks.t}\n}\n" + site("import p {\nt curves x\n}"), "a { @4 / curves x @6(5) / }"},
		"a block handed on":    {"(q) {\n{block}\n}\n(p) {\nimport q {\n{block}\n}\n}\n" + site("import p {\ncurves x\n}"), "a { @9 / curves x @11(10) / }"},
		"words in a block":     {"(q) {\n{block}\n}\n(p) {\nimport q {\ncurves {args[0]}\n}\n}\n" + site("import p x"), "a { @9 / curves x @10 / }"},
		"a word is not a file": {"(p) {\nfirst\n}\n" + site("import p f.conf"), "a { @4 / first @2(5) / }"},
		"a file":               {site("import f.conf x"), "a { @1 / curves x @2 / }"},
		"a file in a folder":   {site("import sub/one.conf"), "a { @1 / second @1(2) / }"},
		"a file with a block":  {site("import b.conf {\ncurves x\n}"), "a { @1 / tls { @1(2) / curves x @3(2) / } / }"},
		"a file's piece":       {"import pieces\n" + site("import filed"), "a { @2 / third @2(3) / }"},
		// Caddy does not start with these.
		"a missing word":     {word + site("import p"), "a { @4 / curves {args[0]} @2(5) / }"},
		"not a part":         {"(p) {\n{blocks.}\n{blockx}\n{block.a}\n}\n" + site("import p"), "a { @6 / {blockx} @3(7) / {block.a} @4(7) / }"},
		"too large a number": {"(p) {\nx {args[9999]} {args[7:3]} {args[99999]}\n}\n" + site("import p y"), "a { @4 / x {args[9999]} {args[99999]} @2(5) / }"},
		"not imported":       {word + site("b"), "a { @4 / b @5 / } / (p) { @1 / curves {args[0]} @2 / }"},
		"not closed":         {word + "a {\nimport p x {\nb", "a { @4 / curves x @5"},
		"an odd import":      {site("import {\nx\n}\nimport"), "a { @1 / import @5 / }"},
	} {
		got, unsure := caddyText(t, map[string]string{"Caddyfile": test.text, "f.conf": "curves {args[0]}\n", "b.conf": "tls {\n{block}\n}\n",
			"sub/one.conf": "import two.conf\n", "sub/two.conf": "second\n", "two.conf": "wrong\n", "pieces": "(filed) {\nthird\n}\n"})
		if got != test.want || unsure {
			t.Errorf("%s: got\n%s, unsure %t\nwant\n%s", name, got, unsure, test.want)
		}
	}
	for name, text := range map[string]string{
		"a name known when it runs": site("import {$P}"),
		"a piece of itself":         "(p) {\nimport p\n}\n" + site("import p"),
		"two of each other":         "(p) {\nimport q\n}\n(q) {\nimport p\n}\n" + site("import p"),
		"the file itself":           "import Caddyfile\n",
	} {
		if got, unsure := caddyText(t, map[string]string{"Caddyfile": text}); !unsure {
			t.Errorf("%s: sure of %s", name, got)
		}
	}
}

// Words that are handed on many times over come to an end.
func TestReadCaddyLimits(t *testing.T) {
	t.Parallel()
	text := &strings.Builder{}
	for i := range 12 {
		fmt.Fprintf(text, "(p%d) {\nimport p%d %s\nx {args[:]}\n}\n", i, i+1, strings.Repeat("{args[:]}{args[0]} {args[:]} ", 50))
	}
	started := time.Now()
	caddyText(t, map[string]string{"Caddyfile": text.String() + "a {\nimport p0 word\n}\n"})
	if took := time.Since(started); took > 20*time.Second {
		t.Errorf("it took %s", took)
	}
}

// Whatever a Caddyfile says, reading it ends, and each line is in a block that is there.
func FuzzReadCaddy(f *testing.F) {
	f.Add("(p) {\n{args[0]} {\n{block}\n{blocks.x}\ny {args[:]}{args.1} {args[1:]}\n}\n}\nimport p a b {\nx {\ny\n}\nx z\n}\n")
	f.Add("(p) {\nimport q {args[:]} {\n{block}\n}\n}\n(q) {\nimport {args[1]} {\n{block}\n}\n}\na {\nimport p x q {\nimport p\n")
	f.Add("import {\n}\nimport Caddyfile *\n(p) {\n}\n}\n{args[:]}\nimport p {\n{\n")
	f.Fuzz(func(t *testing.T, text string) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "etc/caddy"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/caddy/Caddyfile"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		read := ReadCaddy(Caddy.File(root, "/etc/caddy/Caddyfile"))
		CaddySites(read.Lines)
		for _, line := range read.Lines {
			if line.Number < 1 || line.Own.Number < 1 || line.Path == "" || depthOf(line.Block) > maxBlockDepth+1 {
				t.Fatalf("a line with no place: %+v", line)
			}
		}
	})
}
