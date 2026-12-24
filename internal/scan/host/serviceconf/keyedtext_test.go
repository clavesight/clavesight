package serviceconf

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// inShort writes settings as "line keys = values".
func inShort(settings []keyedSetting) []string {
	found := []string{}
	for _, s := range settings {
		found = append(found, fmt.Sprintf("%d %s = %s", s.line, strings.Join(s.keys, "/"), strings.Join(s.values, "|")))
	}
	return found
}

func TestYAMLSettings(t *testing.T) {
	for _, test := range []struct {
		name, text string
		want       []string
	}{
		{"nested", "a:\n  b:\n    c: 1 # one\n  d: 'x # y'\ne: \"z\"\n", []string{"3 a/b/c = 1", "4 a/d = x # y", "5 e = z"}},
		{"a list below its key", "a:\n  b:\n    - x # one\n\n    # two\n    - \"y\"\n  c: 1\n", []string{"2 a/b = x|y", "7 a/c = 1"}},
		{"a list as far in as its key", "a:\n  b:\n  - x\n  - y\n  c:\n  - z\n", []string{"2 a/b = x|y", "5 a/c = z"}},
		{"a list in brackets", "a: [x, 'y', ] # two\nb: []\n", []string{"1 a = x|y", "2 b = "}},
		{"brackets over lines", "a: [ # start\n  x, # one\n  y\n]\nb: 1\n", []string{"1 a = x|y", "5 b = 1"}},
		{"maps in a list", "a:\n  - n: 1\n    m: 2\n  - n: 3\nb: 4\n", []string{"2 a/n = 1", "3 a/m = 2", "4 a/n = 3", "5 b = 4"}},
		{"an address is no key", "a:\n  - http://b:80\nhttp://x\n", []string{"1 a = http://b:80"}},
		{"a quoted key", "\"a: b\":\n  'c': 1\n", []string{"2 a: b/c = 1"}},
		{"what is not understood", "a: {b: 1}\nc: &x\nd: *x\ne: |\n  text\nf: [1\n", []string{}},
		{"a template", "a: {{ env \"X\" }}\n", []string{"1 a = {{ env \"X\" }}"}},
		{"two documents", "a:\n  b: 1\n---\n  c: 2\n", []string{"2 a/b = 1", "4 c = 2"}},
		{"Windows line ends", "a:\r\n  b: 1\r\n", []string{"2 a/b = 1"}},
		{"an item with no key", "- x\n- y: 1\n", []string{"2 y = 1"}},
	} {
		if got := inShort(yamlSettings(test.text)); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s:\n got %q\nwant %q", test.name, got, test.want)
		}
	}
}

func TestTOMLSettings(t *testing.T) {
	for _, test := range []struct {
		name, text string
		want       []string
	}{
		{"tables", "x = 1\n[a.b]\nc = \"2\" # two\n[ d ]\n'e' = 'f'\n", []string{"1 x = 1", "3 a/b/c = 2", "5 d/e = f"}},
		{"dots in quotes", "[a.\"b.c\"]\nd.\"e.f\" = 1\n", []string{"2 a/b.c/d/e.f = 1"}},
		{"an array over lines", "a = [\n  \"x\", # one\n  \"y\",\n]\nb = 1\n", []string{"1 a = x|y", "5 b = 1"}},
		{"a list of tables", "[[a.b]]\nc = 1\n", []string{"2 a/b/c = 1"}},
		{"what is not understood", "a = {b = 1}\nc =\nd = [1\n# e = 1\n", []string{}},
	} {
		if got := inShort(tomlSettings(test.text)); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s:\n got %q\nwant %q", test.name, got, test.want)
		}
	}
}

// A file made to be slow to read is read in reasonable time.
func TestUnclosedLists(t *testing.T) {
	text := strings.Repeat("a: [\n", maxProxyFile/5)
	start := time.Now()
	yamlSettings(text)
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %s", took)
	}
}

func FuzzKeyedText(f *testing.F) {
	f.Add("a:\n - b: [\n - ]\n\"c: d\n---\n")
	f.Add("[a.\"b]\nc = [\"\n]\n[]\n=\n")
	f.Fuzz(func(t *testing.T, text string) {
		lines := strings.Count(text, "\n") + 1
		for _, s := range append(yamlSettings(text), tomlSettings(text)...) {
			if len(s.keys) == 0 || s.line < 1 || s.line > lines {
				t.Errorf("%+v", s)
			}
		}
	})
}
