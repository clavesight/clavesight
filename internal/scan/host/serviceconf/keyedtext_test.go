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
		values := strings.Join(s.values, "|")
		if s.unread {
			values = "(unread)"
		}
		found = append(found, fmt.Sprintf("%d %s = %s", s.line, strings.Join(s.keys, "/"), values))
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
		{"what is not understood", "d: *x\ne: |\n  text: 1\n\n  b: 2\nf: [1\ng: {a: 1\nh: 2\n", []string{"1 d = (unread)", "2 e = (unread)", "6 f = (unread)", "7 g = (unread)", "8 h = 2"}},
		{"names for aliases", "a: &x\n  b: 1\nc: &y 2\n", []string{"2 a/b = 1", "3 c = 2"}},
		{"a map in braces", "a: {b: 1, 'c d': [x, y], e: {f: \"g, h\"}, i: , j: [], k: http://x:1} # z\nl: 2\n",
			[]string{"1 a/b = 1", "1 a/c d = x|y", "1 a/e/f = g, h", "1 a/j = ", "1 a/k = http://x:1", "2 l = 2"}},
		{"braces over lines", "a:\n  b: { # one\n    c: 1, # two\n    d: *x }\n  e: 2\n", []string{"3 a/b/c = 1", "4 a/b/d = (unread)", "5 a/e = 2"}},
		{"maps in a list in brackets", "a: [ {b: 1}, {b: 2} ]\nc: [\n  { d: [3] },\n]\ne: 4\n", []string{"1 a/b = 1", "1 a/b = 2", "3 c/d = 3", "5 e = 4"}},
		{"items in braces", "a:\n- { b: 1 }\n- { b: 2 }\nc: 3\n", []string{"2 a/b = 1", "3 a/b = 2", "4 c = 3"}},
		{"JSON", "{\n  \"a\": {\"b\":[\"x\",\"y\"],\n    \"c\": \"\\\"}\", \"d\": 1}\n}\n", []string{"2 a/b = x|y", "3 a/c = \\\"}", "3 a/d = 1"}},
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
	f.Add("a: {b: [{c: 1}, x], \"d: *y}\n- {\n- [[\n")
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

// Two maps with the same keys are told apart, however they are written.
func TestYAMLMaps(t *testing.T) {
	for _, text := range []string{
		"a:\n- t:\n    x: 1\n    y: 2\n- t:\n    x: 3\n",
		"a:\n- t: {x: 1, y: 2}\n- t: {x: 3}\n",
		"{a: [{t: {x: 1, y: 2}}, {t: {x: 3}}]}",
	} {
		got := yamlSettings(text)
		if len(got) != 3 || got[0].ids[len(got[0].ids)-1] != got[1].ids[len(got[1].ids)-1] || got[1].ids[len(got[1].ids)-1] == got[2].ids[len(got[2].ids)-1] {
			t.Errorf("%q: %+v", text, got)
		}
	}
}

// Brackets that are never closed, or far too deep, do not take long or fail.
func TestYAMLBadBrackets(t *testing.T) {
	start := time.Now()
	for _, text := range []string{strings.Repeat("a: {\n", 200000), strings.Repeat("{", 1<<20), strings.Repeat("a: [{", 200000), "{]", "{a: ]}", "[{,:}]", "{\"a", "{a: \"\\"} {
		yamlSettings(text)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %v", took)
	}
}
