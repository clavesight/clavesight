package java

import (
	"slices"
	"testing"
)

// What Java 21 and 27 gave for the same text, asked with Security.getProperty.
func TestReadProperties(t *testing.T) {
	text := "# comment\n! also a comment\n\n  # and an indented one\n" +
		"one = x  \n" +
		"two=\\u0041B\\:C\n" +
		"three=one\\\n   # two\\\n\n" + // the rest of a line is no comment, and a blank line ends it
		"a\\:b\\ c=colon\n" +
		"tab=x\\ty\\n\\r\\f\n" +
		"spaced=SSLv3, \\ \nTLSv1\n" + // a space after the "\": the setting ends there
		"escaped=C:\\\\temp\\\\\nnext: value\n" +
		"cr=1\rcr2=2\r\n" +
		"\fff\f3\n" +
		"equals==y=z\n" +
		"bare\n" +
		"bad=\\u00\n" +
		"include other.properties\n" +
		"last=a\\\n  b\\"
	want := []property{{"one", "x  "}, {"two", "AB:C"}, {"three", "one# two"}, {"a:b c", "colon"}, {"tab", "x\ty\n\r\f"},
		{"spaced", "SSLv3,  "}, {"TLSv1", ""}, {"escaped", `C:\temp\`}, {"next", "value"}, {"cr", "1"}, {"cr2", "2"},
		{"ff", "3"}, {"equals", "=y=z"}, {"bare", ""}, {"bad", `\u00`}, {"include", "other.properties"}, {"last", "ab"}}
	got := readProperties(text)
	for i := range max(len(got), len(want)) {
		if i >= len(got) || i >= len(want) || got[i] != want[i] {
			t.Fatalf("setting %d:\ngot  %q\nwant %q", i, got[min(i, len(got)):], want[min(i, len(want)):])
		}
	}
	if got := readProperties(`key\`); !slices.Equal(got, []property{{"key", ""}}) {
		t.Errorf("a key cut short: %q", got)
	}
}
