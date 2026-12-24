package processreport

import (
	"slices"
	"testing"
)

func TestNodeOptions(t *testing.T) {
	for value, want := range map[string][]string{
		"":                             {},
		"  ":                           {},
		"--tls-max-v1.2":               {"--tls-max-v1.2"},
		`--tls_max_v1.2  "--a_b=c_d"`:  {"--tls-max-v1.2", "--a-b=c_d"},
		`--require "./my file.js" --x`: {"--require", "./my file.js", "--x"},
		`--title="a \"b\" \\"`:         {`--title=a "b" \`},
		`--title=a\b`:                  {`--title=a\b`},
		`--title="--tls-max-v1.2 --no`: {}, // Node.js does not start
		`--title="x --tls-max-v1.2" --c_d a_file`: {"--title=x --tls-max-v1.2", "--c-d", "a_file"},
	} {
		if got := NodeOptions(value); !slices.Equal(got, want) {
			t.Errorf("%q: got %q, want %q", value, got, want)
		}
	}
}

func TestIsNode(t *testing.T) {
	for name, want := range map[string]bool{"node": true, "node.exe": true, "nodejs": true, "node-24": true, "node22": true,
		"node_exporter": false, "nodemon": false, "node-red": false, "": false} {
		if got := (Program{Name: name}).IsNode(); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func FuzzNodeOptions(f *testing.F) {
	f.Add(`--a_b="c \" d" --tls-max-v1.2`)
	f.Fuzz(func(t *testing.T, value string) {
		size := 0
		for _, option := range NodeOptions(value) {
			size += len(option)
		}
		if size > len(value) {
			t.Errorf("%q: more came out than went in", value)
		}
	})
}
