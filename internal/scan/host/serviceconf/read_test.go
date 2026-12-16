package serviceconf

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// write puts a file under root.
func write(t testing.TB, root, name, text string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// readAll reads a layout's configurations under root and gives each line
// as "file: word value value".
func readAll(root string, layout Layout) []string {
	got := []string{}
	for _, config := range layout.Open(root) {
		config.Read(func(path string, lines []Line) {
			for _, line := range lines {
				got = append(got, filepath.Base(path)+": "+strings.Join(append([]string{line.Word}, line.Values...), " "))
			}
		})
	}
	return got
}

func TestRead(t *testing.T) {
	files := []File{{Glob: "/etc/s/main.conf"}}
	for _, test := range []struct {
		name   string
		layout Layout
		files  map[string]string
		want   []string
	}{
		{
			// An included file is visited before the file that names it;
			// a file that includes itself is read once.
			name:   "includes",
			layout: Layout{Files: files, Include: []string{"include"}},
			files: map[string]string{
				"main.conf":     "# a comment\nA one;\ninclude conf.d/*.conf;\ninclude main.conf\nb = \"two\" # why\n",
				"conf.d/x":      "not matched\n",
				"conf.d/y.conf": "c three\n",
			},
			want: []string{"y.conf: c three", "main.conf: a one", "main.conf: b two"},
		},
		{
			name:   "includes read last",
			layout: Layout{Files: files, Include: []string{"include"}, IncludesLast: true},
			files:  map[string]string{"main.conf": "include more\na one\n", "more": "b two\n"},
			want:   []string{"main.conf: a one", "more: b two"},
		},
		{
			name:   "sections",
			layout: Layout{Files: files, Include: []string{"!include"}, Sections: []string{"mysqld"}},
			files: map[string]string{
				"main.conf": "a outside\n[client]\nb client\n!include more\n[mysqld-8.0]\nc server\n",
				"more":      "[mysqld]\nd included\n",
			},
			want: []string{"more: d included", "main.conf: c server"},
		},
		{
			name:   "macros",
			layout: Layout{Files: files, Macros: true},
			files:  map[string]string{"main.conf": "DIR = /etc/s\ncert = DIR/a.crt\nkey = UNDEFINED/a.key\n"},
			want:   []string{"main.conf: dir /etc/s", "main.conf: cert /etc/s/a.crt", "main.conf: key"},
		},
		{
			name:   "words written as two, and lists",
			layout: Layout{Files: files, JoinWords: true, Several: true},
			files:  map[string]string{"main.conf": "tls certfile = /a, /b\n"},
			want:   []string{"main.conf: tls_certfile /a /b"},
		},
		{
			name:   "LDIF",
			layout: Layout{Files: files, LDIF: true},
			files:  map[string]string{"main.conf": "olcTLSCertificateFile: /a\n"},
			want:   []string{"main.conf: olctlscertificatefile /a"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			for name, text := range test.files {
				write(t, root, "/etc/s/"+name, text)
			}
			if got := readAll(root, test.layout); !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %q\nwant %q", got, test.want)
			}
		})
	}
}

// FuzzRead checks that no configuration file, which anyone who can write
// one decides the content of, makes reading crash or hang.
func FuzzRead(f *testing.F) {
	f.Add("include conf.d/*\nA = /b\ncert = A/c;\n[mysqld]\nssl_cert: <\"x\", $y\n")
	f.Add("include main.conf\ninclude .\ninclude /\nAAAA = AAAAAAAA\n")
	f.Add("a = b,\n c\n# d\n\te\n f\n")
	layout := Layout{Files: []File{{Glob: "/main.conf"}}, Include: []string{"include"},
		Macros: true, Several: true, LDIF: true, JoinWords: true,
		Continued: true}
	f.Fuzz(func(t *testing.T, text string) {
		root := t.TempDir()
		write(t, root, "/main.conf", text)
		readAll(root, layout)
	})
}
