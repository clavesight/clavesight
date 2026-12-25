package serviceconf

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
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

// The lines come in the order the service reads them, an included file where
// its line stands, however deep, so that the last value can be told.
func TestInOrder(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/s/main.conf", "a before\ninclude x\na after\ninclude y\n")
	write(t, root, "/etc/s/x", "a x1\ninclude deep\na x2\n")
	write(t, root, "/etc/s/deep", "a deep\n")
	write(t, root, "/etc/s/y", "a y\n")
	layout := Layout{Files: []File{{Glob: "/etc/s/main.conf"}}, Include: []string{"include"}}
	got := []string{}
	for _, line := range layout.Open(root)[0].InOrder() {
		got = append(got, filepath.Base(line.Path)+" "+strings.Join(line.Values, " "))
	}
	want := []string{"main.conf before", "x x1", "deep deep", "x x2", "main.conf after", "y y"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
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
	f.Add("server {\nserver_name a;\n}\n<VirtualHost *:1>\n</VirtualHost>\n}\n}\n{{{{\n<<\n</\n")
	braces, tags := layout, layout
	braces.Blocks, tags.Blocks = BlocksBraces, BlocksTags
	f.Fuzz(func(t *testing.T, text string) {
		root := t.TempDir()
		write(t, root, "/main.conf", text)
		readAll(root, layout)
		blockLines(root, braces)
		blockLines(root, tags)
	})
}

// blockLines reads a layout and gives each setting as "word: the blocks it
// is in" ("listen: http/server#2"), the number being the block's ID.
func blockLines(root string, layout Layout) []string {
	got := []string{}
	for _, config := range layout.Open(root) {
		config.Read(func(_ string, lines []Line) {
			for _, line := range lines {
				chain := []string{}
				for b := line.Block; b != nil; b = b.Parent {
					chain = append([]string{b.Name + "#" + strconv.Itoa(b.ID)}, chain...)
				}
				got = append(got, line.Word+": "+strings.Join(chain, "/"))
			}
		})
	}
	return got
}

// TestBlocks: each setting knows the block it is in, two blocks of one name
// are told apart, and an included file's settings are in the block that
// holds the include line.
func TestBlocks(t *testing.T) {
	files := []File{{Glob: "/etc/s/main.conf"}}
	for _, test := range []struct {
		name   string
		layout Layout
		files  map[string]string
		want   []string
	}{
		{
			name:   "nginx",
			layout: Layout{Files: files, Include: []string{"include"}, Blocks: BlocksBraces},
			files: map[string]string{
				"main.conf": "events {\n}\nhttp {\n  server {\n    listen 443 ssl;\n    server_name a.example.com b.example.com;\n" +
					"    include snippet;\n    location /x {\n      root /srv;\n    }\n  }\n  server{\n    listen 8443 ssl;\n  }\n}\nafter 1;\n",
				"snippet": "ssl_protocols TLSv1.3;\n",
			},
			// events is #1, http #2, the first server #3, its location #4,
			// the second server #5. The included file is visited first, as
			// always, and its setting is in the server that includes it.
			want: []string{"ssl_protocols: http#2/server#3", "events: ", "}: events#1", "http: ", "server: http#2",
				"listen: http#2/server#3", "server_name: http#2/server#3", "location: http#2/server#3",
				"root: http#2/server#3/location#4", "}: http#2/server#3/location#4", "}: http#2/server#3",
				"server{: http#2", "listen: http#2/server#5", "}: http#2/server#5", "}: http#2", "after: "},
		},
		{
			name:   "Apache",
			layout: Layout{Files: files, Blocks: BlocksTags},
			files: map[string]string{
				"main.conf": "Listen 443\n<VirtualHost *:443>\n  ServerName a.example.com\n  <Directory \"/var/www\">\n    Require all granted\n" +
					"  </Directory>\n</VirtualHost>\n<VirtualHost 192.0.2.1:8443>\n  SSLProtocol all\n</VirtualHost>\n",
			},
			want: []string{"listen: ", "<virtualhost: ", "servername: virtualhost#1", "<directory: virtualhost#1",
				"require: virtualhost#1/directory#2", "</directory>: virtualhost#1/directory#2", "</virtualhost>: virtualhost#1",
				"<virtualhost: ", "sslprotocol: virtualhost#3", "</virtualhost>: virtualhost#3"},
		},
		{
			// Without Blocks no line has one, and a stray "}" does no harm.
			name:   "no blocks",
			layout: Layout{Files: files},
			files:  map[string]string{"main.conf": "server {\n listen 80;\n}\n}\n"},
			want:   []string{"server: ", "listen: ", "}: ", "}: "},
		},
		{
			name:   "stray closers",
			layout: Layout{Files: files, Blocks: BlocksBraces},
			files:  map[string]string{"main.conf": "}\n}\nserver {\n listen 80;\n}\n}\nlisten 81;\n"},
			want:   []string{"}: ", "}: ", "server: ", "listen: server#1", "}: server#1", "}: ", "listen: "},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			for name, text := range test.files {
				write(t, root, "/etc/s/"+name, text)
			}
			if got := blockLines(root, test.layout); !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %q\nwant %q", got, test.want)
			}
		})
	}
}

// TestBlockArguments: a block's arguments are what follows its name.
func TestBlockArguments(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/s/main.conf", "<VirtualHost *:443 [::]:443>\n<Directory \"/var/www\">\nx 1\n</Directory>\nlocation_in_apache 1\n</VirtualHost>\n")
	apache := Layout{Files: []File{{Glob: "/etc/s/main.conf"}}, Blocks: BlocksTags}
	var inner *Block
	apache.Open(root)[0].Read(func(_ string, lines []Line) {
		for _, line := range lines {
			if line.Word == "x" {
				inner = line.Block
			}
		}
	})
	if inner == nil || inner.Name != "directory" || !reflect.DeepEqual(inner.Args, []string{"/var/www"}) {
		t.Fatalf("inner %+v", inner)
	}
	host := inner.Enclosing("virtualhost")
	if host == nil || !reflect.DeepEqual(host.Args, []string{"*:443", "[::]:443"}) || inner.Enclosing("server") != nil {
		t.Errorf("host %+v", host)
	}
	var none *Block
	if none.Enclosing("server") != nil {
		t.Error("a nil block holds nothing")
	}
}

// TestBlockDepthIsLimited: a file that opens blocks without end does not
// grow the chain without limit.
func TestBlockDepthIsLimited(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/s/main.conf", strings.Repeat("a {\n", 500)+"x 1\n")
	depth := 0
	nginx := Layout{Files: []File{{Glob: "/etc/s/main.conf"}}, Blocks: BlocksBraces}
	nginx.Open(root)[0].Read(func(_ string, lines []Line) {
		for _, line := range lines {
			if line.Word == "x" {
				depth = depthOf(line.Block)
			}
		}
	})
	if depth != maxBlockDepth {
		t.Errorf("depth %d, want %d", depth, maxBlockDepth)
	}
}

// TestSharedFiles: a file that several blocks include is read for each of them by InOrder,
// and once by Read. One made to include itself over and over ends.
func TestSharedFiles(t *testing.T) {
	t.Parallel()
	count := func(root string) (inOrder, read int) {
		for _, line := range Nginx.Open(root)[0].InOrder() {
			if line.Word == "x" {
				inOrder++
			}
		}
		Nginx.Open(root)[0].Read(func(_ string, lines []Line) {
			for _, line := range lines {
				if line.Word == "x" {
					read++
				}
			}
		})
		return inOrder, read
	}
	shared := func(main, file string) string {
		root := t.TempDir()
		write(t, root, "/etc/nginx/nginx.conf", main)
		write(t, root, "/etc/nginx/shared", file)
		return root
	}
	const block = "server { include shared; include shared; }\n"
	if inOrder, read := count(shared(strings.Repeat(block, 3), "x 1;")); inOrder != 3 || read != 1 {
		t.Errorf("three blocks: %d in order and %d read, want 3 and 1", inOrder, read)
	}
	if inOrder, _ := count(shared(block, "x 1; "+strings.Repeat(block, 50))); inOrder != 1 {
		t.Errorf("a file that includes itself was read %d times", inOrder)
	}
	// Far more blocks than is allowed: it stops at the limit.
	if inOrder, _ := count(shared(strings.Repeat(block, 20000), "x 1;")); inOrder != maxRepeated/minRepeated+1 {
		t.Errorf("many blocks: read %d times, want %d", inOrder, maxRepeated/minRepeated+1)
	}
}
