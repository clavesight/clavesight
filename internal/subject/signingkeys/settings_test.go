package signingkeys

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Each expectation in this file is what the package manager itself said of
// the same settings: "apt-get indextargets" (apt 3.0.4), "dnf config-manager
// --dump" (dnf 4.20 on AlmaLinux 10) and "pkg -vv" (pkg 2.9.2 on FreeBSD 15.1).

// keyringLines gives each keyring as "PATH: REPOSITORIES", global ones with a "*".
func keyringLines(keyrings []Keyring) string {
	lines := []string{}
	for _, k := range keyrings {
		line := k.Path + ": " + strings.Join(k.Repositories, ", ")
		if k.AllRepositories {
			line = "*" + line
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func TestAptSettings(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/apt/sources.list", `deb [arch=amd64 trusted=yes] https://a.example/trusted stable main # comment
deb [signed-by="/k/quoted.gpg"] https://b.example/quoted stable main
deb [ signed-by=/k/1.gpg,/k/2.gpg arch=amd64 ] https://c.example/two stable main
deb cdrom:[Debian GNU/Linux 13 _Trixie_ - Official]/ trixie main
deb [signed-by=0123456789ABCDEF0123456789ABCDEF01234567] https://e.example/fingerprint stable main
deb [trusted=no] https://f.example/never ./
deb [ Signed-By=/k/case.gpg ] https://g.example/case stable main
deb https://h.example/exact ./
deb [arch=amd64]
deb https://no-suite.example
rpm https://not-apt.example stable main
# deb https://comment.example stable main
`)
	write(t, root, "etc/apt/sources.list.d/x.sources", `Types: deb
URIs: https://s1.example/multi https://s1.example/mirror
Suites: one one-security
Signed-By: /k/3.gpg /k/4.gpg
# a comment
Trusted: yes

Enabled: false
URIs: https://s2.example/off
Suites: x

Enabled: 0
URIs: https://s3.example/zero
Suites: x

Enabled: maybe
types: deb
uris: https://s4.example/lower
suites: x
signed-by:
# a comment
 /k/5.gpg

Suites: no-address
`)
	other := "deb https://i.example/other x main\n"
	write(t, root, "etc/apt/sources.list.d/two.names.list", other)
	for _, passedOver := range []string{".hidden.list", "a space.list", "copy~.list", "old.list.save"} {
		write(t, root, "etc/apt/sources.list.d/"+passedOver, "deb https://passed-over.example x main\n")
	}
	write(t, root, "etc/apt/trusted.gpg", "key")
	write(t, root, "etc/apt/trusted.gpg.d/b.gpg", "key")
	write(t, root, "etc/apt/trusted.gpg.d/.b.gpg", "key")

	keyrings, unsigned := AptKeyrings(root)
	without := "https://a.example/trusted stable, cdrom:[Debian GNU/Linux 13 _Trixie_ - Official]/ trixie, " +
		"https://e.example/fingerprint stable, https://f.example/never ./, https://g.example/case stable, " +
		"https://h.example/exact ./, https://i.example/other x"
	multi := ": https://s1.example/multi one, https://s1.example/mirror one\n"
	want := "/k/quoted.gpg: https://b.example/quoted stable\n" +
		"/k/1.gpg: https://c.example/two stable\n/k/2.gpg: https://c.example/two stable\n" +
		"/k/3.gpg" + multi + "/k/4.gpg" + multi + "/k/5.gpg: https://s4.example/lower x\n" +
		"*/etc/apt/trusted.gpg: " + without + "\n*/etc/apt/trusted.gpg.d/b.gpg: " + without
	if got := keyringLines(keyrings); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := strings.Join(unsigned, ", "); got != "https://a.example/trusted stable, https://s1.example/multi one, https://s1.example/mirror one" {
		t.Errorf("not checked: %s", got)
	}
	if keyrings, unsigned := AptKeyrings(t.TempDir()); len(keyrings) != 0 || len(unsigned) != 0 {
		t.Errorf("a machine without apt: %v, %v", keyrings, unsigned)
	}
}

func TestAptSwitch(t *testing.T) {
	for _, word := range []string{"yes", "True", "with", "on", "enable", "1", " yes "} {
		if on, known := aptSwitch(word); !on || !known {
			t.Errorf("%q is on", word)
		}
	}
	for _, word := range []string{"no", "FALSE", "without", "off", "disable", "0"} {
		if on, known := aptSwitch(word); on || !known {
			t.Errorf("%q is off", word)
		}
	}
	for _, word := range []string{"", "2", "maybe"} {
		if _, known := aptSwitch(word); known {
			t.Errorf("%q is neither", word)
		}
	}
}

func TestRPMSettings(t *testing.T) {
	repositories := `[keys]
gpgcheck=1
gpgkey=file:///k/1, file:///k/2
   file:///k/3	file:///k/4

[plain]
gpgkey=/k/plain file:/k/one
[quoted]
gpgkey="file:///k/quoted"
[last]
gpgkey=file:///k/first
gpgkey=file:///k/last
[variables]
gpgkey=file:///k/$releasever-${releasever_major}-$releasever_minor-$mine
[web]
gpgkey=https://example.test/key file:///k/not-there
[off1]
enabled=False
gpgkey=file:///k/off
[off2]
enabled = off
gpgkey=file:///k/off
[off3]
Enabled=NO
gpgcheck=0
[unchecked]
gpgcheck = No
gpgkey=file:///k/unchecked
[only-the-list]
gpgcheck=0
repo_gpgcheck=1
gpgkey=file:///k/list
; a comment
[says-nothing]
baseurl=https://example.test/
   file:///k/not-a-key
`
	keys := "/k/1: keys\n/k/10-10-2-ours: variables\n/k/2: keys\n/k/3: keys\n/k/4: keys\n/k/last: last\n/k/list: only-the-list\n" +
		"/k/one: plain\n/k/plain: plain\n/k/quoted: quoted"
	for _, test := range []struct{ what, main, keys, unsigned string }{
		{"dnf.conf checks", "[main]\ngpgcheck=1\n", keys, "unchecked"},
		{"no dnf.conf", "", keys, "unchecked"},
		{"dnf.conf without a word on it", "[main]\nbest=True\n", keys, "unchecked"},
		{"dnf.conf checks nothing", "[main]\ngpgcheck=0\n", "/k/1: keys\n/k/2: keys\n/k/3: keys\n/k/4: keys\n/k/list: only-the-list",
			"plain, quoted, last, variables, web, unchecked, says-nothing"},
		{"dnf.conf checks the lists", "[main]\ngpgcheck=0\nrepo_gpgcheck=1\n",
			strings.Replace(keys, "/k/variables", "", 1) + "\n/k/unchecked: unchecked", ""},
	} {
		root := t.TempDir()
		write(t, root, "etc/os-release", "ID=\"almalinux\"\nVERSION_ID=\"10.2\"\n")
		write(t, root, "etc/dnf/vars/mine", "ours\n")
		write(t, root, "etc/yum.repos.d/a.repo", repositories)
		write(t, root, "etc/yum.repos.d/a.repo.rpmsave", "[saved]\ngpgcheck=0\n")
		for _, name := range []string{"1", "2", "3", "4", "10-10-2-ours", "first", "last", "list", "one", "plain", "quoted", "off", "unchecked", "not-a-key"} {
			write(t, root, "k/"+name, "key")
		}
		if test.main != "" {
			write(t, root, "etc/dnf/dnf.conf", test.main)
		}
		keyrings, unsigned := RPMKeyrings(root)
		if got := keyringLines(keyrings); got != test.keys {
			t.Errorf("%s: got\n%s\nwant\n%s", test.what, got, test.keys)
		}
		if got := strings.Join(unsigned, ", "); got != test.unsigned {
			t.Errorf("%s: not checked: %s, want %s", test.what, got, test.unsigned)
		}
	}
}

func TestPkgSettings(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/pkg/a.conf", `# a comment
semi { url = "https://a.example/x"; signature_type = "fingerprints"; fingerprints = "/k/semi"; enabled = yes; }
single: { url: 'https://b.example/', signature_type: 'pubkey', pubkey: '/k/single.pub' } # after
offs: { url: "https://c.example/", enabled: off }
zero: { url: "https://c.example/", enabled: 0 }
nocomma: {
  url: "https://d.example/"   # note
  signature_type: "FINGERPRINTS"  # note
  fingerprints: "/k/nocomma"
}
brace:
{
  url: "https://e.example/",
  signature_type: "pubkey", pubkey: "/k/trusted/brace.pub"
}
/* block: { url: "https://f.example/" } */
"quoted name": { url: "https://g.example/", signature_type: none }
unquoted: { url: https://h.example/${ABI}/x, signature_type: fingerprints, fingerprints: /k/unq-${VERSION_MAJOR} }
notype: { url: "https://i.example/", signature_type: ""
  env: { signature_type: "pubkey" }
  mirror_type: "srv" }
`)
	for _, name := range []string{"semi", "nocomma", "unq-15"} {
		write(t, root, "k/"+name+"/trusted/key", "function: sha256;\nfingerprint: '"+name+"';\n")
	}
	write(t, root, "k/semi/trusted/empty", "function: sha256\n")
	os.MkdirAll(filepath.Join(root, "k/semi/trusted/folder"), 0o755)

	result := PkgKeyrings(root, "15.1-RELEASE")
	want := "/k/nocomma/trusted/key: nocomma\n/k/semi/trusted/key: semi\n/k/single.pub: single\n/k/trusted/brace.pub: brace\n/k/unq-15/trusted/key: unquoted"
	if got := keyringLines(result.Keyrings); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	fingerprints := []string{}
	for _, k := range result.Keyrings {
		fingerprints = append(fingerprints, k.Fingerprint)
	}
	if got := strings.Join(fingerprints, ","); got != "nocomma,semi,,,unq-15" {
		t.Errorf("fingerprints: %s", got)
	}
	// In the order of their names, as they come from one file.
	if got := strings.Join(result.Unsigned, ", "); got != "notype, quoted name" {
		t.Errorf("not checked: %s", got)
	}
}

// Settings cut short or wrong are read as far as they go, without a crash.
func TestDamagedPkgSettings(t *testing.T) {
	for text, want := range map[string]string{
		"":                            "",
		"a: { b: c":                   "a",
		"a: { b: \"c":                 "a",
		"a: { b: ${":                  "a",
		"/* a: { b: c }":              "",
		"} } a: { b: c }":             "a",
		"{ b: c } a: { b: c }":        "a",
		"a: { } # the end":            "a",
		"x: y\na: { b: c }\nz: 1":     "a",
		"a: {}\r\nb: {\r\n c: d\r\n}": "a,b",
	} {
		file := filepath.Join(t.TempDir(), "x.conf")
		os.WriteFile(file, []byte(text), 0o600)
		got := readPkgConf(file)
		if names := strings.Join(slices.Sorted(maps.Keys(got)), ","); names != want {
			t.Errorf("%q: %v, want %s", text, got, want)
		}
	}
}

func FuzzPkgSettings(f *testing.F) {
	f.Add("a: { b: \"c\"; d = ${e} } # f\n/* g */")
	f.Fuzz(func(t *testing.T, text string) {
		for text != "" { // each word leaves less of the text
			_, _, rest := nextUCL(text, len(text)%2 == 0)
			if len(rest) >= len(text) {
				t.Fatalf("no progress at %q", text)
			}
			text = rest
		}
	})
}
