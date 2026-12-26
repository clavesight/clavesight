package sysconfig

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/clavesight/clavesight/internal/scan/host/containers"
)

// opensslChain leads to the section [c], in which a text put after it then is.
const opensslChain = "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\n"

// TestOpenSSLIncludes follows included files as OpenSSL 3.5 was seen to. Each case
// has the openssl.cnf, other files by name, and the settings that count with the
// file that has them.
func TestOpenSSLIncludes(t *testing.T) {
	const own = " @/ssl/openssl.cnf"
	for name, test := range map[string]struct {
		text   string
		files  map[string]string
		want   []string
		unread string // part of the one message, "" for none
	}{
		"in the section of the line": {opensslChain + ".include /x/a.cnf\n", map[string]string{"/x/a.cnf": "Groups = X25519\n"}, []string{"Groups = X25519 @/x/a.cnf"}, ""},
		"with = and quotes":          {opensslChain + ".include = \"/x/a.cnf\"\n", map[string]string{"/x/a.cnf": "Groups = X25519\n"}, []string{"Groups = X25519 @/x/a.cnf"}, ""},
		"a section of its own":       {opensslChain + "[z]\n.include /x/a.cnf\n", map[string]string{"/x/a.cnf": "[c]\nGroups = X25519\n"}, []string{"Groups = X25519 @/x/a.cnf"}, ""},
		"its last section goes on":   {opensslChain + ".include /x/a.cnf\nGroups = X25519\n", map[string]string{"/x/a.cnf": "[z]\nq = 1\n"}, nil, ""},
		"the later one counts":       {opensslChain + "Groups = X448\n.include /x/a.cnf\n", map[string]string{"/x/a.cnf": "Groups = X25519\n"}, []string{"Groups = X25519 @/x/a.cnf"}, ""},
		"both names of the list":     {opensslChain + "Groups = X25519\nCurves = X448\n", nil, []string{"Curves = X448" + own}, ""},
		"the policy, then Curves":    {opensslChain + ".include /etc/crypto-policies/back-ends/o.config\nCurves = X448\n", map[string]string{"/etc/crypto-policies/back-ends/o.config": "Groups = X25519\n"}, []string{"Curves = X448" + own}, ""},
		"Curves, then the policy":    {opensslChain + "Curves = X448\n.include /etc/crypto-policies/back-ends/o.config\n", map[string]string{"/etc/crypto-policies/back-ends/o.config": "Groups = X25519\n"}, nil, ""},
		"one after the line":         {opensslChain + ".include /x/a.cnf\nGroups = X448\n", map[string]string{"/x/a.cnf": "Groups = X25519\n"}, []string{"Groups = X448" + own}, ""},
		"the whole chain":            {".include /x/a.cnf\n", map[string]string{"/x/a.cnf": opensslChain + "Groups = X25519\n"}, []string{"Groups = X25519 @/x/a.cnf"}, ""},
		"one includes another":       {opensslChain + ".include /x/a.cnf\n", map[string]string{"/x/a.cnf": ".include /x/b.cnf\n", "/x/b.cnf": "Groups = X25519\n"}, []string{"Groups = X25519 @/x/b.cnf"}, ""},
		"itself":                     {opensslChain + ".include /ssl/openssl.cnf\nGroups = X448\n", nil, []string{"Groups = X448" + own}, ""},
		"not there":                  {opensslChain + ".include /x/a.cnf\nGroups = X448\n", nil, []string{"Groups = X448" + own}, ""},
		"no such directive":          {opensslChain + ".included /x/a.cnf\n.include/x/a.cnf\n.include\n.include =\n", map[string]string{"/x/a.cnf": "Groups = X25519\n"}, nil, ""},
		"a folder": {opensslChain + ".include /x\n", map[string]string{"/x/a.CONF": "Groups = X25519\n", "/x/b.txt": "MaxProtocol = TLSv1.2\n", "/x/c.cnf/d.cnf": "MaxProtocol = TLSv1.2\n"},
			[]string{"Groups = X25519 @/x/a.CONF"}, ""},
		"a folder that a folder's file includes": {opensslChain + ".include /x\n", map[string]string{"/x/a.cnf": ".include /y\n.include /y/b.cnf\n", "/y/a.cnf": "Groups = X25519\n", "/y/b.cnf": "MaxProtocol = TLSv1.2\n"},
			[]string{"MaxProtocol = TLSv1.2 @/y/b.cnf"}, ""},
		"includedir": {".pragma includedir:/x\n" + opensslChain + ".include a.cnf\n", map[string]string{"/x/a.cnf": "Groups = X25519\n"}, []string{"Groups = X25519 @/x/a.cnf"}, ""},
		"a relative name": {opensslChain + ".include a.cnf\n", map[string]string{"/ssl/a.cnf": "Groups = X25519\n"}, nil,
			"`a.cnf`, which `/ssl/openssl.cnf` includes, was not read: its name is not a full path"},
		"a variable":         {"d = /x\n" + opensslChain + ".include $d/a.cnf\n", map[string]string{"/x/a.cnf": "Groups = X25519\n"}, []string{"Groups = X25519 @/x/a.cnf"}, ""},
		"a variable not set": {opensslChain + ".include $d/a.cnf\n", map[string]string{"/x/a.cnf": "Groups = X25519\n"}, nil, "has a variable in it"},
		"a variable's value": {"g = X25519\n" + opensslChain + "Groups = X448:${g}\n[default]\ng = P-256\n", nil, []string{"Groups = X448:X25519" + own}, ""},
		"in round brackets":  {"g = X25519\n" + opensslChain + "Groups = $(g)\n", nil, []string{"Groups = X25519" + own}, ""},
		"of its own section": {"g = X25519\n" + opensslChain + "g = X448\nGroups = $g\n", nil, []string{"Groups = X448" + own}, ""},
		"of another section": {"[o]\ng = X25519\n[default]\n" + opensslChain + "Groups = $o::g:${o::g}\n", nil, []string{"Groups = X25519:X25519" + own}, ""},
		"set later":          {opensslChain + "Groups = $g\ng = X25519\n", nil, []string{"Groups = $g" + own}, ""},
		"in quotes":          {"g = X25519\n" + opensslChain + "Groups = \"$g\"\n", nil, []string{"Groups = $g" + own}, ""},
		"dollars in names":   {".pragma dollarid:on\ng = X25519\n" + opensslChain + "Groups = $g:${g}\n", nil, []string{"Groups = $g:X25519" + own}, ""},
		"another section's setting, and a line in two parts": {opensslChain + "[z]\nc::Groups = X25519:\\\nX448\n", nil, []string{"Groups = X25519:X448" + own}, ""},
		// Red Hat's policy file ends in a section of its own, and what comes before the
		// line is set again by the policy.
		"after the crypto policy": {opensslChain + "MinProtocol = TLSv1.2\nGroups = X448\n.include /etc/crypto-policies/back-ends/o.config\nMaxProtocol = TLSv1.2\n",
			map[string]string{"/etc/crypto-policies/back-ends/o.config": "Groups = X25519\n[req]\ndefault_bits = 2048\n"}, []string{"MinProtocol = TLSv1.2" + own}, ""},
	} {
		root := t.TempDir()
		write(t, root, "/ssl/openssl.cnf", test.text)
		for file, text := range test.files {
			write(t, root, file, text)
		}
		// Read as a folder with a system's files in it, and as a container's.
		for _, read := range []func() (*OpenSSLConfig, error){
			func() (*OpenSSLConfig, error) { return ReadOpenSSLConfig(root, "/ssl") },
			func() (*OpenSSLConfig, error) {
				return ReadOpenSSLConfigIn(containers.Rooted(root), "/ssl/openssl.cnf", IncludesFrom{})
			},
		} {
			config, err := read()
			if err != nil || config == nil {
				t.Fatalf("%s: %v", name, err)
			}
			got := []string{}
			for _, setting := range config.Defaults {
				got = append(got, setting.Text+" @"+filepath.ToSlash(setting.File))
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("%s: got %q, want %q", name, got, test.want)
			}
			if (test.unread == "") != (len(config.Unread) == 0) || !strings.Contains(strings.ReplaceAll(strings.Join(config.Unread, "\n"), `\`, "/"), test.unread) {
				t.Errorf("%s: unread %q", name, config.Unread)
			}
			if name == "itself" && len(config.Settings) != 1 {
				t.Errorf("%s: read again: %q", name, config.Settings)
			}
			for _, included := range config.IncludedSettings() {
				if included.Path == config.Path {
					t.Errorf("%s: %+v is not included", name, included)
				}
			}
		}
	}
}

// This machine's own files are read by their real names.
func TestOpenSSLIncludesOnThisMachine(t *testing.T) {
	root := filepath.ToSlash(t.TempDir())
	write(t, root, "/openssl.cnf", opensslChain+".include "+root+"/more\n")
	write(t, root, "/more/a.cnf", "Groups = X25519\n")
	config, err := ReadNamedOpenSSLConfig("/", root+"/openssl.cnf", IncludesFrom{})
	if err != nil || config == nil || len(config.Defaults) != 1 || config.Defaults[0].File != root+"/more/a.cnf" {
		t.Errorf("%+v, %v", config, err)
	}
}

// A provider that an included file switches on counts: OpenSSL's own FIPS settings
// are made as such a file (fipsmodule.cnf).
func TestOpenSSLIncludedProvider(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/ssl/openssl.cnf", "openssl_conf = i\n.include /ssl/fipsmodule.cnf\n[i]\nproviders = p\n[p]\nfips = fips_sect\nbase = base_sect\n[base_sect]\nactivate = 1\n")
	write(t, root, "/ssl/fipsmodule.cnf", "[fips_sect]\nactivate = 1\nmodule-mac = 00\n")
	config, err := ReadOpenSSLConfig(root, "/ssl")
	if err != nil || !slices.Equal(config.Providers, []string{"base", "fips"}) {
		t.Errorf("%+v, %v", config, err)
	}
}

// Files that include each other many times over are given up on, once.
func TestOpenSSLManyIncludes(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/ssl/openssl.cnf", strings.Repeat(".include /x/a.cnf\n", 1000))
	write(t, root, "/x/a.cnf", strings.Repeat(".include /x/b.cnf\n", 1000))
	write(t, root, "/x/b.cnf", "")
	config, err := ReadOpenSSLConfig(root, "/ssl")
	if err != nil || len(config.Unread) != 1 || !strings.Contains(config.Unread[0], "too many files") {
		t.Errorf("%q, %v", config.Unread, err)
	}
}

// Where a name that is not full starts (tried with OpenSSL 3.5, 2026-12-26: a server with
// each, and which group it then accepted).
func TestOpenSSLRelativeIncludes(t *testing.T) {
	const line, pragma = ".include more.cnf\n", ".pragma includedir:/pragma\n"
	for name, test := range map[string]struct {
		text   string
		from   IncludesFrom
		want   string // the file with the setting, "" for none
		unread bool
	}{
		"the program's folder":     {opensslChain + line, IncludesFrom{Folder: "/cwd"}, "/cwd/more.cnf", false},
		"the variable":             {opensslChain + line, IncludesFrom{Variable: "/env"}, "/env/more.cnf", false},
		"the variable before it":   {opensslChain + line, IncludesFrom{Variable: "/env", Folder: "/cwd"}, "/env/more.cnf", false},
		"an empty variable":        {opensslChain + line, IncludesFrom{Variable: "/", Folder: "/cwd"}, "", false},
		"the pragma":               {pragma + opensslChain + line, IncludesFrom{Folder: "/cwd"}, "/pragma/more.cnf", false},
		"the variable, pragma too": {pragma + opensslChain + line, IncludesFrom{Variable: "/env"}, "/env/more.cnf", false},
		"a pragma from the folder": {".pragma includedir:in\n" + opensslChain + line, IncludesFrom{Folder: "/cwd"}, "/cwd/in/more.cnf", false},
		"a folder":                 {opensslChain + ".include in\n", IncludesFrom{Folder: "/cwd"}, "/cwd/in/more.cnf", false},
		"a dot":                    {opensslChain + ".include ./more.cnf\n", IncludesFrom{Variable: "/env"}, "/env/more.cnf", false},
		"in an included file":      {".include /ssl/chain.cnf\n", IncludesFrom{Variable: "/env"}, "/env/more.cnf", false},
		"not beside the file":      {opensslChain + ".include beside.cnf\n", IncludesFrom{Folder: "/cwd"}, "", true}, // the program can have moved
		"nothing known":            {opensslChain + line, IncludesFrom{}, "", true},
		"no such file":             {opensslChain + line, IncludesFrom{Variable: "/none"}, "", false},
	} {
		root := t.TempDir()
		write(t, root, "/ssl/openssl.cnf", test.text)
		write(t, root, "/ssl/chain.cnf", opensslChain+line)
		for _, file := range []string{"/ssl/beside.cnf", "/cwd/more.cnf", "/cwd/in/more.cnf", "/env/more.cnf", "/pragma/more.cnf"} {
			write(t, root, file, "Groups = X25519\n")
		}
		config, err := ReadOpenSSLConfigIn(containers.Rooted(root), "/ssl/openssl.cnf", test.from)
		if err != nil || config == nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := ""
		for _, setting := range config.Defaults {
			got += filepath.ToSlash(setting.File)
		}
		if got != test.want || (len(config.Unread) > 0) != test.unread || !config.RelativeIncludes {
			t.Errorf("%s: %q, unread %q, relative %t", name, got, config.Unread, config.RelativeIncludes)
		}
	}
}
