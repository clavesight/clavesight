package libfiles

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/clavesight/clavesight/internal/data/catalogue"
)

func TestSSHLibraries(t *testing.T) {
	const crypto = "OpenSSL 4.1.1 1 Dec 2026"
	for name, c := range map[string]struct {
		files         map[string]string
		file          string
		library, seen string // the version, and what it was built with
	}{
		"Paramiko from pip": {map[string]string{"paramiko/transport.py": "_preferred_kex = (", "paramiko-5.1.0.dist-info/METADATA": "", "cryptography-51.0.1.dist-info/METADATA": "",
			"cryptography/hazmat/bindings/_rust/x.pyi": "", "cryptography/hazmat/bindings/_rust.abi3.so": "\x00" + crypto + "\x00"}, "paramiko/transport.py", catalogue.Paramiko, "5.1.0 cryptography 51.0.1 OpenSSL 4.1.1"},
		"Paramiko of Debian": {map[string]string{"paramiko/transport.py": "_preferred_kex = (", "paramiko-3.5.1.egg-info/PKG-INFO": "", "paramiko-old.txt": "", "cryptography-43.0.0.dist-info/METADATA": "",
			"cryptography/hazmat/bindings/_rust.abi3.so": "nothing"}, "paramiko/transport.py", catalogue.Paramiko, "3.5.1 cryptography 43.0.0"},
		"an older egg":                 {map[string]string{"paramiko/transport.py": "_preferred_kex = (", "paramiko-3.4.0-py3.11.egg-info": ""}, "paramiko/transport.py", catalogue.Paramiko, "3.4.0"},
		"by the package's own file":    {map[string]string{"paramiko/transport.py": "_preferred_kex = (", "paramiko/_version.py": "__version_info__ = (3, 5, 1)\n"}, "paramiko/transport.py", catalogue.Paramiko, "3.5.1"},
		"two versions":                 {map[string]string{"asyncssh/kex_dh.py": "register_kex_alg(", "asyncssh-2.1.0.dist-info/METADATA": "", "asyncssh-2.2.0.dist-info/METADATA": ""}, "asyncssh/kex_dh.py", catalogue.AsyncSSH, ""},
		"AsyncSSH":                     {map[string]string{"asyncssh/kex_dh.py": "register_kex_alg(", "asyncssh/version.py": "__author__ = 'x'\n__version__ = '2.25.0'\n"}, "asyncssh/kex_dh.py", catalogue.AsyncSSH, "2.25.0"},
		"ssh2":                         {map[string]string{"node_modules/ssh2/lib/protocol/constants.js": "const DEFAULT_KEX = [", "node_modules/ssh2/package.json": "{ \"name\": \"ssh2\", \"version\": \"1.17.0\" }"}, "node_modules/ssh2/lib/protocol/constants.js", catalogue.NodeSSH2, "1.17.0"},
		"Net::SSH":                     {map[string]string{"lib/net/ssh/transport/algorithms.rb": "DEFAULT_ALGORITHMS = {", "lib/net/ssh/version.rb": "MAJOR = 8\n # x\n MINOR = 3\n TINY  = 1\n"}, "lib/net/ssh/transport/algorithms.rb", catalogue.NetSSH, "8.3.1"},
		"no version":                   {map[string]string{"net/ssh/transport/algorithms.rb": "DEFAULT_ALGORITHMS = {"}, "net/ssh/transport/algorithms.rb", catalogue.NetSSH, ""},
		"something else with the name": {map[string]string{"paramiko/transport.py": "bus = 1"}, "paramiko/transport.py", "", ""},
	} {
		root := t.TempDir()
		for file, text := range c.files {
			full := filepath.Join(root, filepath.FromSlash(file))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		file := filepath.Join(root, filepath.FromSlash(c.file))
		if !IsSSHLibrary(file) {
			t.Errorf("%s: not picked", name)
		}
		got, found, err := IdentifySSHLibrary(file)
		if err != nil || found != (c.library != "") {
			t.Errorf("%s: %t, %v", name, found, err)
			continue
		}
		seen := got.Version
		for _, part := range got.BuiltWith {
			seen += " " + part
		}
		if got.Name != c.library || seen != c.seen {
			t.Errorf("%s: %s %q, want %s %q", name, got.Name, seen, c.library, c.seen)
		}
	}
	for _, file := range []string{"/x/transport.py", "/x/myparamiko/transport.py", "/x/paramiko/transport.py/x", "transport.py"} {
		if IsSSHLibrary(file) {
			t.Errorf("%s is picked", file)
		}
	}
	names := []string{}
	for _, library := range sshLibraries {
		names = append(names, library.name)
		if !catalogue.IsSSHLibrary(library.name) {
			t.Errorf("the catalogue has no rule for %s", library.name)
		}
	}
	if len(slices.Compact(slices.Sorted(slices.Values(names)))) != 4 {
		t.Errorf("%q", names)
	}
}
