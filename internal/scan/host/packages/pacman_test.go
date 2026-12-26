package packages

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pacmanSample makes records like those of a new Arch Linux (pacman 7.1.0), shortened.
func pacmanSample(t *testing.T) *Pacman {
	t.Helper()
	folder := t.TempDir()
	for name, text := range map[string]string{
		"ALPM_DB_VERSION":      "9\n",
		"openssl-4.1.1-1/desc": "%NAME%\nopenssl\n\n%VERSION%\n4.1.1-1\n\n%BASE%\nopenssl\n\n%DESC%\n%NAME% is not a field here\n\n%ARCH%\nx86_64\n\n%REPLACES%\nopenssl-perl\nopenssl-doc\n\n",
		"openssl-4.1.1-1/files": "%FILES%\netc/\netc/ssl/\netc/ssl/openssl.cnf\nusr/bin/openssl\nusr/lib/libcrypto.so.4\n\n" +
			"%BACKUP%\netc/ssl/openssl.cnf\t0123456789abcdef\n",
		"zlib-1:1.4-1/desc":  "%NAME%\nzlib\n\n%VERSION%\n1:1.4-1\n\n%ARCH%\nx86_64\n",
		"zlib-1:1.4-1/files": "%FILES%\nusr/lib/libz.so.1.4\n",
		"empty-1-1/desc":     "%NAME%\nempty\n\n%VERSION%\n1-1\n\n%ARCH%\nany\n", // no list: a package with no files
		"broken-1-1/desc":    "%NAME%\n\n%VERSION%\n",
		"going-1-1/files":    "%FILES%\nusr/bin/going\n",
	} {
		path := filepath.Join(folder, name)
		if os.PathSeparator == '\\' {
			path = filepath.Join(folder, strings.ReplaceAll(name, ":", "_"))
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return &Pacman{folder: folder, distro: "arch"}
}

func TestPacmanInstalled(t *testing.T) {
	list, err := pacmanSample(t).Installed()
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, p := range list {
		got = append(got, p.Name+" "+p.FullVersion()+" "+p.Upstream()+" "+p.PURL())
	}
	want := `empty 1-1 1 pkg:alpm/arch/empty@1-1?arch=any
openssl 4.1.1-1 4.1.1 pkg:alpm/arch/openssl@4.1.1-1?arch=x86_64
zlib 1:1.4-1 1.4 pkg:alpm/arch/zlib@1:1.4-1?arch=x86_64`
	if strings.Join(got, "\n") != want {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	if _, err := (&Pacman{folder: filepath.Join(t.TempDir(), "gone")}).Installed(); err == nil {
		t.Error("no records, and no error")
	}
}

func TestPacmanCryptoPackages(t *testing.T) {
	for name, want := range map[string]bool{"openssl": true, "openssl-3": true, "openssl-1.1": true, "openssh": true, "haskell-openssl-streams": false} {
		if IsCrypto(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
}

func TestPacmanOwner(t *testing.T) {
	files := map[string]string{
		"/usr/bin/openssl": "openssl", "/usr/lib/libcrypto.so.4": "openssl", "/lib/libz.so.1.4": "zlib",
		"/etc/ssl/openssl.cnf": "openssl", "/etc/ssl": "", "/usr/lib/libcrypto.so": "", "/opt/by-hand": "", "/usr/bin/going": "",
	}
	paths := []string{}
	for path := range files {
		paths = append(paths, path)
	}
	for _, together := range []bool{false, true} {
		pacman := pacmanSample(t)
		if together {
			pacman.Prefetch(paths)
			if err := os.RemoveAll(pacman.folder); err != nil { // the answers are kept
				t.Fatal(err)
			}
		}
		for path, want := range files {
			if owner, found, err := pacman.Owner(path); err != nil || owner.Name != want || found != (want != "") {
				t.Errorf("%s (together: %v): %q %v %v", path, together, owner.Name, found, err)
			}
		}
	}
	if _, _, err := (&Pacman{folder: filepath.Join(t.TempDir(), "gone")}).Owner("/x"); err == nil {
		t.Error("no records, and no error")
	}
}
