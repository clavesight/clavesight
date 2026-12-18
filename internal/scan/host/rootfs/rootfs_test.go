package rootfs

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Inside another root, a link that starts with "/" means that root's files.
func TestInsideAnotherRoot(t *testing.T) {
	root := t.TempDir()
	for name, content := range map[string]string{"run/secrets/cert.pem": "cert", "etc/app/big.conf": "0123456789"} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/run/secrets/cert.pem", filepath.Join(root, "etc/app/cert.pem")); err != nil {
		t.Skip("cannot make links here:", err)
	}

	if data, err := ReadFile(root, "/etc/app/cert.pem", 100); err != nil || string(data) != "cert" {
		t.Errorf("ReadFile: %q, %v", data, err)
	}
	if data, err := ReadFile(root, "/etc/app/big.conf", 5); err != nil || data != nil {
		t.Errorf("a file over the limit: %q, %v", data, err)
	}
	if _, err := ReadFile(root, "/etc/app/none", 5); !os.IsNotExist(err) {
		t.Errorf("a missing file: %v", err)
	}
	if got, want := Glob(root, "/etc/app/*.pem"), []string{"/etc/app/cert.pem"}; !slices.Equal(got, want) {
		t.Errorf("Glob: %q, want %q", got, want)
	}
	if info, err := Stat(root, "/etc/app/cert.pem"); err != nil || info.Size() != 4 {
		t.Errorf("Stat: %v", err)
	}
	if entries, err := ReadDir(root, "/etc/app"); err != nil || len(entries) != 2 {
		t.Errorf("ReadDir: %v, %v", entries, err)
	}
}
