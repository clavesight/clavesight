package openssh

import (
	"os"
	"path/filepath"
	"testing"
)

// authorized_keys is a file any user of the machine can write.
func FuzzAuthorizedKeys(f *testing.F) {
	f.Add([]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl someone@example\n"))
	f.Add([]byte("cert-authority,from=\"10.0.0.0/8\" ssh-rsa AAAAB3NzaC1yc2E= ca\n# comment\nnot a key\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		file := filepath.Join(t.TempDir(), "authorized_keys")
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readAuthorizedKeysFile("", "someone", file); err != nil {
			t.Fatal(err)
		}
	})
}
